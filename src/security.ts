import {
  isGlobalAllUsersCommand,
  resolveCommand,
  type ResolvedCommand,
  type RiskLevel,
} from './catalog.js';
import type { AccessMode, ServerConfig } from './config.js';

export const REDACTED = '[REDACTED]';
export const MAX_HESTIA_ARGS = 13;
export const MAX_ARG_LENGTH = 4096;

export const HESTIA_COMMAND_REGEX = /^v-[a-z0-9-]+$/;
// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_REGEX = /[\x00-\x1f\x7f]/;

const SENSITIVE_VALUE_COMMAND_KEY_INDEX: Readonly<Record<string, number>> = {
  'v-get-user-value': 1,
  'v-get-mail-account-value': 3,
  'v-get-mail-domain-value': 2,
  'v-get-dns-domain-value': 2,
};

const SENSITIVE_KEY_NAME_REGEX =
  /^(?:KEY|PRIVATE_?KEY|RKEY|TWOFA|QRCODE|MD5|HASH|SALT|PASSWORD|PASSWD|DBPASS|SECRET.*|TOKEN.*|API_?KEY|ACCESS_?KEY|PHPMYADMIN_KEY|SERVER_SMTP_PASSWD|.*_(?:KEY|HASH|SALT|PASS|PASSWD|PASSWORD|SECRET|TOKEN))$/i;

const PEM_BLOCK_REGEX = /-----BEGIN [A-Z0-9 ]+-----[\s\S]*?-----END [A-Z0-9 ]+-----/g;
const OTPAUTH_REGEX = /\botpauth:\/\/[^\s"']+/gi;
const JSON_SECRET_REGEX =
  /("(?:key|private_?key|md5|hash|salt|rkey|twofa|qrcode|password|passwd|dbpass|secret[_a-z0-9-]*|token[_a-z0-9-]*|access_?key|api_?key|phpmyadmin_key|server_smtp_passwd|[a-z0-9_-]+_(?:key|pass|passwd|password|secret|token|hash|salt))"\s*:\s*")((?:\\.|[^"\\])*)(")/gi;
const KV_SECRET_REGEX =
  /(\b(?:private_?key|md5|rkey|twofa|qrcode|password|passwd|dbpass|secret_key|secret_access_key|access_key|api_key|phpmyadmin_key|server_smtp_passwd)[ \t]*[:=][ \t]*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^&\s"']+)/gi;

const UNSAFE_JSON_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/**
 * Benign read-only metadata commands a tenant-scoped token may still query
 * when allowSystemCommands=false (no host secrets, IPs, or other users exposed).
 */
const TENANT_SAFE_SYSTEM_COMMANDS = new Set([
  'v-list-sys-php',
  'v-list-web-templates',
  'v-list-web-templates-backend',
  'v-list-web-templates-proxy',
]);

/**
 * Host-level or multi-user management commands denied when allowSystemCommands=false.
 */
const TENANT_DENIED_ADMIN_COMMANDS = new Set([
  'v-add-user',
  'v-delete-user',
  'v-suspend-user',
  'v-unsuspend-user',
  'v-change-user-package',
  'v-change-user-shell',
  'v-add-user-sftp-jail',
  'v-delete-user-sftp-jail',
  'v-rebuild-user',
  'v-list-user-packages',
  'v-list-backup-host',
  'v-list-backup-host-restic',
  'v-list-database-hosts',
  'v-list-sys-ips',
  'v-list-access-keys',
]);

export const VALIDATORS = {
  username: /^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,31}$/,
  domain: /^(?:\*\.)?(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z0-9-]{2,63}$/,
};

export function isRiskAllowedForMode(risk: RiskLevel, mode: AccessMode): boolean {
  if (risk === 'blocked') return false;
  if (risk === 'read') return true;
  if (risk === 'write') return mode === 'write' || mode === 'full';
  return mode === 'full';
}

export function requiresConfirmation(risk: RiskLevel): boolean {
  return risk === 'destructive' || risk === 'system';
}

export function isDomainInScope(domain: string, allowedDomains: readonly string[]): boolean {
  const normalized = domain.trim().toLowerCase();
  for (const rawPattern of allowedDomains) {
    const pattern = rawPattern.trim().toLowerCase();
    if (!pattern) continue;
    if (pattern.startsWith('*.')) {
      const suffix = pattern.slice(1);
      if (normalized === pattern || normalized.endsWith(suffix)) {
        return true;
      }
    } else if (normalized === pattern) {
      return true;
    }
  }
  return false;
}

export function checkUserScope(
  server: ServerConfig,
  user: string,
  isMutation: boolean,
): { readonly ok: true } | { readonly ok: false; readonly reason: string } {
  const lower = user.trim().toLowerCase();
  if (server.protectAdmin && isMutation && lower === 'admin') {
    return {
      ok: false,
      reason: `Refused on "${server.id}": modifying the "admin" account is blocked while protectAdmin=true.`,
    };
  }
  if (server.deniedUsers) {
    const denied = new Set(server.deniedUsers.map((u) => u.trim().toLowerCase()));
    if (denied.has(lower)) {
      return { ok: false, reason: `Refused on "${server.id}": user "${user}" is in deniedUsers.` };
    }
  }
  if (server.allowedUsers) {
    const allowed = new Set(server.allowedUsers.map((u) => u.trim().toLowerCase()));
    if (!allowed.has(lower)) {
      return {
        ok: false,
        reason: `Refused on "${server.id}": user "${user}" is outside allowedUsers scope.`,
      };
    }
  }
  return { ok: true };
}

export type PolicyResult =
  | {
      readonly ok: true;
      readonly resolved: ResolvedCommand;
      readonly args: readonly string[];
      readonly redactedArgs: readonly string[];
      readonly secretValues: readonly string[];
      readonly needsConfirm: boolean;
    }
  | {
      readonly ok: false;
      readonly code:
        | 'INVALID_COMMAND'
        | 'BLOCKED_COMMAND'
        | 'MODE_DENIED'
        | 'INVALID_ARGS'
        | 'SCOPE_DENIED';
      readonly reason: string;
    };

export function evaluateInvocation(
  server: ServerConfig,
  commandName: string,
  rawArgs: readonly string[],
): PolicyResult {
  const cmd = commandName.trim();
  if (!HESTIA_COMMAND_REGEX.test(cmd)) {
    return {
      ok: false,
      code: 'INVALID_COMMAND',
      reason: `Invalid HestiaCP command "${commandName}". Only native v-* commands matching /^v-[a-z0-9-]+$/ are allowed.`,
    };
  }

  const resolved = resolveCommand(cmd);
  if (resolved.risk === 'blocked') {
    return {
      ok: false,
      code: 'BLOCKED_COMMAND',
      reason: `Command "${cmd}" is permanently blocked: ${resolved.blockedReason ?? 'security policy.'}`,
    };
  }

  if (!isRiskAllowedForMode(resolved.risk, server.mode)) {
    const requiredMode = resolved.risk === 'write' ? 'write' : 'full';
    return {
      ok: false,
      code: 'MODE_DENIED',
      reason: `Command "${cmd}" (${resolved.risk}) is denied on server "${server.id}" (mode="${server.mode}"). Requires mode="${requiredMode}" or higher.`,
    };
  }

  // Tenant-scoped isolation: deny host/system/admin commands when allowSystemCommands=false.
  if (server.allowSystemCommands === false) {
    if (!resolved.entry) {
      return {
        ok: false,
        code: 'SCOPE_DENIED',
        reason: `Uncatalogued command "${cmd}" is denied on "${server.id}" while tenant system-command restrictions are active.`,
      };
    }
    const isSystemDomain = resolved.entry.domain === 'system' || resolved.entry.domain === 'firewall';
    if (
      (isSystemDomain && !TENANT_SAFE_SYSTEM_COMMANDS.has(cmd)) ||
      TENANT_DENIED_ADMIN_COMMANDS.has(cmd)
    ) {
      return {
        ok: false,
        code: 'SCOPE_DENIED',
        reason: `Host/admin command "${cmd}" is denied on "${server.id}" for tenant-scoped sessions.`,
      };
    }
  }

  if (rawArgs.length > MAX_HESTIA_ARGS) {
    return {
      ok: false,
      code: 'INVALID_ARGS',
      reason: `Too many arguments (${rawArgs.length}). HestiaCP supports at most ${MAX_HESTIA_ARGS} positional arguments.`,
    };
  }

  const secretIndices = new Set<number>(resolved.entry?.secretArgIndices ?? []);
  const args: string[] = [];
  const redactedArgs: string[] = [];
  const secretValues: string[] = [];

  for (let i = 0; i < rawArgs.length; i += 1) {
    const val = rawArgs[i]!;
    if (typeof val !== 'string') {
      return { ok: false, code: 'INVALID_ARGS', reason: `Argument #${i + 1} must be a string.` };
    }
    if (val.length > MAX_ARG_LENGTH) {
      return {
        ok: false,
        code: 'INVALID_ARGS',
        reason: `Argument #${i + 1} exceeds max length of ${MAX_ARG_LENGTH} characters.`,
      };
    }
    if (CONTROL_CHAR_REGEX.test(val)) {
      return {
        ok: false,
        code: 'INVALID_ARGS',
        reason: `Argument #${i + 1} contains forbidden control or NUL characters.`,
      };
    }
    const isSecret = secretIndices.has(i);
    // Reject leading '-' on non-secret args to prevent option/flag injection.
    if (!isSecret && val.startsWith('-')) {
      return {
        ok: false,
        code: 'INVALID_ARGS',
        reason: `Argument #${i + 1} must not start with "-" (flag injection rejected).`,
      };
    }
    args.push(val);
    if (isSecret && val.length > 0) {
      redactedArgs.push(REDACTED);
      secretValues.push(val);
    } else {
      redactedArgs.push(val);
    }
  }

  // Block sensitive key reads via v-get-*-value
  const sensitiveKeyIdx = Object.hasOwn(SENSITIVE_VALUE_COMMAND_KEY_INDEX, cmd)
    ? SENSITIVE_VALUE_COMMAND_KEY_INDEX[cmd]
    : undefined;
  if (sensitiveKeyIdx !== undefined) {
    const keyName = (args[sensitiveKeyIdx] ?? '').trim().replace(/^\$/, '');
    if (SENSITIVE_KEY_NAME_REGEX.test(keyName)) {
      return {
        ok: false,
        code: 'BLOCKED_COMMAND',
        reason: `Reading sensitive key "${keyName}" via "${cmd}" is blocked.`,
      };
    }
  }

  // RBAC scoping
  const isMutation = resolved.risk !== 'read';
  const hasUserScope = Boolean(server.protectAdmin || server.allowedUsers || server.deniedUsers);
  const hasDomainScope = Boolean(server.allowedDomains);

  if (hasUserScope && cmd === 'v-change-domain-owner') {
    return {
      ok: false,
      code: 'SCOPE_DENIED',
      reason: `Command "${cmd}" is denied on "${server.id}" while user scope restrictions are active.`,
    };
  }

  if (isMutation && (hasUserScope || hasDomainScope) && isGlobalAllUsersCommand(cmd)) {
    return {
      ok: false,
      code: 'SCOPE_DENIED',
      reason: `Global all-users command "${cmd}" is denied on "${server.id}" while user/domain restrictions are active.`,
    };
  }

  if (isMutation && hasDomainScope && resolved.entry?.wholeAccountMutation) {
    return {
      ok: false,
      code: 'SCOPE_DENIED',
      reason: `Whole-account mutation "${cmd}" is denied on "${server.id}" while allowedDomains is set.`,
    };
  }

  const userIdx = resolved.entry?.userArgIndex;
  if (userIdx !== undefined && args[userIdx]) {
    const userVal = args[userIdx]!;
    if (!VALIDATORS.username.test(userVal) || userVal.includes('..')) {
      return {
        ok: false,
        code: 'INVALID_ARGS',
        reason: `Invalid HestiaCP username "${userVal}".`,
      };
    }
    if (hasUserScope) {
      const userCheck = checkUserScope(server, userVal, isMutation);
      if (!userCheck.ok) {
        return { ok: false, code: 'SCOPE_DENIED', reason: userCheck.reason };
      }
    }
  }

  const domainIdx = resolved.entry?.domainArgIndex;
  if (domainIdx !== undefined && args[domainIdx]) {
    const domainVal = args[domainIdx]!;
    if (!VALIDATORS.domain.test(domainVal) || domainVal.includes('..')) {
      return {
        ok: false,
        code: 'INVALID_ARGS',
        reason: `Invalid domain name "${domainVal}".`,
      };
    }
    if (server.allowedDomains && !isDomainInScope(domainVal, server.allowedDomains)) {
      return {
        ok: false,
        code: 'SCOPE_DENIED',
        reason: `Domain "${domainVal}" is outside allowedDomains scope on "${server.id}".`,
      };
    }
  }

  const aliasesIdx = resolved.entry?.aliasesArgIndex;
  if (aliasesIdx !== undefined && args[aliasesIdx] && server.allowedDomains) {
    const aliases = args[aliasesIdx]!
      .split(',')
      .map((s) => s.trim())
      .filter((s) => s.length > 0 && s.toLowerCase() !== 'none');
    for (const alias of aliases) {
      if (!isDomainInScope(alias, server.allowedDomains)) {
        return {
          ok: false,
          code: 'SCOPE_DENIED',
          reason: `Alias "${alias}" is outside allowedDomains scope on "${server.id}".`,
        };
      }
    }
  }

  if (cmd === 'v-list-fs-directory') {
    const userVal = args[0]?.trim() ?? '';
    if (!userVal) {
      return {
        ok: false,
        code: 'INVALID_ARGS',
        reason: 'Command "v-list-fs-directory" requires a HestiaCP username as argument #1.',
      };
    }
    const dirVal = args[1]?.trim() ?? '';
    if (dirVal.length > 0) {
      if (dirVal.includes('..') || dirVal.includes('\\')) {
        return {
          ok: false,
          code: 'INVALID_ARGS',
          reason: `Directory path "${dirVal}" must not contain ".." or "\\".`,
        };
      }
      const homeRoot = `/home/${userVal}`;
      if (dirVal !== homeRoot && !dirVal.startsWith(`${homeRoot}/`)) {
        return {
          ok: false,
          code: 'SCOPE_DENIED',
          reason: `Directory "${dirVal}" must stay inside "${homeRoot}".`,
        };
      }
      if (server.allowedDomains) {
        const webPrefix = `${homeRoot}/web/`;
        if (!dirVal.startsWith(webPrefix)) {
          return {
            ok: false,
            code: 'SCOPE_DENIED',
            reason: `Directory "${dirVal}" is outside allowedDomains web scope on "${server.id}".`,
          };
        }
        const remainder = dirVal.slice(webPrefix.length);
        const domainSegment = remainder.split('/')[0] ?? '';
        if (!domainSegment || !isDomainInScope(domainSegment, server.allowedDomains)) {
          return {
            ok: false,
            code: 'SCOPE_DENIED',
            reason: `Directory "${dirVal}" targets domain "${domainSegment}" outside allowedDomains on "${server.id}".`,
          };
        }
      }
    } else if (server.allowedDomains) {
      return {
        ok: false,
        code: 'SCOPE_DENIED',
        reason: `Command "v-list-fs-directory" requires an explicit directory inside an allowed domain when allowedDomains is active on "${server.id}".`,
      };
    }
  }

  if (cmd === 'v-list-web-domain-accesslog' || cmd === 'v-list-web-domain-errorlog') {
    const linesVal = args[2]?.trim() ?? '';
    if (linesVal.length > 0 && !/^[1-9][0-9]{0,3}$/.test(linesVal)) {
      return {
        ok: false,
        code: 'INVALID_ARGS',
        reason: `Invalid line count "${linesVal}" for "${cmd}". Expected an integer between 1 and 9999.`,
      };
    }
  }

  return {
    ok: true,
    resolved,
    args,
    redactedArgs,
    secretValues,
    needsConfirm: requiresConfirmation(resolved.risk),
  };
}

/**
 * POSIX single-quote escaping with control-character rejection.
 */
export function posixQuote(value: string): string {
  if (CONTROL_CHAR_REGEX.test(value)) {
    throw new Error('Argument contains forbidden control or NUL characters.');
  }
  return `'${value.replaceAll("'", "'\\''")}'`;
}

export function buildRemoteHestiaCommand(
  binDir: string,
  commandName: string,
  args: readonly string[],
  useSudo: boolean,
): string {
  if (!HESTIA_COMMAND_REGEX.test(commandName)) {
    throw new Error(`Invalid HestiaCP command name: ${commandName}`);
  }
  const normalizedDir = binDir.replace(/\/+$/, '');
  if (!normalizedDir.startsWith('/') || normalizedDir.includes('..') || CONTROL_CHAR_REGEX.test(normalizedDir)) {
    throw new Error(`Invalid HestiaCP binDir: ${binDir}`);
  }
  const binary = `${normalizedDir}/${commandName}`;
  const prefix = useSudo ? 'sudo -n ' : '';
  if (args.length === 0) {
    return `${prefix}${binary}`;
  }
  return `${prefix}${binary} ${args.map(posixQuote).join(' ')}`;
}

/**
 * Parses JSON while rejecting prototype-pollution property names at any depth.
 */
export function safeJsonParse(raw: string): unknown {
  return JSON.parse(raw, (key, value: unknown) => {
    if (UNSAFE_JSON_KEYS.has(key)) {
      throw new Error(`Rejected unsafe JSON key "${key}".`);
    }
    return value;
  });
}

export function redactText(text: string, extraSecrets: readonly string[] = []): string {
  if (!text) return text;
  let out = text;

  const variants = new Set<string>();
  for (const secret of extraSecrets) {
    if (!secret || secret.length < 3) continue;
    variants.add(secret);
    variants.add(secret.replaceAll("'", "'\\''"));
    try {
      variants.add(encodeURIComponent(secret));
    } catch {
      // ignore malformed UTF-16
    }
  }
  for (const variant of [...variants].sort((a, b) => b.length - a.length)) {
    out = out.replaceAll(variant, REDACTED);
  }

  out = out.replace(PEM_BLOCK_REGEX, REDACTED);
  out = out.replace(OTPAUTH_REGEX, REDACTED);
  out = out.replace(JSON_SECRET_REGEX, (_m, prefix: string, val: string, suffix: string) =>
    val.length === 0 ? `${prefix}${suffix}` : `${prefix}${REDACTED}${suffix}`,
  );
  out = out.replace(KV_SECRET_REGEX, `$1${REDACTED}`);
  return out;
}

export function redactJsonValue(value: unknown, extraSecrets: readonly string[] = []): unknown {
  if (typeof value === 'string') {
    return redactText(value, extraSecrets);
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactJsonValue(item, extraSecrets));
  }
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      if (UNSAFE_JSON_KEYS.has(k)) continue;
      if (SENSITIVE_KEY_NAME_REGEX.test(k)) {
        out[k] = typeof v === 'string' && v.length === 0 ? '' : REDACTED;
      } else {
        out[k] = redactJsonValue(v, extraSecrets);
      }
    }
    return out;
  }
  return value;
}

export function filterScopedCollection(
  commandName: string,
  data: unknown,
  server: ServerConfig,
): unknown {
  if (data === null || typeof data !== 'object' || Array.isArray(data)) {
    return data;
  }
  const record = data as Record<string, unknown>;

  if (commandName === 'v-list-users' && (server.allowedUsers || server.deniedUsers)) {
    const filtered: Record<string, unknown> = {};
    for (const [user, val] of Object.entries(record)) {
      if (checkUserScope(server, user, false).ok) {
        filtered[user] = val;
      }
    }
    return filtered;
  }

  if (
    (commandName === 'v-list-web-domains' ||
      commandName === 'v-list-mail-domains' ||
      commandName === 'v-list-dns-domains') &&
    server.allowedDomains
  ) {
    const filtered: Record<string, unknown> = {};
    for (const [domain, val] of Object.entries(record)) {
      if (isDomainInScope(domain, server.allowedDomains)) {
        filtered[domain] = val;
      }
    }
    return filtered;
  }

  return data;
}

/**
 * Builds HestiaCP positional CLI args, trimming trailing undefineds and
 * filling intermediate omitted optional arguments with ''.
 */
export function buildPositionalArgs(values: readonly (string | undefined)[]): string[] {
  let lastDefined = -1;
  for (let i = values.length - 1; i >= 0; i -= 1) {
    if (values[i] !== undefined) {
      lastDefined = i;
      break;
    }
  }
  if (lastDefined < 0) return [];
  const out: string[] = [];
  for (let i = 0; i <= lastDefined; i += 1) {
    out.push(values[i] ?? '');
  }
  return out;
}
