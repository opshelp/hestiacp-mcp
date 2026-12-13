import { existsSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';
import { z } from 'zod';

export const ACCESS_MODES = ['readonly', 'write', 'full'] as const;
export type AccessMode = (typeof ACCESS_MODES)[number];

export const DEFAULT_HESTIA_BIN_DIR = '/usr/local/hestia/bin';
export const DEFAULT_TIMEOUT_MS = 30_000;
export const DEFAULT_LONG_RUNNING_TIMEOUT_MS = 300_000;
export const DEFAULT_MAX_OUTPUT_BYTES = 1_048_576;

// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_REGEX = /[\x00-\x1f\x7f]/;
const SERVER_ID_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;
const SSH_HOST_REGEX = /^[a-zA-Z0-9:][a-zA-Z0-9._:-]{0,252}$/;
const SSH_USER_REGEX = /^[a-zA-Z_][a-zA-Z0-9._-]{0,31}$/;
const BIN_DIR_REGEX = /^\/[a-zA-Z0-9._/-]+$/;
const ENV_REF_REGEX = /^env:([A-Z_][A-Z0-9_]*)$/;

export interface BaseServerConfig {
  readonly id: string;
  readonly mode: AccessMode;
  readonly protectAdmin: boolean;
  readonly allowSystemCommands?: boolean;
  readonly allowedUsers?: readonly string[];
  readonly deniedUsers?: readonly string[];
  readonly allowedDomains?: readonly string[];
  readonly timeoutMs: number;
  readonly longRunningTimeoutMs: number;
  readonly maxOutputBytes: number;
}

export interface ApiServerConfig extends BaseServerConfig {
  readonly transport: 'api';
  readonly url: string;
  readonly accessKey: string;
  readonly secretKey: string;
  readonly allowSelfSignedTls: boolean;
  readonly allowInsecureHttp: boolean;
}

export interface SshServerConfig extends BaseServerConfig {
  readonly transport: 'ssh';
  readonly host: string;
  readonly user?: string;
  readonly port?: number;
  readonly identityFile?: string;
  readonly knownHostsFile?: string;
  readonly useSudo: boolean;
  readonly strictHostKeyChecking: 'yes' | 'accept-new';
  readonly binDir: string;
}

export interface LocalServerConfig extends BaseServerConfig {
  readonly transport: 'local';
  readonly useSudo: boolean;
  readonly binDir: string;
}

export type ServerConfig = ApiServerConfig | SshServerConfig | LocalServerConfig;

export interface LoadedConfig {
  readonly source: string;
  readonly defaultServer: string;
  readonly servers: ReadonlyMap<string, ServerConfig>;
}

const BasePolicyFieldsSchema = {
  mode: z.enum(ACCESS_MODES).default('readonly'),
  protectAdmin: z.boolean().default(true),
  allowSystemCommands: z.boolean().default(true),
  allowedUsers: z.array(z.string().trim().min(1)).optional(),
  deniedUsers: z.array(z.string().trim().min(1)).optional(),
  allowedDomains: z.array(z.string().trim().min(1)).optional(),
  timeoutMs: z.number().int().min(1_000).max(600_000).default(DEFAULT_TIMEOUT_MS),
  longRunningTimeoutMs: z
    .number()
    .int()
    .min(5_000)
    .max(1_800_000)
    .default(DEFAULT_LONG_RUNNING_TIMEOUT_MS),
  maxOutputBytes: z
    .number()
    .int()
    .min(4_096)
    .max(8_388_608)
    .default(DEFAULT_MAX_OUTPUT_BYTES),
};

const RawApiServerSchema = z.object({
  transport: z.literal('api'),
  url: z.string().trim().min(1),
  accessKey: z.string().trim().min(1),
  secretKey: z.string().trim().min(1),
  allowSelfSignedTls: z.boolean().default(false),
  allowInsecureHttp: z.boolean().default(false),
  ...BasePolicyFieldsSchema,
});

const RawSshServerSchema = z.object({
  transport: z.literal('ssh'),
  host: z.string().trim().min(1),
  user: z.string().trim().min(1).optional(),
  port: z.number().int().min(1).max(65535).optional(),
  identityFile: z.string().trim().min(1).optional(),
  knownHostsFile: z.string().trim().min(1).optional(),
  useSudo: z.boolean().default(true),
  strictHostKeyChecking: z.enum(['yes', 'accept-new']).default('yes'),
  binDir: z.string().trim().min(1).default(DEFAULT_HESTIA_BIN_DIR),
  ...BasePolicyFieldsSchema,
});

const RawLocalServerSchema = z.object({
  transport: z.literal('local'),
  useSudo: z.boolean().default(true),
  binDir: z.string().trim().min(1).default(DEFAULT_HESTIA_BIN_DIR),
  ...BasePolicyFieldsSchema,
});

const RawServerSchema = z.discriminatedUnion('transport', [
  RawApiServerSchema,
  RawSshServerSchema,
  RawLocalServerSchema,
]);

const RawServersFileSchema = z.object({
  defaultServer: z.string().trim().min(1).optional(),
  servers: z.record(z.string(), RawServerSchema),
});

function isLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === '127.0.0.1' || lower === 'localhost' || lower === '::1' || lower === '[::1]';
}

export function validateApiUrl(rawUrl: string, allowInsecureHttp: boolean): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid HestiaCP API URL: "${rawUrl}"`);
  }

  if (parsed.username || parsed.password) {
    throw new Error('HestiaCP API URL must not embed credentials.');
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`Unsupported HestiaCP API URL protocol: ${parsed.protocol}`);
  }

  if (parsed.protocol === 'http:') {
    if (!allowInsecureHttp || !isLoopbackHost(parsed.hostname)) {
      throw new Error(
        'Insecure HTTP API URL is only allowed for loopback hosts (127.0.0.1, localhost, ::1) with allowInsecureHttp=true.',
      );
    }
  }

  parsed.search = '';
  parsed.hash = '';
  return parsed.toString().replace(/\/+$/, '');
}

function validateSafePathOption(label: string, value: string, allowSpaces: boolean): string {
  if (
    value.length === 0 ||
    CONTROL_CHAR_REGEX.test(value) ||
    value.startsWith('-') ||
    value.includes('%') ||
    value.includes('"') ||
    value.includes("'") ||
    (!allowSpaces && /\s/.test(value))
  ) {
    throw new Error(`Invalid SSH ${label}: "${value}"`);
  }
  return value;
}

function resolveEnvRef(
  fieldName: string,
  serverId: string,
  rawValue: string,
  env: NodeJS.ProcessEnv,
): string {
  const match = rawValue.match(ENV_REF_REGEX);
  if (!match?.[1]) {
    return rawValue;
  }
  const envName = match[1];
  const resolved = env[envName]?.trim();
  if (!resolved) {
    throw new Error(
      `Server "${serverId}" field "${fieldName}" references env:${envName}, but ${envName} is not set.`,
    );
  }
  return resolved;
}

function parseBoolEnv(raw: string | undefined, defaultValue: boolean): boolean {
  if (raw === undefined || raw.trim() === '') return defaultValue;
  const normalized = raw.trim().toLowerCase();
  if (normalized === 'true' || normalized === '1' || normalized === 'yes') return true;
  if (normalized === 'false' || normalized === '0' || normalized === 'no') return false;
  throw new Error(`Invalid boolean value "${raw}". Expected true/false.`);
}

function parseIntEnv(raw: string | undefined, defaultValue: number, min: number, max: number): number {
  if (raw === undefined || raw.trim() === '') return defaultValue;
  if (!/^[0-9]+$/.test(raw.trim())) {
    throw new Error(`Invalid integer value "${raw}".`);
  }
  const n = Number(raw.trim());
  if (!Number.isSafeInteger(n) || n < min || n > max) {
    throw new Error(`Integer value ${n} out of allowed range [${min}, ${max}].`);
  }
  return n;
}

function parseCsvEnv(raw: string | undefined): string[] | undefined {
  if (raw === undefined || raw.trim() === '') return undefined;
  const list = raw
    .split(',')
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
  return list.length > 0 ? list : undefined;
}

function finalizeServer(
  id: string,
  raw: z.infer<typeof RawServerSchema>,
  env: NodeJS.ProcessEnv,
): ServerConfig {
  if (!SERVER_ID_REGEX.test(id)) {
    throw new Error(`Invalid server name "${id}". Use alphanumeric, ".", "_", or "-".`);
  }

  const base: BaseServerConfig = {
    id,
    mode: raw.mode,
    protectAdmin: raw.protectAdmin,
    allowSystemCommands: raw.allowSystemCommands,
    ...(raw.allowedUsers ? { allowedUsers: raw.allowedUsers } : {}),
    ...(raw.deniedUsers ? { deniedUsers: raw.deniedUsers } : {}),
    ...(raw.allowedDomains ? { allowedDomains: raw.allowedDomains } : {}),
    timeoutMs: raw.timeoutMs,
    longRunningTimeoutMs: raw.longRunningTimeoutMs,
    maxOutputBytes: raw.maxOutputBytes,
  };

  if (raw.transport === 'api') {
    const url = validateApiUrl(raw.url, raw.allowInsecureHttp);
    const accessKey = resolveEnvRef('accessKey', id, raw.accessKey, env);
    const secretKey = resolveEnvRef('secretKey', id, raw.secretKey, env);
    return {
      ...base,
      transport: 'api',
      url,
      accessKey,
      secretKey,
      allowSelfSignedTls: raw.allowSelfSignedTls,
      allowInsecureHttp: raw.allowInsecureHttp,
    };
  }

  if (raw.transport === 'local') {
    const normalizedBinDir = raw.binDir.replace(/\/+$/, '');
    if (!BIN_DIR_REGEX.test(normalizedBinDir) || normalizedBinDir.includes('..')) {
      throw new Error(`Invalid binDir "${raw.binDir}" for server "${id}".`);
    }
    return {
      ...base,
      transport: 'local',
      useSudo: raw.useSudo,
      binDir: normalizedBinDir,
    };
  }

  if (!SSH_HOST_REGEX.test(raw.host) || raw.host.includes('..') || CONTROL_CHAR_REGEX.test(raw.host)) {
    throw new Error(`Invalid SSH host "${raw.host}" for server "${id}".`);
  }
  if (raw.user !== undefined && (!SSH_USER_REGEX.test(raw.user) || raw.user.includes('..'))) {
    throw new Error(`Invalid SSH user "${raw.user}" for server "${id}".`);
  }
  const normalizedBinDir = raw.binDir.replace(/\/+$/, '');
  if (!BIN_DIR_REGEX.test(normalizedBinDir) || normalizedBinDir.includes('..')) {
    throw new Error(`Invalid binDir "${raw.binDir}" for server "${id}".`);
  }

  return {
    ...base,
    transport: 'ssh',
    host: raw.host,
    ...(raw.user ? { user: raw.user } : {}),
    ...(raw.port ? { port: raw.port } : {}),
    ...(raw.identityFile
      ? { identityFile: validateSafePathOption('identityFile', raw.identityFile, true) }
      : {}),
    ...(raw.knownHostsFile
      ? { knownHostsFile: validateSafePathOption('knownHostsFile', raw.knownHostsFile, false) }
      : {}),
    useSudo: raw.useSudo,
    strictHostKeyChecking: raw.strictHostKeyChecking,
    binDir: normalizedBinDir,
  };
}

function loadServersFile(filePath: string, env: NodeJS.ProcessEnv): LoadedConfig {
  let rawJson: unknown;
  try {
    const content = readFileSync(filePath, 'utf8');
    rawJson = JSON.parse(content);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Failed to read servers config at "${filePath}": ${msg}`);
  }

  const parsed = RawServersFileSchema.safeParse(rawJson);
  if (!parsed.success) {
    const detail = parsed.error.issues
      .map((i) => `${i.path.join('.') || 'root'}: ${i.message}`)
      .join('; ');
    throw new Error(`Invalid servers config at "${filePath}": ${detail}`);
  }

  const entries = Object.entries(parsed.data.servers);
  if (entries.length === 0) {
    throw new Error(`Servers config "${filePath}" defines zero servers.`);
  }

  const servers = new Map<string, ServerConfig>();
  for (const [id, rawServer] of entries) {
    servers.set(id, finalizeServer(id, rawServer, env));
  }

  const defaultServer = parsed.data.defaultServer ?? entries[0]![0];
  if (!servers.has(defaultServer)) {
    throw new Error(
      `defaultServer "${defaultServer}" in "${filePath}" does not match any configured server (${[...servers.keys()].join(', ')}).`,
    );
  }

  return {
    source: filePath,
    defaultServer,
    servers,
  };
}

function loadFromEnv(env: NodeJS.ProcessEnv): LoadedConfig | undefined {
  const hasApi = Boolean(env.HESTIACP_URL || env.HESTIACP_ACCESS_KEY || env.HESTIACP_SECRET_KEY);
  const hasSsh = Boolean(env.HESTIACP_SSH_HOST);
  const hasLocal = (env.HESTIACP_TRANSPORT ?? '').trim().toLowerCase() === 'local';
  const count = [hasApi, hasSsh, hasLocal].filter(Boolean).length;
  if (count === 0) {
    return undefined;
  }
  if (count > 1) {
    throw new Error(
      'Multiple transports are set in env vars (API, SSH, local). Use HESTIACP_SERVERS_FILE for multiple servers or configure only one transport.',
    );
  }

  const id = (env.HESTIACP_SERVER_NAME ?? 'default').trim();
  const modeRaw = (env.HESTIACP_MODE ?? 'readonly').trim().toLowerCase();
  if (!ACCESS_MODES.includes(modeRaw as AccessMode)) {
    throw new Error(
      `Invalid HESTIACP_MODE "${env.HESTIACP_MODE}". Expected one of: ${ACCESS_MODES.join(', ')}.`,
    );
  }

  const shared = {
    mode: modeRaw as AccessMode,
    protectAdmin: parseBoolEnv(env.HESTIACP_PROTECT_ADMIN, true),
    allowSystemCommands: parseBoolEnv(env.HESTIACP_ALLOW_SYSTEM_COMMANDS, true),
    allowedUsers: parseCsvEnv(env.HESTIACP_ALLOWED_USERS),
    deniedUsers: parseCsvEnv(env.HESTIACP_DENIED_USERS),
    allowedDomains: parseCsvEnv(env.HESTIACP_ALLOWED_DOMAINS),
    timeoutMs: parseIntEnv(env.HESTIACP_TIMEOUT_MS, DEFAULT_TIMEOUT_MS, 1_000, 600_000),
    longRunningTimeoutMs: parseIntEnv(
      env.HESTIACP_LONG_RUNNING_TIMEOUT_MS,
      DEFAULT_LONG_RUNNING_TIMEOUT_MS,
      5_000,
      1_800_000,
    ),
    maxOutputBytes: parseIntEnv(
      env.HESTIACP_MAX_OUTPUT_BYTES,
      DEFAULT_MAX_OUTPUT_BYTES,
      4_096,
      8_388_608,
    ),
  };

  let rawServer: z.infer<typeof RawServerSchema>;
  if (hasLocal) {
    rawServer = {
      transport: 'local',
      useSudo: parseBoolEnv(env.HESTIACP_USE_SUDO ?? env.HESTIACP_SSH_USE_SUDO, true),
      binDir: env.HESTIACP_BIN_DIR?.trim() || DEFAULT_HESTIA_BIN_DIR,
      ...shared,
    };
  } else if (hasApi) {
    const url = env.HESTIACP_URL?.trim();
    const accessKey = env.HESTIACP_ACCESS_KEY?.trim();
    const secretKey = env.HESTIACP_SECRET_KEY?.trim();
    if (!url || !accessKey || !secretKey) {
      throw new Error(
        'API mode requires HESTIACP_URL, HESTIACP_ACCESS_KEY, and HESTIACP_SECRET_KEY.',
      );
    }
    rawServer = {
      transport: 'api',
      url,
      accessKey,
      secretKey,
      allowSelfSignedTls: parseBoolEnv(env.HESTIACP_ALLOW_SELF_SIGNED_TLS, false),
      allowInsecureHttp: parseBoolEnv(env.HESTIACP_ALLOW_INSECURE_HTTP, false),
      ...shared,
    };
  } else {
    const host = env.HESTIACP_SSH_HOST!.trim();
    const strictRaw = (env.HESTIACP_SSH_STRICT_HOST_KEY_CHECKING ?? 'yes').trim().toLowerCase();
    if (strictRaw !== 'yes' && strictRaw !== 'accept-new') {
      throw new Error('HESTIACP_SSH_STRICT_HOST_KEY_CHECKING must be "yes" or "accept-new".');
    }
    rawServer = {
      transport: 'ssh',
      host,
      user: env.HESTIACP_SSH_USER?.trim() || undefined,
      port: env.HESTIACP_SSH_PORT ? parseIntEnv(env.HESTIACP_SSH_PORT, 22, 1, 65535) : undefined,
      identityFile: env.HESTIACP_SSH_IDENTITY_FILE?.trim() || undefined,
      knownHostsFile: env.HESTIACP_SSH_KNOWN_HOSTS_FILE?.trim() || undefined,
      useSudo: parseBoolEnv(env.HESTIACP_SSH_USE_SUDO, true),
      strictHostKeyChecking: strictRaw,
      binDir: env.HESTIACP_BIN_DIR?.trim() || DEFAULT_HESTIA_BIN_DIR,
      ...shared,
    };
  }

  const server = finalizeServer(id, rawServer, env);
  return {
    source: 'env',
    defaultServer: server.id,
    servers: new Map([[server.id, server]]),
  };
}

export function loadConfig(
  env: NodeJS.ProcessEnv = process.env,
  cwd: string = process.cwd(),
): LoadedConfig {
  const explicitFile = env.HESTIACP_SERVERS_FILE?.trim();
  if (explicitFile) {
    return loadServersFile(path.resolve(cwd, explicitFile), env);
  }

  const envConfig = loadFromEnv(env);
  if (envConfig) {
    return envConfig;
  }

  const candidatePaths = [
    path.join(cwd, 'servers.json'),
    path.join(homedir(), '.config', 'hestiacp-mcp', 'servers.json'),
  ];
  for (const candidate of candidatePaths) {
    if (existsSync(candidate)) {
      return loadServersFile(candidate, env);
    }
  }

  throw new Error(
    'No HestiaCP server configured. Set HESTIACP_SERVERS_FILE (see servers.example.json), create ./servers.json or ~/.config/hestiacp-mcp/servers.json, or set HESTIACP_URL + HESTIACP_ACCESS_KEY + HESTIACP_SECRET_KEY (or HESTIACP_SSH_HOST).',
  );
}

export function summarizeServer(server: ServerConfig): Record<string, unknown> {
  const scope = {
    mode: server.mode,
    protectAdmin: server.protectAdmin,
    ...(server.allowSystemCommands === false ? { allowSystemCommands: false } : {}),
    ...(server.allowedUsers ? { allowedUsers: server.allowedUsers } : {}),
    ...(server.deniedUsers ? { deniedUsers: server.deniedUsers } : {}),
    ...(server.allowedDomains ? { allowedDomains: server.allowedDomains } : {}),
  };
  if (server.transport === 'api') {
    return {
      id: server.id,
      transport: 'api',
      url: server.url,
      allowSelfSignedTls: server.allowSelfSignedTls,
      ...scope,
    };
  }
  if (server.transport === 'local') {
    return {
      id: server.id,
      transport: 'local',
      useSudo: server.useSudo,
      ...scope,
    };
  }
  return {
    id: server.id,
    transport: 'ssh',
    host: server.host,
    ...(server.user ? { user: server.user } : {}),
    ...(server.port ? { port: server.port } : {}),
    useSudo: server.useSudo,
    strictHostKeyChecking: server.strictHostKeyChecking,
    ...scope,
  };
}
