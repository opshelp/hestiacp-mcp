import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { z } from 'zod';
import { ACCESS_MODES, type AccessMode, type LoadedConfig, type ServerConfig } from './config.js';
import { VALIDATORS } from './security.js';

export const TOKEN_PREFIX = 'hm_';
export const TOKEN_ROLES = ['user', 'admin'] as const;
export type TokenRole = (typeof TOKEN_ROLES)[number];

const MODE_RANK: Readonly<Record<AccessMode, number>> = {
  readonly: 0,
  write: 1,
  full: 2,
};

const StoredTokenSchema = z.object({
  id: z.string().regex(/^[a-f0-9]{12}$/),
  prefix: z.string().min(6).max(24),
  tokenHash: z.string().regex(/^[a-f0-9]{64}$/),
  user: z.string().regex(VALIDATORS.username),
  role: z.enum(TOKEN_ROLES),
  mode: z.enum(ACCESS_MODES),
  server: z.string().trim().min(1).optional(),
  label: z.string().trim().max(80).optional(),
  createdAt: z.string().min(1),
  revokedAt: z.string().min(1).optional(),
});

const TokenFileSchema = z.object({
  version: z.literal(1),
  tokens: z.array(StoredTokenSchema),
});

export type StoredToken = z.infer<typeof StoredTokenSchema>;

export interface PublicTokenInfo {
  readonly id: string;
  readonly prefix: string;
  readonly user: string;
  readonly role: TokenRole;
  readonly mode: AccessMode;
  readonly server?: string;
  readonly label?: string;
  readonly createdAt: string;
  readonly revokedAt?: string;
  readonly active: boolean;
}

export interface CreateTokenOptions {
  readonly tokensFile: string;
  readonly user: string;
  readonly role?: TokenRole;
  readonly mode?: AccessMode;
  readonly server?: string;
  readonly label?: string;
}

export interface CreatedTokenResult {
  readonly info: PublicTokenInfo;
  readonly token: string;
}

export function hashToken(rawToken: string): string {
  return createHash('sha256').update(rawToken, 'utf8').digest('hex');
}

export function toPublicTokenInfo(entry: StoredToken): PublicTokenInfo {
  return {
    id: entry.id,
    prefix: entry.prefix,
    user: entry.user,
    role: entry.role,
    mode: entry.mode,
    ...(entry.server ? { server: entry.server } : {}),
    ...(entry.label ? { label: entry.label } : {}),
    createdAt: entry.createdAt,
    ...(entry.revokedAt ? { revokedAt: entry.revokedAt } : {}),
    active: !entry.revokedAt,
  };
}

export function clampAccessMode(requested: AccessMode, ceiling: AccessMode): AccessMode {
  return MODE_RANK[requested] <= MODE_RANK[ceiling] ? requested : ceiling;
}

export function readTokenFile(tokensFile: string): StoredToken[] {
  if (!existsSync(tokensFile)) {
    return [];
  }
  const raw = readFileSync(tokensFile, 'utf8');
  const parsed = TokenFileSchema.safeParse(JSON.parse(raw));
  if (!parsed.success) {
    const detail = parsed.error.issues.map((i) => `${i.path.join('.') || 'root'}: ${i.message}`).join('; ');
    throw new Error(`Invalid tokens file "${tokensFile}": ${detail}`);
  }
  return parsed.data.tokens;
}

function writeTokenFileAtomic(tokensFile: string, tokens: readonly StoredToken[]): void {
  const dir = path.dirname(tokensFile);
  if (!existsSync(dir)) {
    mkdirSync(dir, { recursive: true, mode: 0o750 });
  }
  const tmpPath = `${tokensFile}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`;
  const payload = JSON.stringify({ version: 1, tokens }, null, 2) + '\n';
  writeFileSync(tmpPath, payload, { encoding: 'utf8', mode: 0o640 });
  renameSync(tmpPath, tokensFile);
}

export function createScopedToken(options: CreateTokenOptions): CreatedTokenResult {
  const user = options.user.trim();
  if (!VALIDATORS.username.test(user) || user.includes('..')) {
    throw new Error(`Invalid HestiaCP username "${options.user}".`);
  }
  const role: TokenRole = options.role ?? (user.toLowerCase() === 'admin' ? 'admin' : 'user');
  if (role === 'admin' && user.toLowerCase() !== 'admin') {
    throw new Error('role="admin" may only be issued for user "admin".');
  }
  if (role === 'user' && user.toLowerCase() === 'admin') {
    throw new Error('Use role="admin" when issuing a token for "admin".');
  }

  let mode: AccessMode = options.mode ?? 'readonly';
  if (role === 'user' && mode === 'full') {
    // Non-admin tenant tokens are capped at 'write' (never system/destructive host control).
    mode = 'write';
  }

  const label = options.label?.trim().slice(0, 80) || undefined;
  const server = options.server?.trim() || undefined;
  const rawSecret = `${TOKEN_PREFIX}${randomBytes(32).toString('hex')}`;
  const entry: StoredToken = {
    id: randomBytes(6).toString('hex'),
    prefix: rawSecret.slice(0, 11),
    tokenHash: hashToken(rawSecret),
    user,
    role,
    mode,
    ...(server ? { server } : {}),
    ...(label ? { label } : {}),
    createdAt: new Date().toISOString(),
  };

  const existing = readTokenFile(options.tokensFile);
  existing.push(entry);
  writeTokenFileAtomic(options.tokensFile, existing);

  return {
    info: toPublicTokenInfo(entry),
    token: rawSecret,
  };
}

export function listScopedTokens(tokensFile: string, filterUser?: string): PublicTokenInfo[] {
  const tokens = readTokenFile(tokensFile);
  const lower = filterUser?.trim().toLowerCase();
  return tokens
    .filter((t) => (!lower ? true : t.user.toLowerCase() === lower))
    .map(toPublicTokenInfo);
}

export function revokeScopedToken(
  tokensFile: string,
  tokenId: string,
  ownerUser?: string,
): PublicTokenInfo {
  const tokens = readTokenFile(tokensFile);
  const idx = tokens.findIndex((t) => t.id === tokenId.trim());
  if (idx < 0) {
    throw new Error(`Token "${tokenId}" not found.`);
  }
  const current = tokens[idx]!;
  if (ownerUser && current.user.toLowerCase() !== ownerUser.trim().toLowerCase()) {
    throw new Error(`Token "${tokenId}" does not belong to user "${ownerUser}".`);
  }
  if (!current.revokedAt) {
    tokens[idx] = { ...current, revokedAt: new Date().toISOString() };
    writeTokenFileAtomic(tokensFile, tokens);
  }
  return toPublicTokenInfo(tokens[idx]!);
}

/**
 * Derives a request-scoped LoadedConfig pinned strictly to the authenticated token.
 * Non-admin tokens are always pinned to allowedUsers=[token.user], protectAdmin=true,
 * allowSystemCommands=false, and mode <= 'write'.
 */
export function applyTokenScope(baseConfig: LoadedConfig, token: StoredToken): LoadedConfig {
  const scopedServers = new Map<string, ServerConfig>();

  for (const [id, srv] of baseConfig.servers.entries()) {
    if (token.server && id !== token.server) {
      continue;
    }

    if (token.role === 'user') {
      const targetUser = token.user;
      if (srv.deniedUsers?.some((u) => u.toLowerCase() === targetUser.toLowerCase())) {
        continue;
      }
      if (srv.allowedUsers && !srv.allowedUsers.some((u) => u.toLowerCase() === targetUser.toLowerCase())) {
        continue;
      }
      const effectiveMode = clampAccessMode(clampAccessMode(token.mode, 'write'), srv.mode);
      scopedServers.set(id, {
        ...srv,
        mode: effectiveMode,
        protectAdmin: true,
        allowSystemCommands: false,
        allowedUsers: [targetUser],
      });
    } else {
      const effectiveMode = clampAccessMode(token.mode, srv.mode);
      scopedServers.set(id, {
        ...srv,
        mode: effectiveMode,
      });
    }
  }

  if (scopedServers.size === 0) {
    throw new Error('Authenticated token has no permitted servers in this configuration.');
  }

  const defaultServer =
    token.server && scopedServers.has(token.server)
      ? token.server
      : scopedServers.has(baseConfig.defaultServer)
        ? baseConfig.defaultServer
        : [...scopedServers.keys()][0]!;

  return {
    source: `${baseConfig.source} (token:${token.id})`,
    defaultServer,
    servers: scopedServers,
  };
}

/**
 * Live-reloading SHA-256 Bearer token verifier (reloads automatically when tokensFile mtime changes).
 */
export class TokenStore {
  private readonly tokensFile: string;
  private lastMtimeMs = -1;
  private cached: StoredToken[] = [];

  constructor(tokensFile: string) {
    this.tokensFile = tokensFile;
  }

  private refreshIfNeeded(): void {
    if (!existsSync(this.tokensFile)) {
      this.cached = [];
      this.lastMtimeMs = -1;
      return;
    }
    const st = statSync(this.tokensFile);
    if (st.mtimeMs !== this.lastMtimeMs) {
      this.cached = readTokenFile(this.tokensFile);
      this.lastMtimeMs = st.mtimeMs;
    }
  }

  public verifyBearerToken(rawToken: string): StoredToken | undefined {
    const trimmed = rawToken.trim();
    if (!trimmed.startsWith(TOKEN_PREFIX) || trimmed.length < 20) {
      return undefined;
    }
    this.refreshIfNeeded();
    const candidateBuf = Buffer.from(hashToken(trimmed), 'hex');
    for (const entry of this.cached) {
      if (entry.revokedAt) continue;
      const storedBuf = Buffer.from(entry.tokenHash, 'hex');
      if (storedBuf.length === candidateBuf.length && timingSafeEqual(storedBuf, candidateBuf)) {
        return entry;
      }
    }
    return undefined;
  }
}
