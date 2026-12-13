import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { z } from 'zod';
import { ACCESS_MODES, type AccessMode, type LoadedConfig, type ServerConfig } from './config.js';
import { VALIDATORS } from './security.js';

export const TOKEN_PREFIX = 'hm_';
export const SESSION_TOKEN_PREFIX = 'hms_';
export const DEFAULT_SESSION_TTL_SECONDS = 300;
export const MIN_SESSION_TTL_SECONDS = 10;
export const MAX_SESSION_TTL_SECONDS = 900;
const SESSION_SIGNING_CONTEXT = 'hestiacp-mcp-session-v1.';
const MIN_SESSION_KEY_BYTES = 32;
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
  private lastFileSig = '';
  private cached: StoredToken[] = [];

  constructor(tokensFile: string) {
    this.tokensFile = tokensFile;
  }

  private refreshIfNeeded(): void {
    if (!existsSync(this.tokensFile)) {
      this.cached = [];
      this.lastFileSig = '';
      return;
    }
    const st = statSync(this.tokensFile);
    const sig = `${st.ino}:${st.size}:${st.mtimeMs}`;
    if (sig !== this.lastFileSig) {
      try {
        this.cached = readTokenFile(this.tokensFile);
        this.lastFileSig = sig;
      } catch (err) {
        // Fail closed on corrupt/unreadable token store without crashing the HTTP daemon.
        this.cached = [];
        this.lastFileSig = '';
        process.stderr.write(
          `[hestiacp-mcp] Failed to reload tokens file "${this.tokensFile}": ${err instanceof Error ? err.message : String(err)}\n`,
        );
      }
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

const SessionTokenPayloadSchema = z.object({
  v: z.literal(1),
  u: z.string().regex(VALIDATORS.username),
  r: z.enum(TOKEN_ROLES),
  m: z.enum(ACCESS_MODES),
  s: z.string().trim().min(1).optional(),
  iat: z.number().int().positive(),
  exp: z.number().int().positive(),
  jti: z.string().regex(/^[a-f0-9]{16}$/),
});

export interface MintSessionTokenOptions {
  readonly sessionKeyFile: string;
  readonly user: string;
  readonly role?: TokenRole;
  readonly mode?: AccessMode;
  readonly server?: string;
  readonly ttlSeconds?: number;
  readonly nowMs?: number;
}

export interface SessionTokenInfo {
  readonly id: string;
  readonly user: string;
  readonly role: TokenRole;
  readonly mode: AccessMode;
  readonly server?: string;
  readonly issuedAt: string;
  readonly expiresAt: string;
  readonly ttlSeconds: number;
}

export interface MintedSessionTokenResult {
  readonly info: SessionTokenInfo;
  readonly token: string;
}

export function readSessionKeyFile(keyFile: string): Buffer {
  if (!existsSync(keyFile)) {
    throw new Error(`Session signing key file "${keyFile}" does not exist.`);
  }
  const raw = readFileSync(keyFile, 'utf8').trim();
  const keyBuf = Buffer.from(raw, 'utf8');
  if (keyBuf.byteLength < MIN_SESSION_KEY_BYTES) {
    throw new Error(
      `Session signing key file "${keyFile}" must contain at least ${MIN_SESSION_KEY_BYTES} bytes.`,
    );
  }
  return keyBuf;
}

function signSessionPayload(key: Buffer, payloadB64: string): Buffer {
  return createHmac('sha256', key)
    .update(`${SESSION_SIGNING_CONTEXT}${payloadB64}`, 'utf8')
    .digest();
}

/**
 * Mints a stateless, short-lived HMAC-SHA256 Bearer session token (`hms_...`)
 * for local web-panel integrations without writing to tokens.json.
 */
export function mintSessionToken(options: MintSessionTokenOptions): MintedSessionTokenResult {
  const user = options.user.trim();
  if (!VALIDATORS.username.test(user) || user.includes('..')) {
    throw new Error(`Invalid HestiaCP username "${options.user}".`);
  }
  const role: TokenRole = options.role ?? (user.toLowerCase() === 'admin' ? 'admin' : 'user');
  if (role === 'user' && user.toLowerCase() === 'admin') {
    throw new Error('Use role="admin" when issuing a session token for "admin".');
  }

  let mode: AccessMode = options.mode ?? 'readonly';
  if (role === 'user' && mode === 'full') {
    mode = 'write';
  }

  const rawTtl = options.ttlSeconds ?? DEFAULT_SESSION_TTL_SECONDS;
  if (!Number.isSafeInteger(rawTtl) || rawTtl < MIN_SESSION_TTL_SECONDS || rawTtl > MAX_SESSION_TTL_SECONDS) {
    throw new Error(
      `Invalid session TTL "${rawTtl}". Expected integer between ${MIN_SESSION_TTL_SECONDS} and ${MAX_SESSION_TTL_SECONDS} seconds.`,
    );
  }

  const key = readSessionKeyFile(options.sessionKeyFile);
  const nowSec = Math.floor((options.nowMs ?? Date.now()) / 1000);
  const expSec = nowSec + rawTtl;
  const server = options.server?.trim() || undefined;
  const jti = randomBytes(8).toString('hex');

  const payload = {
    v: 1 as const,
    u: user,
    r: role,
    m: mode,
    ...(server ? { s: server } : {}),
    iat: nowSec,
    exp: expSec,
    jti,
  };

  const payloadB64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sigB64 = signSessionPayload(key, payloadB64).toString('base64url');
  const token = `${SESSION_TOKEN_PREFIX}${payloadB64}.${sigB64}`;

  return {
    token,
    info: {
      id: jti.slice(0, 12),
      user,
      role,
      mode,
      ...(server ? { server } : {}),
      issuedAt: new Date(nowSec * 1000).toISOString(),
      expiresAt: new Date(expSec * 1000).toISOString(),
      ttlSeconds: rawTtl,
    },
  };
}

/**
 * Live-reloading HMAC-SHA256 verifier for short-lived `hms_...` session tokens.
 */
export class SessionTokenVerifier {
  private readonly keyFile: string;
  private lastFileSig = '';
  private cachedKey: Buffer | undefined;

  constructor(keyFile: string) {
    this.keyFile = keyFile;
  }

  private getKey(): Buffer | undefined {
    if (!existsSync(this.keyFile)) {
      this.cachedKey = undefined;
      this.lastFileSig = '';
      return undefined;
    }
    const st = statSync(this.keyFile);
    const sig = `${st.ino}:${st.size}:${st.mtimeMs}`;
    if (sig !== this.lastFileSig || !this.cachedKey) {
      try {
        this.cachedKey = readSessionKeyFile(this.keyFile);
        this.lastFileSig = sig;
      } catch {
        this.cachedKey = undefined;
        this.lastFileSig = '';
        return undefined;
      }
    }
    return this.cachedKey;
  }

  public verifySessionToken(rawToken: string, nowMs = Date.now()): StoredToken | undefined {
    const trimmed = rawToken.trim();
    if (!trimmed.startsWith(SESSION_TOKEN_PREFIX)) {
      return undefined;
    }
    const body = trimmed.slice(SESSION_TOKEN_PREFIX.length);
    const dotIdx = body.indexOf('.');
    if (dotIdx <= 0 || dotIdx !== body.lastIndexOf('.')) {
      return undefined;
    }
    const payloadB64 = body.slice(0, dotIdx);
    const sigB64 = body.slice(dotIdx + 1);
    if (!payloadB64 || !sigB64) {
      return undefined;
    }

    const key = this.getKey();
    if (!key) {
      return undefined;
    }

    let providedSig: Buffer;
    try {
      providedSig = Buffer.from(sigB64, 'base64url');
    } catch {
      return undefined;
    }
    const expectedSig = signSessionPayload(key, payloadB64);
    if (providedSig.byteLength !== expectedSig.byteLength || !timingSafeEqual(providedSig, expectedSig)) {
      return undefined;
    }

    let parsedRaw: unknown;
    try {
      parsedRaw = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
    } catch {
      return undefined;
    }

    const parsed = SessionTokenPayloadSchema.safeParse(parsedRaw);
    if (!parsed.success) {
      return undefined;
    }

    const { u, r, m, s, iat, exp, jti } = parsed.data;
    if (u.includes('..')) {
      return undefined;
    }
    if (r === 'user' && u.toLowerCase() === 'admin') {
      return undefined;
    }

    const nowSec = Math.floor(nowMs / 1000);
    if (exp <= nowSec || iat > nowSec + 30 || exp - iat > MAX_SESSION_TTL_SECONDS) {
      return undefined;
    }

    const effectiveMode: AccessMode = r === 'user' && m === 'full' ? 'write' : m;
    return {
      id: jti.slice(0, 12),
      prefix: trimmed.slice(0, 11),
      tokenHash: hashToken(trimmed),
      user: u,
      role: r,
      mode: effectiveMode,
      ...(s ? { server: s } : {}),
      createdAt: new Date(iat * 1000).toISOString(),
    };
  }
}
