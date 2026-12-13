import { mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { afterEach, describe, expect, it } from 'vitest';
import { loadConfig, type LoadedConfig, type LocalServerConfig } from '../src/config.js';
import { startHttpMcpServer, type RunningHttpServer } from '../src/http.js';
import { evaluateInvocation } from '../src/security.js';
import {
  applyTokenScope,
  createScopedToken,
  listScopedTokens,
  mintSessionToken,
  revokeScopedToken,
  SessionTokenVerifier,
} from '../src/tokens.js';
import { executeViaLocal, type TransportExecutor } from '../src/transport.js';

const tempDirs: string[] = [];
const runningServers: RunningHttpServer[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'hestiacp-mcp-http-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (runningServers.length > 0) {
    const srv = runningServers.pop()!;
    await srv.close();
  }
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

function makeLocalServer(overrides: Partial<LocalServerConfig> = {}): LocalServerConfig {
  return {
    id: 'local',
    transport: 'local',
    useSudo: true,
    binDir: '/usr/local/hestia/bin',
    mode: 'full',
    protectAdmin: true,
    allowSystemCommands: true,
    timeoutMs: 30_000,
    longRunningTimeoutMs: 120_000,
    maxOutputBytes: 1_048_576,
    ...overrides,
  };
}

describe('local transport & tenant system-command isolation', () => {
  it('loads local transport from env vars cleanly', () => {
    const cfg = loadConfig({
      HESTIACP_TRANSPORT: 'local',
      HESTIACP_SERVER_NAME: 'panel-local',
      HESTIACP_MODE: 'write',
      HESTIACP_USE_SUDO: 'true',
    });
    const srv = cfg.servers.get('panel-local');
    expect(srv?.transport).toBe('local');
    expect(srv?.mode).toBe('write');
    expect(srv?.allowSystemCommands).toBe(true);
  });

  it('invokes sudo -n /usr/local/hestia/bin/v-* without a shell', async () => {
    const calls: Array<{ file: string; args: readonly string[] }> = [];
    const srv = makeLocalServer();
    const res = await executeViaLocal(
      srv,
      {
        command: 'v-list-web-domains',
        args: ['alice', 'json'],
        timeoutMs: 5_000,
        maxOutputBytes: 65_536,
        extraSecrets: [],
      },
      async (file, args) => {
        calls.push({ file, args });
        return { exitCode: 0, stdout: '{"alice.example": {}}', stderr: '', truncated: false };
      },
    );
    expect(res.exitCode).toBe(0);
    expect(calls).toEqual([
      { file: 'sudo', args: ['-n', '/usr/local/hestia/bin/v-list-web-domains', 'alice', 'json'] },
    ]);
  });

  it('blocks host/system/admin commands when allowSystemCommands=false', () => {
    const tenantSrv = makeLocalServer({
      mode: 'write',
      allowedUsers: ['alice'],
      allowSystemCommands: false,
    });

    expect(evaluateInvocation(tenantSrv, 'v-list-sys-info', []).ok).toBe(false);
    expect(evaluateInvocation(tenantSrv, 'v-list-firewall', []).ok).toBe(false);
    expect(evaluateInvocation(tenantSrv, 'v-list-access-keys', []).ok).toBe(false);
    expect(evaluateInvocation(tenantSrv, 'v-add-user', ['evil', 'pass', 'e@example.com']).ok).toBe(false);
    expect(evaluateInvocation(tenantSrv, 'v-list-web-domains', ['bob']).ok).toBe(false);

    // Benign PHP/template lookups and own-account operations stay allowed.
    expect(evaluateInvocation(tenantSrv, 'v-list-sys-php', []).ok).toBe(true);
    expect(evaluateInvocation(tenantSrv, 'v-list-web-domains', ['alice']).ok).toBe(true);
    expect(evaluateInvocation(tenantSrv, 'v-add-web-domain', ['alice', 'alice.example']).ok).toBe(true);
  });
});

describe('scoped token store & Streamable HTTP MCP server', () => {
  it('stores only SHA-256 hashes, enforces ownership on revoke, and clamps user tokens', () => {
    const dir = makeTempDir();
    const tokensFile = path.join(dir, 'tokens.json');

    const created = createScopedToken({
      tokensFile,
      user: 'alice',
      mode: 'full', // must clamp to 'write' for non-admin user
      label: 'Claude Desktop',
    });
    expect(created.token.startsWith('hm_')).toBe(true);
    expect(created.info.role).toBe('user');
    expect(created.info.mode).toBe('write');

    // Cleartext token must never be written to disk.
    const rawDisk = readFileSync(tokensFile, 'utf8');
    expect(rawDisk).not.toContain(created.token);

    expect(listScopedTokens(tokensFile, 'alice')).toHaveLength(1);
    expect(listScopedTokens(tokensFile, 'bob')).toHaveLength(0);

    // Another user cannot revoke alice's token.
    expect(() => revokeScopedToken(tokensFile, created.info.id, 'bob')).toThrow(/does not belong/);

    const revoked = revokeScopedToken(tokensFile, created.info.id, 'alice');
    expect(revoked.active).toBe(false);
    expect(revoked.revokedAt).toBeTruthy();

    // Verify applyTokenScope clamps and pins tenant scope.
    const baseCfg: LoadedConfig = {
      source: 'test',
      defaultServer: 'local',
      servers: new Map([['local', makeLocalServer({ mode: 'full' })]]),
    };
    const scoped = applyTokenScope(baseCfg, {
      id: created.info.id,
      prefix: created.info.prefix,
      tokenHash: 'a'.repeat(64),
      user: 'alice',
      role: 'user',
      mode: 'write',
      createdAt: created.info.createdAt,
    });
    const scopedSrv = scoped.servers.get('local')!;
    expect(scopedSrv.allowedUsers).toEqual(['alice']);
    expect(scopedSrv.allowSystemCommands).toBe(false);
    expect(scopedSrv.protectAdmin).toBe(true);
    expect(scopedSrv.mode).toBe('write');

    // Named HestiaCP administrator accounts (ROLE='admin') can explicitly mint admin-role tokens.
    const namedAdmin = createScopedToken({
      tokensFile,
      user: 'opsadmin',
      role: 'admin',
      mode: 'full',
      label: 'Named Admin',
    });
    expect(namedAdmin.info.role).toBe('admin');
    expect(namedAdmin.info.mode).toBe('full');
  });

  it('serves stateless Streamable HTTP MCP with Bearer auth and strict tenant isolation', async () => {
    const dir = makeTempDir();
    const tokensFile = path.join(dir, 'tokens.json');
    const aliceToken = createScopedToken({
      tokensFile,
      user: 'alice',
      mode: 'write',
      label: 'Alice AI',
    });

    const executed: Array<{ command: string; args: readonly string[] }> = [];
    const fakeTransport: TransportExecutor = async (_server, req) => {
      executed.push({ command: req.command, args: req.args });
      if (req.command === 'v-list-web-domains') {
        return {
          exitCode: 0,
          stdout: JSON.stringify({ 'alice.example': { IP: '198.51.100.10' } }),
          stderr: '',
          truncated: false,
          durationMs: 2,
        };
      }
      return { exitCode: 0, stdout: '{}', stderr: '', truncated: false, durationMs: 1 };
    };

    const baseCfg: LoadedConfig = {
      source: 'test',
      defaultServer: 'local',
      servers: new Map([['local', makeLocalServer({ mode: 'full' })]]),
    };

    const running = await startHttpMcpServer(baseCfg, {
      host: '127.0.0.1',
      port: 0,
      endpointPath: '/mcp',
      tokensFile,
      version: '0.2.0-test',
      transportExecutor: fakeTransport,
    });
    runningServers.push(running);

    const baseUrl = `http://127.0.0.1:${running.port}`;

    // Health check requires no auth.
    const healthRes = await fetch(`${baseUrl}/health`);
    expect(healthRes.status).toBe(200);
    expect(await healthRes.json()).toMatchObject({ ok: true, transport: 'streamable-http' });

    // Missing or invalid token returns 401.
    const unauth = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
    });
    expect(unauth.status).toBe(401);

    // Valid scoped MCP client connects cleanly and can manage alice's own domains.
    const client = new Client({ name: 'test-client', version: '1.0.0' });
    const httpTransport = new StreamableHTTPClientTransport(new URL(`${baseUrl}/mcp`), {
      requestInit: {
        headers: { Authorization: `Bearer ${aliceToken.token}` },
      },
    });
    await client.connect(httpTransport);

    const listed = await client.listTools();
    expect(listed.tools.some((t) => t.name === 'hestia_web')).toBe(true);

    const ownDomains = await client.callTool({
      name: 'hestia_web',
      arguments: { action: 'list', user: 'alice' },
    });
    expect(ownDomains.isError).toBeFalsy();
    expect(JSON.stringify(ownDomains.content)).toContain('alice.example');

    // Cross-tenant attempt against bob MUST be refused without executing any command.
    const crossTenant = await client.callTool({
      name: 'hestia_web',
      arguments: { action: 'list', user: 'bob' },
    });
    expect(crossTenant.isError).toBe(true);
    expect(JSON.stringify(crossTenant.content)).toContain('SCOPE_DENIED');

    // Host system info MUST be refused for non-admin tenant token.
    const sysInfo = await client.callTool({
      name: 'hestia_system',
      arguments: { action: 'info' },
    });
    expect(sysInfo.isError).toBe(true);
    expect(JSON.stringify(sysInfo.content)).toContain('SCOPE_DENIED');

    expect(executed).toHaveLength(1);
    await client.close();

    // Revoking the token takes effect immediately without restarting the server.
    revokeScopedToken(tokensFile, aliceToken.info.id, 'alice');
    const afterRevoke = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${aliceToken.token}`,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
    });
    expect(afterRevoke.status).toBe(401);
  });

  it('refuses non-loopback HTTP bind unless allowRemoteBind is explicitly enabled', async () => {
    const dir = makeTempDir();
    const baseCfg: LoadedConfig = {
      source: 'test',
      defaultServer: 'local',
      servers: new Map([['local', makeLocalServer()]]),
    };
    await expect(
      startHttpMcpServer(baseCfg, {
        host: '0.0.0.0',
        port: 0,
        tokensFile: path.join(dir, 'tokens.json'),
      }),
    ).rejects.toThrow(/non-loopback/);
  });

  it('mints, verifies, clamps, expires, and rotates stateless HMAC session tokens (hms_)', async () => {
    const dir = makeTempDir();
    const tokensFile = path.join(dir, 'tokens.json');
    const sessionKeyFile = path.join(dir, 'session-hmac.key');
    writeFileSync(sessionKeyFile, 'a'.repeat(64) + '\n', { mode: 0o600 });

    const shortKeyFile = path.join(dir, 'short.key');
    writeFileSync(shortKeyFile, 'too-short', { mode: 0o600 });
    expect(() =>
      mintSessionToken({ sessionKeyFile: shortKeyFile, user: 'alice', mode: 'readonly' }),
    ).toThrow(/at least 32 bytes/);

    expect(() =>
      mintSessionToken({ sessionKeyFile, user: 'admin', role: 'user', mode: 'readonly' }),
    ).toThrow(/role="admin"/);

    const nowMs = 1_800_000_000_000;
    const aliceSession = mintSessionToken({
      sessionKeyFile,
      user: 'alice',
      role: 'user',
      mode: 'full', // must clamp to 'write'
      ttlSeconds: 120,
      nowMs,
    });
    expect(aliceSession.token.startsWith('hms_')).toBe(true);
    expect(aliceSession.info.role).toBe('user');
    expect(aliceSession.info.mode).toBe('write');
    expect(aliceSession.info.ttlSeconds).toBe(120);

    const verifier = new SessionTokenVerifier(sessionKeyFile);
    const verified = verifier.verifySessionToken(aliceSession.token, nowMs + 10_000);
    expect(verified?.user).toBe('alice');
    expect(verified?.role).toBe('user');
    expect(verified?.mode).toBe('write');

    // Expired token is rejected.
    expect(verifier.verifySessionToken(aliceSession.token, nowMs + 121_000)).toBeUndefined();

    // Tampered token is rejected.
    const tampered = `${aliceSession.token.slice(0, -4)}XXXX`;
    expect(verifier.verifySessionToken(tampered, nowMs + 10_000)).toBeUndefined();

    // Live HTTP MCP server with sessionKeyFile accepts hms_ tokens and enforces strict tenant isolation.
    const fakeTransport: TransportExecutor = async (_server, req) => ({
      exitCode: 0,
      stdout: req.command === 'v-list-web-domains' ? JSON.stringify({ 'alice.example': {} }) : '{}',
      stderr: '',
      truncated: false,
      durationMs: 1,
    });
    const baseCfg: LoadedConfig = {
      source: 'test',
      defaultServer: 'local',
      servers: new Map([['local', makeLocalServer({ mode: 'full' })]]),
    };

    const runningWithSession = await startHttpMcpServer(baseCfg, {
      host: '127.0.0.1',
      port: 0,
      endpointPath: '/mcp',
      tokensFile,
      sessionKeyFile,
      version: '0.2.0-test',
      transportExecutor: fakeTransport,
    });
    runningServers.push(runningWithSession);

    const liveSession = mintSessionToken({
      sessionKeyFile,
      user: 'alice',
      role: 'user',
      mode: 'write',
      ttlSeconds: 300,
    });

    // Works directly via stateless Streamable HTTP JSON-RPC POST (tools/list + tools/call).
    const listRes = await fetch(`http://127.0.0.1:${runningWithSession.port}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        Authorization: `Bearer ${liveSession.token}`,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
    });
    expect(listRes.status).toBe(200);
    const listJson = (await listRes.json()) as { result?: { tools?: Array<{ name: string }> } };
    expect(listJson.result?.tools?.some((t) => t.name === 'hestia_web')).toBe(true);

    // Own-user web domain read succeeds; cross-tenant read is refused with SCOPE_DENIED.
    const ownCall = await fetch(`http://127.0.0.1:${runningWithSession.port}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        Authorization: `Bearer ${liveSession.token}`,
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: { name: 'hestia_web', arguments: { action: 'list', user: 'alice' } },
      }),
    });
    expect(ownCall.status).toBe(200);
    expect(await ownCall.text()).toContain('alice.example');

    const crossCall = await fetch(`http://127.0.0.1:${runningWithSession.port}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        Authorization: `Bearer ${liveSession.token}`,
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'hestia_web', arguments: { action: 'list', user: 'bob' } },
      }),
    });
    expect(crossCall.status).toBe(200);
    expect(await crossCall.text()).toContain('SCOPE_DENIED');

    // Rotating the key file immediately invalidates old session tokens without restarting the server.
    writeFileSync(sessionKeyFile, 'b'.repeat(64) + '\n', { mode: 0o600 });
    const future = new Date(Date.now() + 5_000);
    utimesSync(sessionKeyFile, future, future);
    const afterRotate = await fetch(`http://127.0.0.1:${runningWithSession.port}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        Authorization: `Bearer ${liveSession.token}`,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'tools/list', params: {} }),
    });
    expect(afterRotate.status).toBe(401);

    // Server started WITHOUT sessionKeyFile rejects hms_ tokens cleanly.
    const runningWithoutSession = await startHttpMcpServer(baseCfg, {
      host: '127.0.0.1',
      port: 0,
      endpointPath: '/mcp',
      tokensFile,
      version: '0.2.0-test',
      transportExecutor: fakeTransport,
    });
    runningServers.push(runningWithoutSession);
    const freshAfterRotate = mintSessionToken({
      sessionKeyFile,
      user: 'alice',
      role: 'user',
      mode: 'readonly',
    });
    const rejected = await fetch(`http://127.0.0.1:${runningWithoutSession.port}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        Authorization: `Bearer ${freshAfterRotate.token}`,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 5, method: 'tools/list', params: {} }),
    });
    expect(rejected.status).toBe(401);

    // Corrupt tokens.json must fail closed (401) without crashing the HTTP server.
    writeFileSync(tokensFile, '{corrupt-json', { mode: 0o600 });
    const afterCorrupt = await fetch(`http://127.0.0.1:${runningWithoutSession.port}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        Authorization: 'Bearer hm_0123456789abcdef0123456789abcdef',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 6, method: 'tools/list', params: {} }),
    });
    expect(afterCorrupt.status).toBe(401);
  });
});
