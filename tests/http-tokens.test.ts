import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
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
  revokeScopedToken,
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
});
