import { Client } from '@modelcontextprotocol/client';
import { InMemoryTransport } from '@modelcontextprotocol/server';
import { describe, expect, it } from 'vitest';
import type { LoadedConfig } from '../src/config.js';
import { HestiaExecutor } from '../src/executor.js';
import { REDACTED } from '../src/security.js';
import { createHestiaServer } from '../src/server.js';
import type { TransportExecutor } from '../src/transport.js';

function makeTestHarness() {
  const calls: Array<{ serverId: string; command: string; args: readonly string[] }> = [];

  const config: LoadedConfig = {
    source: 'test',
    defaultServer: 'panel1',
    servers: new Map([
      [
        'panel1',
        {
          id: 'panel1',
          transport: 'api',
          url: 'https://panel1.example.com:8083',
          accessKey: 'ak-panel1-secret',
          secretKey: 'sk-panel1-secret',
          allowSelfSignedTls: false,
          allowInsecureHttp: false,
          mode: 'write',
          protectAdmin: true,
          timeoutMs: 30_000,
          longRunningTimeoutMs: 300_000,
          maxOutputBytes: 1_048_576,
        },
      ],
      [
        'panel2',
        {
          id: 'panel2',
          transport: 'ssh',
          host: 'panel2.example.com',
          user: 'hestia-mcp',
          useSudo: true,
          strictHostKeyChecking: 'yes',
          binDir: '/usr/local/hestia/bin',
          mode: 'full',
          protectAdmin: true,
          timeoutMs: 30_000,
          longRunningTimeoutMs: 300_000,
          maxOutputBytes: 1_048_576,
        },
      ],
    ]),
  };

  const mockTransport: TransportExecutor = async (server, req) => {
    calls.push({ serverId: server.id, command: req.command, args: req.args });
    if (req.command === 'v-list-sys-info') {
      return {
        exitCode: 0,
        stdout: JSON.stringify({ [server.id]: { HOSTNAME: `${server.id}.example.com`, HESTIA: '1.9.4' } }),
        stderr: '',
        truncated: false,
        durationMs: 12,
      };
    }
    if (req.command === 'v-list-web-domain-ssl') {
      return {
        exitCode: 0,
        stdout: JSON.stringify({
          'example.com': {
            CRT: 'PUBLIC_CERT',
            KEY: 'PRIVATE_KEY_SHOULD_NOT_LEAK',
          },
        }),
        stderr: '',
        truncated: false,
        durationMs: 9,
      };
    }
    return {
      exitCode: 0,
      stdout: '',
      stderr: '',
      truncated: false,
      durationMs: 10,
    };
  };

  const executor = new HestiaExecutor(config, mockTransport);
  const mcpServer = createHestiaServer(executor, '0.1.0-test');
  return { calls, mcpServer };
}

async function connectClient(mcpServer: ReturnType<typeof createHestiaServer>) {
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await mcpServer.connect(serverTransport);
  const client = new Client({ name: 'test-client', version: '1.0.0' });
  await client.connect(clientTransport);
  return {
    client,
    close: async () => {
      await client.close();
      await mcpServer.close();
    },
  };
}

function parseTextResult(res: Awaited<ReturnType<Client['callTool']>>): Record<string, unknown> {
  const content = (res.content as Array<{ type: string; text?: string }>) ?? [];
  return JSON.parse(content[0]?.text ?? '{}') as Record<string, unknown>;
}

describe('MCP server end-to-end tools', () => {
  it('registers exactly 11 lean native HestiaCP tools', async () => {
    const { mcpServer } = makeTestHarness();
    const { client, close } = await connectClient(mcpServer);
    try {
      const list = await client.listTools();
      const names = list.tools.map((t) => t.name).sort();
      expect(names).toEqual([
        'hestia_backups',
        'hestia_catalog',
        'hestia_cron',
        'hestia_databases',
        'hestia_dns',
        'hestia_mail',
        'hestia_run',
        'hestia_servers',
        'hestia_system',
        'hestia_users',
        'hestia_web',
      ]);
    } finally {
      await close();
    }
  });

  it('lists and pings multi-server fleet via hestia_servers', async () => {
    const { mcpServer, calls } = makeTestHarness();
    const { client, close } = await connectClient(mcpServer);
    try {
      const res = await client.callTool({ name: 'hestia_servers', arguments: { ping: true } });
      const body = parseTextResult(res);
      expect(body.ok).toBe(true);
      expect(body.count).toBe(2);
      expect(calls.map((c) => `${c.serverId}:${c.command}`)).toEqual([
        'panel1:v-list-sys-info',
        'panel2:v-list-sys-info',
      ]);
    } finally {
      await close();
    }
  });

  it('uses native HestiaCP web/template/SSL commands and redacts SSL private keys', async () => {
    const { mcpServer, calls } = makeTestHarness();
    const { client, close } = await connectClient(mcpServer);
    try {
      // Native PHP-FPM backend template change (never raw nginx config edits)
      const phpRes = await client.callTool({
        name: 'hestia_web',
        arguments: {
          server: 'panel1',
          action: 'change_backend_tpl',
          user: 'alice',
          domain: 'example.com',
          template: 'PHP-8_3',
          restart: 'yes',
        },
      });
      expect(parseTextResult(phpRes).ok).toBe(true);
      expect(calls[0]).toEqual({
        serverId: 'panel1',
        command: 'v-change-web-domain-backend-tpl',
        args: ['alice', 'example.com', 'PHP-8_3', 'yes'],
      });

      // Let's Encrypt with includeMail=yes fills empty aliases slot properly
      const leRes = await client.callTool({
        name: 'hestia_web',
        arguments: {
          action: 'add_letsencrypt',
          user: 'alice',
          domain: 'example.com',
          includeMail: 'yes',
        },
      });
      expect(parseTextResult(leRes).ok).toBe(true);
      expect(calls[1]).toEqual({
        serverId: 'panel1',
        command: 'v-add-letsencrypt-domain',
        args: ['alice', 'example.com', '', 'yes'],
      });

      // SSL read forces JSON and redacts private key
      const sslRes = await client.callTool({
        name: 'hestia_web',
        arguments: { action: 'ssl', user: 'alice', domain: 'example.com' },
      });
      const sslBody = parseTextResult(sslRes);
      expect(sslBody.ok).toBe(true);
      const data = sslBody.data as Record<string, Record<string, string>>;
      expect(data['example.com']!.CRT).toBe('PUBLIC_CERT');
      expect(data['example.com']!.KEY).toBe(REDACTED);
    } finally {
      await close();
    }
  });

  it('enforces per-server mode, dryRun, and confirm=true for destructive/system actions', async () => {
    const { mcpServer, calls } = makeTestHarness();
    const { client, close } = await connectClient(mcpServer);
    try {
      // Delete is denied on panel1 (mode=write)
      const denied = await client.callTool({
        name: 'hestia_web',
        arguments: { server: 'panel1', action: 'delete', user: 'alice', domain: 'example.com' },
      });
      expect(denied.isError).toBe(true);
      expect(String(parseTextResult(denied).error)).toContain('MODE_DENIED');

      // Delete on panel2 (mode=full) requires confirm=true first
      const needsConfirm = await client.callTool({
        name: 'hestia_web',
        arguments: { server: 'panel2', action: 'delete', user: 'alice', domain: 'example.com' },
      });
      expect(needsConfirm.isError).toBe(true);
      expect(parseTextResult(needsConfirm).requiresConfirm).toBe(true);
      expect(calls).toHaveLength(0);

      // With confirm=true on panel2, it executes
      const confirmed = await client.callTool({
        name: 'hestia_web',
        arguments: {
          server: 'panel2',
          action: 'delete',
          user: 'alice',
          domain: 'example.com',
          confirm: true,
        },
      });
      expect(parseTextResult(confirmed).ok).toBe(true);
      expect(calls[0]).toEqual({
        serverId: 'panel2',
        command: 'v-delete-web-domain',
        args: ['alice', 'example.com'],
      });

      // dryRun on password change never executes and redacts password in preview
      const dry = await client.callTool({
        name: 'hestia_users',
        arguments: {
          server: 'panel1',
          action: 'change_password',
          user: 'alice',
          password: 'TopSecretPassword123!',
          dryRun: true,
        },
      });
      const dryBody = parseTextResult(dry);
      expect(dryBody.ok).toBe(true);
      expect(dryBody.dryRun).toBe(true);
      expect(String(dryBody.preview)).toContain(REDACTED);
      expect(String(dryBody.preview)).not.toContain('TopSecretPassword123!');
      expect(calls).toHaveLength(1);
    } finally {
      await close();
    }
  });

  it('supports system status checks, web logs with default lines, scoped directory listing, and disk refreshes', async () => {
    const { mcpServer, calls } = makeTestHarness();
    const { client, close } = await connectClient(mcpServer);
    try {
      // Plain-text system status command sends zero args (matches sudoers "")
      const diskRes = await client.callTool({
        name: 'hestia_system',
        arguments: { server: 'panel2', action: 'disk_status' },
      });
      expect(parseTextResult(diskRes).ok).toBe(true);
      expect(calls[0]).toEqual({
        serverId: 'panel2',
        command: 'v-list-sys-disk-status',
        args: [],
      });

      // Web error_log passes default 70 lines + autoJson
      const logRes = await client.callTool({
        name: 'hestia_web',
        arguments: { server: 'panel1', action: 'error_log', user: 'alice', domain: 'example.com' },
      });
      expect(parseTextResult(logRes).ok).toBe(true);
      expect(calls[1]).toEqual({
        serverId: 'panel1',
        command: 'v-list-web-domain-errorlog',
        args: ['alice', 'example.com', '70', 'json'],
      });

      // Direct hestia_run without LINES fills default '70' before 'json' so Hestia tail never breaks
      const rawLogRes = await client.callTool({
        name: 'hestia_run',
        arguments: {
          server: 'panel1',
          command: 'v-list-web-domain-accesslog',
          args: ['alice', 'example.com'],
        },
      });
      expect(parseTextResult(rawLogRes).ok).toBe(true);
      expect(calls[2]).toEqual({
        serverId: 'panel1',
        command: 'v-list-web-domain-accesslog',
        args: ['alice', 'example.com', '70', 'json'],
      });

      // Relative directory under hestia_users list_directory normalizes to /home/<user>/...
      const dirRes = await client.callTool({
        name: 'hestia_users',
        arguments: {
          server: 'panel2',
          action: 'list_directory',
          user: 'opshelp',
          directory: 'web/mwp.opshelp.com/private',
        },
      });
      expect(parseTextResult(dirRes).ok).toBe(true);
      expect(calls[3]).toEqual({
        serverId: 'panel2',
        command: 'v-list-fs-directory',
        args: ['opshelp', '/home/opshelp/web/mwp.opshelp.com/private'],
      });

      // Disk usage recalculation works in write mode
      const updateDiskRes = await client.callTool({
        name: 'hestia_users',
        arguments: { server: 'panel1', action: 'update_disk', user: 'opshelp' },
      });
      expect(parseTextResult(updateDiskRes).ok).toBe(true);
      expect(calls[4]).toEqual({
        serverId: 'panel1',
        command: 'v-update-user-disk',
        args: ['opshelp'],
      });
    } finally {
      await close();
    }
  });
});
