#!/usr/bin/env node

import { readFileSync } from 'node:fs';
import { StdioServerTransport } from '@modelcontextprotocol/server/stdio';
import { ACCESS_MODES, loadConfig, summarizeServer, type AccessMode } from './config.js';
import { HestiaExecutor } from './executor.js';
import {
  DEFAULT_HTTP_HOST,
  DEFAULT_HTTP_PATH,
  DEFAULT_HTTP_PORT,
  startHttpMcpServer,
} from './http.js';
import { createHestiaServer } from './server.js';
import { generateSudoers } from './sudoers.js';
import {
  createScopedToken,
  DEFAULT_SESSION_TTL_SECONDS,
  listScopedTokens,
  mintSessionToken,
  revokeScopedToken,
  TOKEN_ROLES,
  type TokenRole,
} from './tokens.js';

function readVersion(): string {
  try {
    const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as {
      version?: string;
    };
    return pkg.version ?? '0.1.0';
  } catch {
    return '0.1.0';
  }
}

function parseFlag(argv: readonly string[], name: string): string | undefined {
  const idx = argv.indexOf(name);
  if (idx >= 0 && idx + 1 < argv.length) {
    return argv[idx + 1];
  }
  const prefix = `${name}=`;
  const eq = argv.find((a) => a.startsWith(prefix));
  return eq ? eq.slice(prefix.length) : undefined;
}

function parseModeFlag(raw: string | undefined, fallback: AccessMode): AccessMode {
  const mode = (raw ?? fallback).trim().toLowerCase();
  if (!ACCESS_MODES.includes(mode as AccessMode)) {
    throw new Error(`Invalid --mode "${mode}". Expected: ${ACCESS_MODES.join(', ')}.`);
  }
  return mode as AccessMode;
}

function resolveTokensFile(argv: readonly string[]): string {
  const value = (parseFlag(argv, '--tokens-file') ?? process.env.HESTIACP_TOKENS_FILE ?? '').trim();
  if (!value) {
    throw new Error('Missing --tokens-file <path> (or HESTIACP_TOKENS_FILE env var).');
  }
  return value;
}

function resolveOptionalSessionKeyFile(argv: readonly string[]): string | undefined {
  const value = (parseFlag(argv, '--session-key-file') ?? process.env.HESTIACP_SESSION_KEY_FILE ?? '').trim();
  return value || undefined;
}

function resolveSessionKeyFile(argv: readonly string[]): string {
  const value = resolveOptionalSessionKeyFile(argv);
  if (!value) {
    throw new Error('Missing --session-key-file <path> (or HESTIACP_SESSION_KEY_FILE env var).');
  }
  return value;
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);

  if (argv.includes('--help') || argv.includes('-h')) {
    process.stdout.write(
      [
        'hestiacp-mcp — Lightweight, native, multi-server MCP server for HestiaCP',
        '',
        'Usage:',
        '  hestiacp-mcp                                           Start MCP server over stdio',
        '  hestiacp-mcp --http --tokens-file <path> [options]     Start stateless Streamable HTTP MCP server',
        '  hestiacp-mcp --check                                   Validate config and list servers',
        '  hestiacp-mcp --print-sudoers [--user U] [--mode M]     Print minimal v-* sudoers policy',
        '  hestiacp-mcp --create-token --user U --tokens-file P   Mint a scoped Bearer token (shown once)',
        '  hestiacp-mcp --list-tokens --tokens-file P [--user U]  List scoped tokens (metadata only)',
        '  hestiacp-mcp --revoke-token ID --tokens-file P         Revoke a scoped Bearer token',
        '  hestiacp-mcp --mint-session-token --user U --session-key-file P',
        '                                                         Mint a short-lived HMAC session token (hms_...)',
        '',
        'HTTP options:',
        `  --host <ip>               Bind address (default: ${DEFAULT_HTTP_HOST}, loopback-only unless --allow-remote-bind)`,
        `  --port <num>              Port (default: ${DEFAULT_HTTP_PORT})`,
        `  --path <path>             MCP endpoint path (default: ${DEFAULT_HTTP_PATH})`,
        '  --tokens-file <path>      Path to SHA-256 hashed tokens JSON (or HESTIACP_TOKENS_FILE)',
        '  --session-key-file <path> Optional HMAC signing key file for short-lived hms_ session tokens',
        '',
        'Token options:',
        '  --user <name>             HestiaCP username the token is pinned to',
        '  --role <user|admin>       Token role (default: user, or admin if --user admin)',
        '  --mode <mode>             readonly (default) | write | full (non-admin tokens cap at write)',
        '  --server <id>             Optional server ID restriction',
        '  --label <text>            Optional human label (max 80 chars)',
        `  --ttl <seconds>           Session token TTL (default: ${DEFAULT_SESSION_TTL_SECONDS}, range 10-900)`,
      ].join('\n') + '\n',
    );
    return;
  }

  if (argv.includes('--print-sudoers')) {
    const user = parseFlag(argv, '--user') ?? 'hestia-mcp';
    const mode = parseModeFlag(parseFlag(argv, '--mode'), 'readonly');
    const binDir = parseFlag(argv, '--bin-dir');
    process.stdout.write(generateSudoers({ user, mode, ...(binDir ? { binDir } : {}) }));
    return;
  }

  if (argv.includes('--mint-session-token')) {
    const sessionKeyFile = resolveSessionKeyFile(argv);
    const user = parseFlag(argv, '--user');
    if (!user) {
      throw new Error('--mint-session-token requires --user <hestia-username>.');
    }
    const rawRole = parseFlag(argv, '--role')?.trim().toLowerCase();
    if (rawRole && !TOKEN_ROLES.includes(rawRole as TokenRole)) {
      throw new Error(`Invalid --role "${rawRole}". Expected: ${TOKEN_ROLES.join(', ')}.`);
    }
    const mode = parseModeFlag(parseFlag(argv, '--mode'), 'readonly');
    const server = parseFlag(argv, '--server');
    const rawTtl = parseFlag(argv, '--ttl');
    const ttlSeconds = rawTtl !== undefined ? Number(rawTtl) : DEFAULT_SESSION_TTL_SECONDS;
    const minted = mintSessionToken({
      sessionKeyFile,
      user,
      ...(rawRole ? { role: rawRole as TokenRole } : {}),
      mode,
      ...(server ? { server } : {}),
      ttlSeconds,
    });
    process.stdout.write(`${JSON.stringify({ ok: true, ...minted.info, token: minted.token }, null, 2)}\n`);
    return;
  }

  if (argv.includes('--create-token')) {
    const tokensFile = resolveTokensFile(argv);
    const user = parseFlag(argv, '--user');
    if (!user) {
      throw new Error('--create-token requires --user <hestia-username>.');
    }
    const rawRole = parseFlag(argv, '--role')?.trim().toLowerCase();
    if (rawRole && !TOKEN_ROLES.includes(rawRole as TokenRole)) {
      throw new Error(`Invalid --role "${rawRole}". Expected: ${TOKEN_ROLES.join(', ')}.`);
    }
    const mode = parseModeFlag(parseFlag(argv, '--mode'), 'readonly');
    const server = parseFlag(argv, '--server');
    const label = parseFlag(argv, '--label');
    const created = createScopedToken({
      tokensFile,
      user,
      ...(rawRole ? { role: rawRole as TokenRole } : {}),
      mode,
      ...(server ? { server } : {}),
      ...(label ? { label } : {}),
    });
    process.stdout.write(`${JSON.stringify({ ok: true, ...created.info, token: created.token }, null, 2)}\n`);
    return;
  }

  if (argv.includes('--list-tokens')) {
    const tokensFile = resolveTokensFile(argv);
    const user = parseFlag(argv, '--user');
    const tokens = listScopedTokens(tokensFile, user);
    process.stdout.write(`${JSON.stringify({ ok: true, count: tokens.length, tokens }, null, 2)}\n`);
    return;
  }

  const revokeId = parseFlag(argv, '--revoke-token');
  if (revokeId !== undefined) {
    const tokensFile = resolveTokensFile(argv);
    const user = parseFlag(argv, '--user');
    const revoked = revokeScopedToken(tokensFile, revokeId, user);
    process.stdout.write(`${JSON.stringify({ ok: true, token: revoked }, null, 2)}\n`);
    return;
  }

  const config = loadConfig();

  if (argv.includes('--check')) {
    const summary = {
      ok: true,
      source: config.source,
      defaultServer: config.defaultServer,
      servers: [...config.servers.values()].map(summarizeServer),
    };
    process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
    return;
  }

  const version = readVersion();

  if (argv.includes('--http')) {
    const tokensFile = resolveTokensFile(argv);
    const sessionKeyFile = resolveOptionalSessionKeyFile(argv);
    const host = parseFlag(argv, '--host') ?? process.env.HESTIACP_HTTP_HOST ?? DEFAULT_HTTP_HOST;
    const rawPort = parseFlag(argv, '--port') ?? process.env.HESTIACP_HTTP_PORT;
    const port = rawPort ? Number(rawPort) : DEFAULT_HTTP_PORT;
    if (!Number.isSafeInteger(port) || port < 1 || port > 65535) {
      throw new Error(`Invalid --port "${rawPort}".`);
    }
    const endpointPath = parseFlag(argv, '--path') ?? process.env.HESTIACP_HTTP_PATH ?? DEFAULT_HTTP_PATH;
    const allowRemoteBind = argv.includes('--allow-remote-bind');

    const running = await startHttpMcpServer(config, {
      host,
      port,
      endpointPath,
      tokensFile,
      ...(sessionKeyFile ? { sessionKeyFile } : {}),
      allowRemoteBind,
      version,
    });

    process.stderr.write(
      `[hestiacp-mcp] Streamable HTTP MCP listening on http://${running.host}:${running.port}${running.endpointPath}\n`,
    );

    const shutdown = () => {
      running
        .close()
        .then(() => process.exit(0))
        .catch(() => process.exit(1));
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
    return;
  }

  const executor = new HestiaExecutor(config);
  const mcpServer = createHestiaServer(executor, version);
  const transport = new StdioServerTransport();
  await mcpServer.connect(transport);
}

main().catch((err) => {
  const msg = err instanceof Error ? err.message : String(err);
  process.stderr.write(`[hestiacp-mcp] ${msg}\n`);
  process.exit(1);
});
