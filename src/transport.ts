import { execFile } from 'node:child_process';
import http from 'node:http';
import https from 'node:https';
import type { ApiServerConfig, LocalServerConfig, ServerConfig, SshServerConfig } from './config.js';
import { buildRemoteHestiaCommand, HESTIA_COMMAND_REGEX, redactText } from './security.js';

export interface TransportRequest {
  readonly command: string;
  readonly args: readonly string[];
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
  readonly extraSecrets: readonly string[];
}

export interface TransportResponse {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly truncated: boolean;
  readonly durationMs: number;
}

export type SshRunner = (
  file: string,
  args: readonly string[],
  options: { readonly timeoutMs: number; readonly maxOutputBytes: number },
) => Promise<{
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly truncated: boolean;
}>;

export type TransportExecutor = (
  server: ServerConfig,
  request: TransportRequest,
) => Promise<TransportResponse>;

export function resolveApiEndpoint(baseUrl: string): URL {
  const url = new URL(baseUrl);
  const trimmed = url.pathname.replace(/\/+$/, '');
  url.pathname = trimmed.endsWith('/api') ? `${trimmed}/` : `${trimmed}/api/`;
  url.search = '';
  url.hash = '';
  return url;
}

export function buildApiPayload(
  server: ApiServerConfig,
  command: string,
  args: readonly string[],
): Record<string, string> {
  const payload: Record<string, string> = {
    access_key: server.accessKey,
    secret_key: server.secretKey,
    returncode: 'no',
    cmd: command,
  };
  for (let i = 0; i < args.length; i += 1) {
    payload[`arg${i + 1}`] = args[i]!;
  }
  return payload;
}

/**
 * Executes a native HestiaCP CLI command via the official HestiaCP REST API (/api/).
 * Uses access_key + secret_key authentication and reads the Hestia-Exit-Code header.
 */
export function executeViaApi(
  server: ApiServerConfig,
  request: TransportRequest,
): Promise<TransportResponse> {
  const startedAt = Date.now();
  const endpoint = resolveApiEndpoint(server.url);
  const body = JSON.stringify(buildApiPayload(server, request.command, request.args));
  const secrets = [server.accessKey, server.secretKey, ...request.extraSecrets];
  const isHttps = endpoint.protocol === 'https:';

  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      fn();
    };

    const reqOptions: https.RequestOptions = {
      protocol: endpoint.protocol,
      hostname: endpoint.hostname,
      port: endpoint.port || (isHttps ? 443 : 80),
      path: endpoint.pathname,
      method: 'POST',
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': Buffer.byteLength(body, 'utf8'),
        Accept: 'application/json, text/plain, */*',
      },
      ...(isHttps ? { rejectUnauthorized: !server.allowSelfSignedTls } : {}),
    };

    const req = (isHttps ? https.request : http.request)(reqOptions, (res) => {
      const status = res.statusCode ?? 0;

      // Never follow redirects automatically (could leak credentials).
      if (status >= 300 && status < 400) {
        res.resume();
        finish(() =>
          reject(
            new Error(
              `HestiaCP API returned unexpected redirect (HTTP ${status}). Verify server URL "${server.url}".`,
            ),
          ),
        );
        return;
      }

      const rawHeader = res.headers['hestia-exit-code'];
      const headerValue = Array.isArray(rawHeader) ? rawHeader[0] : rawHeader;
      let exitCode: number | undefined;
      if (typeof headerValue === 'string' && /^[0-9]+$/.test(headerValue.trim())) {
        exitCode = Number(headerValue.trim());
      } else if (status === 204) {
        exitCode = 0;
      } else if (status >= 200 && status < 300) {
        res.resume();
        finish(() =>
          reject(
            new Error(
              `HestiaCP API response (HTTP ${status}) is missing the Hestia-Exit-Code header. Confirm "${endpoint.toString()}" points to a HestiaCP API endpoint.`,
            ),
          ),
        );
        return;
      } else {
        exitCode = status || 1;
      }

      const chunks: Buffer[] = [];
      let totalBytes = 0;
      let truncated = false;

      res.on('data', (chunk: Buffer | string) => {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8');
        if (totalBytes + buf.byteLength <= request.maxOutputBytes) {
          chunks.push(buf);
          totalBytes += buf.byteLength;
        } else {
          const remaining = Math.max(0, request.maxOutputBytes - totalBytes);
          if (remaining > 0) {
            chunks.push(buf.subarray(0, remaining));
            totalBytes += remaining;
          }
          truncated = true;
          res.destroy();
        }
      });

      const complete = () => {
        const text = redactText(Buffer.concat(chunks).toString('utf8'), secrets);
        const code = exitCode ?? 1;
        finish(() =>
          resolve({
            exitCode: code,
            stdout: code === 0 ? text : '',
            stderr: code === 0 ? '' : text,
            truncated,
            durationMs: Date.now() - startedAt,
          }),
        );
      };

      res.on('end', complete);
      res.on('close', () => {
        if (truncated) {
          complete();
        }
      });
      res.on('error', (err) => {
        if (truncated) {
          complete();
          return;
        }
        finish(() => reject(new Error(redactText(err.message || String(err), secrets))));
      });
    });

    req.setTimeout(request.timeoutMs, () => {
      req.destroy(new Error(`HestiaCP API request timed out after ${request.timeoutMs}ms.`));
    });

    req.on('error', (err) => {
      finish(() => reject(new Error(redactText(err.message || String(err), secrets))));
    });

    req.write(body, 'utf8');
    req.end();
  });
}

export function buildSshArgv(
  server: SshServerConfig,
  remoteCommand: string,
  timeoutMs: number,
): string[] {
  const connectTimeoutSec = Math.max(1, Math.min(60, Math.ceil(timeoutMs / 1000)));
  const argv: string[] = [
    '-o',
    'BatchMode=yes',
    '-o',
    `StrictHostKeyChecking=${server.strictHostKeyChecking}`,
    '-o',
    `ConnectTimeout=${connectTimeoutSec}`,
    '-o',
    'ServerAliveInterval=30',
    '-o',
    'ServerAliveCountMax=3',
  ];

  if (server.identityFile) {
    argv.push('-o', 'IdentitiesOnly=yes', '-i', server.identityFile);
  }
  if (server.knownHostsFile) {
    argv.push('-o', `UserKnownHostsFile=${server.knownHostsFile}`);
  }
  if (server.port) {
    argv.push('-p', String(server.port));
  }

  const target = server.user ? `${server.user}@${server.host}` : server.host;
  argv.push('--', target, remoteCommand);
  return argv;
}

function capBuffers(
  stdoutBuf: Buffer,
  stderrBuf: Buffer,
  maxBytes: number,
  forceTruncated: boolean,
): { readonly stdout: string; readonly stderr: string; readonly truncated: boolean } {
  if (!forceTruncated && stdoutBuf.byteLength + stderrBuf.byteLength <= maxBytes) {
    return {
      stdout: stdoutBuf.toString('utf8'),
      stderr: stderrBuf.toString('utf8'),
      truncated: false,
    };
  }
  const outSlice = stdoutBuf.subarray(0, maxBytes);
  const remaining = Math.max(0, maxBytes - outSlice.byteLength);
  const errSlice = stderrBuf.subarray(0, remaining);
  return {
    stdout: outSlice.toString('utf8'),
    stderr: errSlice.toString('utf8'),
    truncated: true,
  };
}

export const defaultSshRunner: SshRunner = (file, args, options) => {
  return new Promise((resolve, reject) => {
    execFile(
      file,
      [...args],
      {
        shell: false,
        timeout: options.timeoutMs,
        killSignal: 'SIGTERM',
        maxBuffer: Math.max(options.maxOutputBytes + 1024, 4096),
        encoding: 'buffer',
      },
      (error, stdoutBuf, stderrBuf) => {
        const out = Buffer.isBuffer(stdoutBuf) ? stdoutBuf : Buffer.from(stdoutBuf ?? '');
        const err = Buffer.isBuffer(stderrBuf) ? stderrBuf : Buffer.from(stderrBuf ?? '');

        if (!error) {
          resolve({ exitCode: 0, ...capBuffers(out, err, options.maxOutputBytes, false) });
          return;
        }

        const execErr = error as NodeJS.ErrnoException & {
          killed?: boolean;
          signal?: string | null;
          code?: string | number;
        };

        if (execErr.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') {
          const capped = capBuffers(out, err, options.maxOutputBytes, true);
          resolve({ exitCode: err.byteLength > 0 && out.byteLength === 0 ? 1 : 0, ...capped });
          return;
        }

        if (execErr.killed && execErr.signal === 'SIGTERM') {
          reject(new Error(`SSH command timed out after ${options.timeoutMs}ms.`));
          return;
        }

        if (typeof execErr.code === 'number') {
          resolve({ exitCode: execErr.code, ...capBuffers(out, err, options.maxOutputBytes, false) });
          return;
        }

        const code = execErr.code ? ` (${String(execErr.code)})` : '';
        reject(new Error(`SSH execution failed${code}.`));
      },
    );
  });
};

/**
 * Executes a native HestiaCP CLI command over OpenSSH without a local shell.
 * Only invokes /usr/local/hestia/bin/v-* (optionally via sudo -n).
 */
export async function executeViaSsh(
  server: SshServerConfig,
  request: TransportRequest,
  runner: SshRunner = defaultSshRunner,
): Promise<TransportResponse> {
  const startedAt = Date.now();
  const remoteCommand = buildRemoteHestiaCommand(
    server.binDir,
    request.command,
    request.args,
    server.useSudo,
  );
  const argv = buildSshArgv(server, remoteCommand, request.timeoutMs);

  try {
    const res = await runner('ssh', argv, {
      timeoutMs: request.timeoutMs,
      maxOutputBytes: request.maxOutputBytes,
    });
    return {
      exitCode: res.exitCode,
      stdout: redactText(res.stdout, request.extraSecrets),
      stderr: redactText(res.stderr, request.extraSecrets),
      truncated: res.truncated,
      durationMs: Date.now() - startedAt,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(redactText(msg, request.extraSecrets));
  }
}

/**
 * Executes a native HestiaCP CLI command locally without a shell (optionally via sudo -n).
 * Ideal when hestiacp-mcp runs directly on the HestiaCP host (e.g. behind --http).
 */
export async function executeViaLocal(
  server: LocalServerConfig,
  request: TransportRequest,
  runner: SshRunner = defaultSshRunner,
): Promise<TransportResponse> {
  const startedAt = Date.now();
  if (!HESTIA_COMMAND_REGEX.test(request.command)) {
    throw new Error(`Invalid HestiaCP command name: ${request.command}`);
  }
  const binary = `${server.binDir.replace(/\/+$/, '')}/${request.command}`;
  const file = server.useSudo ? 'sudo' : binary;
  const argv = server.useSudo ? ['-n', binary, ...request.args] : [...request.args];

  try {
    const res = await runner(file, argv, {
      timeoutMs: request.timeoutMs,
      maxOutputBytes: request.maxOutputBytes,
    });
    return {
      exitCode: res.exitCode,
      stdout: redactText(res.stdout, request.extraSecrets),
      stderr: redactText(res.stderr, request.extraSecrets),
      truncated: res.truncated,
      durationMs: Date.now() - startedAt,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(redactText(msg, request.extraSecrets));
  }
}

export function createTransportExecutor(sshRunner: SshRunner = defaultSshRunner): TransportExecutor {
  return (server, request) => {
    if (server.transport === 'api') {
      return executeViaApi(server, request);
    }
    if (server.transport === 'local') {
      return executeViaLocal(server, request, sshRunner);
    }
    return executeViaSsh(server, request, sshRunner);
  };
}
