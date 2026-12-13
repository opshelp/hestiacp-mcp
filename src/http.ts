import http from 'node:http';
import { WebStandardStreamableHTTPServerTransport } from '@modelcontextprotocol/server';
import type { LoadedConfig } from './config.js';
import { HestiaExecutor } from './executor.js';
import { createHestiaServer } from './server.js';
import {
  applyTokenScope,
  SESSION_TOKEN_PREFIX,
  SessionTokenVerifier,
  TokenStore,
  type StoredToken,
} from './tokens.js';
import { createTransportExecutor, type TransportExecutor } from './transport.js';

export const DEFAULT_HTTP_HOST = '127.0.0.1';
export const DEFAULT_HTTP_PORT = 8787;
export const DEFAULT_HTTP_PATH = '/mcp';
const MAX_HTTP_BODY_BYTES = 1_048_576;

export interface HttpServerOptions {
  readonly host?: string;
  readonly port?: number;
  readonly endpointPath?: string;
  readonly tokensFile: string;
  readonly sessionKeyFile?: string;
  readonly allowRemoteBind?: boolean;
  readonly version?: string;
  readonly transportExecutor?: TransportExecutor;
}

export interface RunningHttpServer {
  readonly server: http.Server;
  readonly host: string;
  readonly port: number;
  readonly endpointPath: string;
  close(): Promise<void>;
}

function isLoopbackBindHost(host: string): boolean {
  const lower = host.trim().toLowerCase();
  return lower === '127.0.0.1' || lower === 'localhost' || lower === '::1';
}

function parseBearerToken(headerValue: string | string[] | undefined): string | undefined {
  const raw = Array.isArray(headerValue) ? headerValue[0] : headerValue;
  if (!raw) return undefined;
  const match = raw.match(/^Bearer\s+(.+)$/i);
  return match?.[1]?.trim() || undefined;
}

async function readNodeBody(req: http.IncomingMessage, maxBytes: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on('data', (chunk: Buffer | string) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8');
      total += buf.byteLength;
      if (total > maxBytes) {
        req.destroy();
        reject(new Error('BODY_TOO_LARGE'));
        return;
      }
      chunks.push(buf);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function writeJson(
  res: http.ServerResponse,
  status: number,
  body: unknown,
  extraHeaders: Record<string, string> = {},
): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    ...extraHeaders,
  });
  res.end(payload);
}

async function nodeToWebRequest(
  req: http.IncomingMessage,
  url: URL,
  body?: Buffer,
): Promise<Request> {
  const headers = new Headers();
  for (const [key, val] of Object.entries(req.headers)) {
    if (val === undefined) continue;
    if (Array.isArray(val)) {
      for (const item of val) headers.append(key, item);
    } else {
      headers.set(key, val);
    }
  }
  const method = req.method ?? 'GET';
  const hasBody = method !== 'GET' && method !== 'HEAD';
  return new Request(url.toString(), {
    method,
    headers,
    ...(hasBody && body ? { body: new Uint8Array(body) } : {}),
  });
}

async function pipeWebResponse(webRes: Response, nodeRes: http.ServerResponse): Promise<void> {
  const outHeaders: Record<string, string> = {
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  };
  webRes.headers.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (lower === 'transfer-encoding' || lower === 'connection') return;
    outHeaders[key] = value;
  });
  nodeRes.writeHead(webRes.status, outHeaders);

  if (!webRes.body) {
    nodeRes.end();
    return;
  }

  const reader = webRes.body.getReader();
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        nodeRes.write(Buffer.from(value));
      }
    }
  } finally {
    reader.releaseLock();
    nodeRes.end();
  }
}

export async function startHttpMcpServer(
  baseConfig: LoadedConfig,
  options: HttpServerOptions,
): Promise<RunningHttpServer> {
  const host = (options.host ?? DEFAULT_HTTP_HOST).trim();
  const port = options.port ?? DEFAULT_HTTP_PORT;
  const endpointPath = (options.endpointPath ?? DEFAULT_HTTP_PATH).replace(/\/+$/, '') || '/mcp';
  const version = options.version ?? '0.1.0';

  if (!isLoopbackBindHost(host) && !options.allowRemoteBind) {
    throw new Error(
      `Refusing to bind HTTP MCP server to non-loopback host "${host}". Bind to 127.0.0.1 behind TLS reverse proxy or pass --allow-remote-bind explicitly.`,
    );
  }

  const tokenStore = new TokenStore(options.tokensFile);
  const sessionVerifier = options.sessionKeyFile
    ? new SessionTokenVerifier(options.sessionKeyFile)
    : undefined;
  const transportExecutor = options.transportExecutor ?? createTransportExecutor();

  const server = http.createServer(async (req, res) => {
    try {
      let reqUrl: URL;
      try {
        reqUrl = new URL(req.url ?? '/', `http://${req.headers.host || `${host}:${port}`}`);
      } catch {
        writeJson(res, 400, { ok: false, error: 'Invalid request URL or Host header.' });
        return;
      }
      const pathname = reqUrl.pathname.replace(/\/+$/, '') || '/';

    if (req.method === 'GET' && pathname === '/health') {
      writeJson(res, 200, { ok: true, transport: 'streamable-http', version });
      return;
    }

    if (pathname !== endpointPath) {
      writeJson(res, 404, { ok: false, error: 'Not found' });
      return;
    }

    const rawBearer = parseBearerToken(req.headers.authorization);
    let verified: StoredToken | undefined;
    if (rawBearer) {
      if (rawBearer.startsWith(SESSION_TOKEN_PREFIX)) {
        verified = sessionVerifier?.verifySessionToken(rawBearer);
      } else {
        verified = tokenStore.verifyBearerToken(rawBearer);
      }
    }

    if (!verified) {
      writeJson(
        res,
        401,
        {
          jsonrpc: '2.0',
          error: { code: -32001, message: 'Unauthorized: missing or invalid Bearer token.' },
          id: null,
        },
        { 'WWW-Authenticate': 'Bearer realm="hestiacp-mcp"' },
      );
      return;
    }

    let scopedConfig: LoadedConfig;
    try {
      scopedConfig = applyTokenScope(baseConfig, verified);
    } catch (err) {
      writeJson(res, 403, {
        jsonrpc: '2.0',
        error: {
          code: -32003,
          message: err instanceof Error ? err.message : 'Forbidden by token scope.',
        },
        id: null,
      });
      return;
    }

    let bodyBuf: Buffer | undefined;
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      try {
        bodyBuf = await readNodeBody(req, MAX_HTTP_BODY_BYTES);
      } catch (err) {
        if (err instanceof Error && err.message === 'BODY_TOO_LARGE') {
          writeJson(res, 413, { ok: false, error: 'Request body exceeds 1 MiB limit.' });
          return;
        }
        writeJson(res, 400, { ok: false, error: 'Failed to read request body.' });
        return;
      }
    }

    const executor = new HestiaExecutor(scopedConfig, transportExecutor);
    const mcpServer = createHestiaServer(executor, version);
    const transport = new WebStandardStreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableJsonResponse: true,
    });

    try {
      await mcpServer.connect(transport);
      const webReq = await nodeToWebRequest(req, reqUrl, bodyBuf);
      const webRes = await transport.handleRequest(webReq);
      await pipeWebResponse(webRes, res);
    } catch (err) {
      if (!res.headersSent) {
        writeJson(res, 500, {
          jsonrpc: '2.0',
          error: {
            code: -32603,
            message: err instanceof Error ? err.message : 'Internal MCP error',
          },
          id: null,
        });
      } else {
        res.end();
      }
    } finally {
      await transport.close().catch(() => undefined);
      await mcpServer.close().catch(() => undefined);
    }
    } catch (err) {
      if (!res.headersSent) {
        writeJson(res, 500, {
          jsonrpc: '2.0',
          error: {
            code: -32603,
            message: err instanceof Error ? err.message : 'Internal server error',
          },
          id: null,
        });
      } else {
        res.end();
      }
    }
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      server.off('error', reject);
      resolve();
    });
  });

  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : port;

  return {
    server,
    host,
    port: actualPort,
    endpointPath,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}
