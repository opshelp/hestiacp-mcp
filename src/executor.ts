import { describeExitCode, type CommandEntry, type RiskLevel } from './catalog.js';
import type { LoadedConfig, ServerConfig } from './config.js';
import {
  buildRemoteHestiaCommand,
  evaluateInvocation,
  filterScopedCollection,
  redactJsonValue,
  redactText,
  safeJsonParse,
} from './security.js';
import { createTransportExecutor, type TransportExecutor } from './transport.js';

export interface RunHestiaOptions {
  readonly server?: string;
  readonly command: string;
  readonly args?: readonly string[];
  readonly autoJson?: boolean;
  readonly dryRun?: boolean;
  readonly confirm?: boolean;
}

export interface RunHestiaResult {
  readonly ok: boolean;
  readonly server: string;
  readonly transport?: 'api' | 'ssh' | 'local';
  readonly command: string;
  readonly risk?: RiskLevel;
  readonly dryRun?: boolean;
  readonly requiresConfirm?: boolean;
  readonly preview?: string;
  readonly exitCode?: number;
  readonly exitCodeName?: string;
  readonly data?: unknown;
  readonly output?: string;
  readonly error?: string;
  readonly truncated?: boolean;
  readonly durationMs?: number;
}

const KNOWN_FORMATS = new Set(['json', 'plain', 'shell', 'csv']);

function getFormatArgIndex(entry: CommandEntry | undefined): number | undefined {
  if (!entry || !entry.supportsJson) return undefined;
  const tokens = entry.usage.trim().split(/\s+/).slice(1);
  const idx = tokens.findIndex((t) => t === '[FORMAT]' || t === 'FORMAT');
  return idx >= 0 ? idx : undefined;
}

function applyJsonFormat(
  args: readonly string[],
  entry: CommandEntry | undefined,
  autoJson: boolean,
): string[] {
  const formatIdx = getFormatArgIndex(entry);
  if (formatIdx === undefined) {
    return [...args];
  }

  const next = [...args];
  const fillUpToFormat = () => {
    for (let i = 0; i < formatIdx; i += 1) {
      if (i >= next.length) {
        next.push(entry?.defaultArgs?.[i] ?? '');
      } else if (next[i] === '' && entry?.defaultArgs?.[i] !== undefined) {
        next[i] = entry.defaultArgs[i]!;
      }
    }
  };

  if (entry?.forceJson) {
    fillUpToFormat();
    next[formatIdx] = 'json';
    return next;
  }

  if (!autoJson) {
    return next;
  }

  if (next.length <= formatIdx) {
    fillUpToFormat();
    next.push('json');
    return next;
  }

  fillUpToFormat();
  const existing = next[formatIdx]?.trim().toLowerCase() ?? '';
  if (existing === '') {
    next[formatIdx] = 'json';
  } else if (!KNOWN_FORMATS.has(existing)) {
    // Preserve caller argument if it wasn't a format token.
    return next;
  }
  return next;
}

function formatPreview(server: ServerConfig, command: string, redactedArgs: readonly string[]): string {
  if (server.transport === 'ssh' || server.transport === 'local') {
    return buildRemoteHestiaCommand(server.binDir, command, redactedArgs, server.useSudo);
  }
  const argSummary = redactedArgs.length > 0 ? ` ${redactedArgs.map((a) => JSON.stringify(a)).join(' ')}` : '';
  return `API POST ${server.url}/api/ -> ${command}${argSummary}`;
}

export class HestiaExecutor {
  public readonly config: LoadedConfig;
  private readonly transport: TransportExecutor;

  constructor(config: LoadedConfig, transport: TransportExecutor = createTransportExecutor()) {
    this.config = config;
    this.transport = transport;
  }

  public resolveServer(serverId?: string): ServerConfig {
    const id = serverId?.trim() || this.config.defaultServer;
    const server = this.config.servers.get(id);
    if (!server) {
      const available = [...this.config.servers.keys()].join(', ');
      throw new Error(`Unknown HestiaCP server "${id}". Configured servers: ${available}`);
    }
    return server;
  }

  public async run(options: RunHestiaOptions): Promise<RunHestiaResult> {
    let server: ServerConfig;
    try {
      server = this.resolveServer(options.server);
    } catch (err) {
      return {
        ok: false,
        server: options.server ?? this.config.defaultServer,
        command: options.command,
        error: err instanceof Error ? err.message : String(err),
      };
    }

    const rawArgs = options.args ?? [];
    const policy = evaluateInvocation(server, options.command, rawArgs);
    if (!policy.ok) {
      return {
        ok: false,
        server: server.id,
        transport: server.transport,
        command: options.command.trim(),
        error: `[${policy.code}] ${policy.reason}`,
      };
    }

    const { resolved, redactedArgs, secretValues, needsConfirm } = policy;
    const effectiveArgs = applyJsonFormat(policy.args, resolved.entry, options.autoJson !== false);
    const effectiveRedacted = applyJsonFormat(
      redactedArgs,
      resolved.entry,
      options.autoJson !== false,
    );
    const preview = formatPreview(server, resolved.name, effectiveRedacted);

    if (options.dryRun) {
      return {
        ok: true,
        server: server.id,
        transport: server.transport,
        command: resolved.name,
        risk: resolved.risk,
        dryRun: true,
        preview,
      };
    }

    if (needsConfirm && options.confirm !== true) {
      return {
        ok: false,
        server: server.id,
        transport: server.transport,
        command: resolved.name,
        risk: resolved.risk,
        requiresConfirm: true,
        preview,
        error: `Confirmation required for ${resolved.risk} command "${resolved.name}" on "${server.id}". Review the preview and re-run with confirm=true to execute.`,
      };
    }

    const timeoutMs = resolved.entry?.longRunning
      ? server.longRunningTimeoutMs
      : server.timeoutMs;
    const allSecrets =
      server.transport === 'api'
        ? [server.accessKey, server.secretKey, ...secretValues]
        : [...secretValues];

    try {
      const response = await this.transport(server, {
        command: resolved.name,
        args: effectiveArgs,
        timeoutMs,
        maxOutputBytes: server.maxOutputBytes,
        extraSecrets: secretValues,
      });

      const exitInfo = describeExitCode(response.exitCode);
      const ok = response.exitCode === 0;
      const trimmedOut = response.stdout.trim();

      let parsedData: unknown;
      if (ok && !response.truncated && (trimmedOut.startsWith('{') || trimmedOut.startsWith('['))) {
        try {
          const parsed = safeJsonParse(trimmedOut);
          const scoped = filterScopedCollection(resolved.name, parsed, server);
          parsedData = redactJsonValue(scoped, allSecrets);
        } catch {
          parsedData = undefined;
        }
      }

      if (!ok) {
        const detail = redactText(response.stderr.trim() || trimmedOut || exitInfo.description, allSecrets);
        return {
          ok: false,
          server: server.id,
          transport: server.transport,
          command: resolved.name,
          risk: resolved.risk,
          exitCode: response.exitCode,
          exitCodeName: exitInfo.name,
          error: `${exitInfo.name} (${response.exitCode}): ${detail}`,
          truncated: response.truncated,
          durationMs: response.durationMs,
        };
      }

      return {
        ok: true,
        server: server.id,
        transport: server.transport,
        command: resolved.name,
        risk: resolved.risk,
        exitCode: 0,
        exitCodeName: 'OK',
        ...(parsedData !== undefined
          ? { data: parsedData }
          : { output: redactText(trimmedOut || 'OK', allSecrets) }),
        truncated: response.truncated,
        durationMs: response.durationMs,
      };
    } catch (err) {
      const msg = redactText(err instanceof Error ? err.message : String(err), allSecrets);
      return {
        ok: false,
        server: server.id,
        transport: server.transport,
        command: resolved.name,
        risk: resolved.risk,
        error: msg,
      };
    }
  }
}
