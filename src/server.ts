import { McpServer, type CallToolResult } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { COMMAND_DOMAINS, resolveCommand, searchCatalog } from './catalog.js';
import { summarizeServer } from './config.js';
import type { HestiaExecutor, RunHestiaResult } from './executor.js';
import { buildPositionalArgs } from './security.js';

const YesNoSchema = z.enum(['yes', 'no']);

function toToolResult(result: RunHestiaResult): CallToolResult {
  return {
    content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
    isError: !result.ok,
  };
}

function errorResult(message: string): CallToolResult {
  return {
    content: [{ type: 'text', text: JSON.stringify({ ok: false, error: message }, null, 2) }],
    isError: true,
  };
}

function requireField(value: string | undefined, name: string, action: string): string {
  const trimmed = value?.trim();
  if (!trimmed) {
    throw new Error(`Field "${name}" is required for action "${action}".`);
  }
  return trimmed;
}

function rejectTraversal(value: string | undefined, name: string): string | undefined {
  if (value === undefined) return undefined;
  const trimmed = value.trim();
  if (trimmed.includes('..') || trimmed.includes('\\')) {
    throw new Error(`Field "${name}" must not contain ".." or "\\".`);
  }
  return trimmed;
}

export function createHestiaServer(
  executor: HestiaExecutor,
  version = '0.1.0',
): McpServer {
  const server = new McpServer({
    name: 'hestiacp-mcp',
    version,
  });

  // 1. Fleet & Server Discovery
  server.registerTool(
    'hestia_servers',
    {
      title: 'List HestiaCP Servers',
      description:
        'List all configured HestiaCP servers, their transport (api/ssh), access mode (readonly/write/full), and RBAC scope. Set ping=true to check live panel version and load via v-list-sys-info.',
      inputSchema: z.object({
        server: z.string().optional().describe('Optional server ID to inspect/ping (default: all).'),
        ping: z
          .boolean()
          .optional()
          .describe('Run v-list-sys-info on each server to verify live connectivity (default: false).'),
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    },
    async ({ server: targetId, ping }) => {
      try {
        const targets = targetId
          ? [executor.resolveServer(targetId)]
          : [...executor.config.servers.values()];

        const servers = await Promise.all(
          targets.map(async (srv) => {
            const summary = summarizeServer(srv);
            if (!ping) return summary;
            const res = await executor.run({
              server: srv.id,
              command: 'v-list-sys-info',
              args: [],
              autoJson: true,
            });
            return {
              ...summary,
              reachable: res.ok,
              ...(res.ok ? { sysInfo: res.data ?? res.output } : { error: res.error }),
              ...(res.durationMs !== undefined ? { durationMs: res.durationMs } : {}),
            };
          }),
        );

        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  ok: true,
                  defaultServer: executor.config.defaultServer,
                  count: servers.length,
                  servers,
                },
                null,
                2,
              ),
            },
          ],
        };
      } catch (err) {
        return errorResult(err instanceof Error ? err.message : String(err));
      }
    },
  );

  // 2. Native Command Catalog
  server.registerTool(
    'hestia_catalog',
    {
      title: 'Search Native HestiaCP CLI Commands',
      description:
        'Search the curated native HestiaCP CLI (v-*) command reference or look up a specific command to see its exact positional arguments, risk tier, and policy status.',
      inputSchema: z.object({
        command: z.string().optional().describe('Exact v-* command name to inspect.'),
        query: z.string().optional().describe('Keyword to search command names, usage, or summaries.'),
        domain: z.enum(COMMAND_DOMAINS).optional().describe('Filter by HestiaCP domain.'),
        risk: z
          .enum(['read', 'write', 'destructive', 'system'])
          .optional()
          .describe('Filter by risk tier.'),
        limit: z.number().int().min(1).max(100).optional().describe('Max results (default: 30).'),
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    },
    async ({ command, query, domain, risk, limit }) => {
      if (command) {
        const resolved = resolveCommand(command);
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  ok: true,
                  command: resolved.name,
                  domain: resolved.domain,
                  risk: resolved.risk,
                  inCatalog: resolved.inCatalog,
                  ...(resolved.blockedReason ? { blockedReason: resolved.blockedReason } : {}),
                  ...(resolved.entry
                    ? {
                        usage: resolved.entry.usage,
                        summary: resolved.entry.summary,
                        supportsJson: Boolean(resolved.entry.supportsJson),
                        longRunning: Boolean(resolved.entry.longRunning),
                      }
                    : {}),
                },
                null,
                2,
              ),
            },
          ],
        };
      }

      const matches = searchCatalog({ query, domain, risk, limit });
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                ok: true,
                count: matches.length,
                commands: matches.map((c) => ({
                  name: c.name,
                  domain: c.domain,
                  risk: c.risk,
                  usage: c.usage,
                  summary: c.summary,
                })),
              },
              null,
              2,
            ),
          },
        ],
      };
    },
  );

  // 3. Direct Native CLI Runner
  server.registerTool(
    'hestia_run',
    {
      title: 'Run Native HestiaCP CLI Command',
      description:
        'Execute any allowlisted native HestiaCP CLI command (v-*) on a target server. Enforces per-server access mode (readonly/write/full), permanent blocklist, RBAC scoping, secret redaction, dryRun previews, and confirm=true for destructive/system commands.',
      inputSchema: z.object({
        server: z.string().optional().describe('Target server ID (defaults to defaultServer).'),
        command: z.string().min(1).describe('Native HestiaCP CLI command name, e.g. v-list-web-domains.'),
        args: z
          .array(z.string())
          .max(13)
          .optional()
          .describe('Positional CLI arguments in official HestiaCP order (use "" for omitted optional args).'),
        autoJson: z
          .boolean()
          .optional()
          .describe('Automatically request JSON output on supported v-list-* commands (default: true).'),
        dryRun: z
          .boolean()
          .optional()
          .describe('Validate and preview the exact redacted command without executing.'),
        confirm: z
          .boolean()
          .optional()
          .describe('Required (true) to execute destructive or system-tier commands.'),
      }),
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false },
    },
    async ({ server: targetServer, command, args, autoJson, dryRun, confirm }) => {
      const res = await executor.run({
        server: targetServer,
        command,
        args: args ?? [],
        autoJson,
        dryRun,
        confirm,
      });
      return toToolResult(res);
    },
  );

  // 4. System, Services, PHP, Templates & Firewall
  server.registerTool(
    'hestia_system',
    {
      title: 'Manage HestiaCP System, Services & Firewall',
      description:
        'Inspect native HestiaCP system info, services, disk/memory/CPU/web/mail/DNS/network status, IPs, PHP versions, web/backend/proxy templates, firewall rules/bans, and updates. In full mode (with confirm=true): restart services, manage HestiaCP firewall rules/bans, install/remove PHP versions, renew Let\'s Encrypt, or update HestiaCP.',
      inputSchema: z.object({
        server: z.string().optional().describe('Target server ID.'),
        action: z.enum([
          'info',
          'services',
          'disk_status',
          'memory_status',
          'cpu_status',
          'web_status',
          'mail_status',
          'dns_status',
          'network_status',
          'config',
          'ips',
          'php_versions',
          'updates',
          'access_keys',
          'web_templates',
          'backend_templates',
          'proxy_templates',
          'firewall_rules',
          'firewall_bans',
          'firewall_ipsets',
          'restart_service',
          'add_firewall_rule',
          'delete_firewall_rule',
          'add_firewall_ban',
          'delete_firewall_ban',
          'update_firewall',
          'add_php_version',
          'delete_php_version',
          'change_default_php',
          'letsencrypt_host',
          'renew_letsencrypt',
          'update_hestia',
        ]),
        user: z.string().optional().describe('Optional username (for access_keys).'),
        service: z.string().optional().describe('Service name (for restart_service, e.g. nginx, php8.3-fpm, exim4).'),
        phpVersion: z.string().optional().describe('PHP version (e.g. 8.3, 8.4) for PHP lifecycle actions.'),
        ruleAction: z.enum(['ACCEPT', 'DROP']).optional().describe('Firewall rule action (for add_firewall_rule).'),
        ip: z.string().optional().describe('IPv4/CIDR or "0.0.0.0/0" (for firewall rule/ban).'),
        port: z.string().optional().describe('Port, range, or comma list (e.g. 443, 8000-8010) for add_firewall_rule.'),
        protocol: z.enum(['TCP', 'UDP', 'ICMP']).optional().describe('Firewall protocol (default: TCP).'),
        comment: z.string().optional().describe('Firewall rule comment.'),
        ruleId: z.string().optional().describe('Firewall rule ID (for delete_firewall_rule or optional add_firewall_rule).'),
        chain: z.string().optional().describe('Firewall ban chain (e.g. SSH, MAIL, WEB, HESTIA) for add/delete_firewall_ban.'),
        dryRun: z.boolean().optional(),
        confirm: z.boolean().optional(),
      }),
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false },
    },
    async (input) => {
      try {
        let command: string;
        let args: string[] = [];

        switch (input.action) {
          case 'info':
            command = 'v-list-sys-info';
            break;
          case 'services':
            command = 'v-list-sys-services';
            break;
          case 'disk_status':
            command = 'v-list-sys-disk-status';
            break;
          case 'memory_status':
            command = 'v-list-sys-memory-status';
            break;
          case 'cpu_status':
            command = 'v-list-sys-cpu-status';
            break;
          case 'web_status':
            command = 'v-list-sys-web-status';
            break;
          case 'mail_status':
            command = 'v-list-sys-mail-status';
            break;
          case 'dns_status':
            command = 'v-list-sys-dns-status';
            break;
          case 'network_status':
            command = 'v-list-sys-network-status';
            break;
          case 'config':
            command = 'v-list-sys-config';
            break;
          case 'ips':
            command = 'v-list-sys-ips';
            break;
          case 'php_versions':
            command = 'v-list-sys-php';
            break;
          case 'updates':
            command = 'v-list-sys-hestia-updates';
            break;
          case 'access_keys':
            command = 'v-list-access-keys';
            args = buildPositionalArgs([input.user]);
            break;
          case 'web_templates':
            command = 'v-list-web-templates';
            break;
          case 'backend_templates':
            command = 'v-list-web-templates-backend';
            break;
          case 'proxy_templates':
            command = 'v-list-web-templates-proxy';
            break;
          case 'firewall_rules':
            command = 'v-list-firewall';
            break;
          case 'firewall_bans':
            command = 'v-list-firewall-ban';
            break;
          case 'firewall_ipsets':
            command = 'v-list-firewall-ipset';
            break;
          case 'restart_service':
            command = 'v-restart-service';
            args = [requireField(input.service, 'service', input.action)];
            break;
          case 'add_firewall_rule':
            command = 'v-add-firewall-rule';
            args = buildPositionalArgs([
              requireField(input.ruleAction, 'ruleAction', input.action),
              requireField(input.ip, 'ip', input.action),
              requireField(input.port, 'port', input.action),
              input.protocol ?? 'TCP',
              input.comment,
              input.ruleId,
            ]);
            break;
          case 'delete_firewall_rule':
            command = 'v-delete-firewall-rule';
            args = [requireField(input.ruleId, 'ruleId', input.action)];
            break;
          case 'add_firewall_ban':
            command = 'v-add-firewall-ban';
            args = [
              requireField(input.ip, 'ip', input.action),
              requireField(input.chain, 'chain', input.action),
            ];
            break;
          case 'delete_firewall_ban':
            command = 'v-delete-firewall-ban';
            args = [
              requireField(input.ip, 'ip', input.action),
              requireField(input.chain, 'chain', input.action),
            ];
            break;
          case 'update_firewall':
            command = 'v-update-firewall';
            break;
          case 'add_php_version':
            command = 'v-add-web-php';
            args = [requireField(input.phpVersion, 'phpVersion', input.action)];
            break;
          case 'delete_php_version':
            command = 'v-delete-web-php';
            args = [requireField(input.phpVersion, 'phpVersion', input.action)];
            break;
          case 'change_default_php':
            command = 'v-change-sys-php';
            args = [requireField(input.phpVersion, 'phpVersion', input.action)];
            break;
          case 'letsencrypt_host':
            command = 'v-add-letsencrypt-host';
            break;
          case 'renew_letsencrypt':
            command = 'v-update-letsencrypt-ssl';
            break;
          case 'update_hestia':
            command = 'v-update-sys-hestia-all';
            break;
        }

        return toToolResult(
          await executor.run({
            server: input.server,
            command,
            args,
            dryRun: input.dryRun,
            confirm: input.confirm,
          }),
        );
      } catch (err) {
        return errorResult(err instanceof Error ? err.message : String(err));
      }
    },
  );

  // 5. Users
  server.registerTool(
    'hestia_users',
    {
      title: 'Manage HestiaCP Users',
      description:
        'List/inspect HestiaCP user accounts, packages, stats, SSH keys, logs, and home directories; create/update/suspend/rebuild users or refresh cached disk usage (write mode); or delete users / change shell (full mode + confirm=true).',
      inputSchema: z.object({
        server: z.string().optional().describe('Target server ID.'),
        action: z.enum([
          'list',
          'get',
          'packages',
          'stats',
          'ssh_keys',
          'log',
          'list_directory',
          'update_disk',
          'add',
          'change_package',
          'change_password',
          'change_php_cli',
          'add_ssh_key',
          'delete_ssh_key',
          'suspend',
          'unsuspend',
          'rebuild',
          'enable_sftp_jail',
          'disable_sftp_jail',
          'change_shell',
          'delete',
        ]),
        user: z.string().optional().describe('HestiaCP username.'),
        directory: z
          .string()
          .optional()
          .describe('Optional path inside /home/<user> (absolute or relative to /home/<user>) for list_directory.'),
        password: z.string().optional().describe('User password (for add / change_password).'),
        email: z.string().optional().describe('Contact email (for add).'),
        pkg: z.string().optional().describe('Hosting package name (for add / change_package).'),
        firstName: z.string().optional().describe('First name (for add).'),
        lastName: z.string().optional().describe('Last name (for add).'),
        force: YesNoSchema.optional().describe('Force package change (for change_package).'),
        phpVersion: z.string().optional().describe('PHP CLI version (for change_php_cli, e.g. 8.3).'),
        sshKey: z.string().optional().describe('SSH public key string or key ID (for add_ssh_key / delete_ssh_key).'),
        shell: z.string().optional().describe('Shell name (for change_shell, e.g. nologin, bash).'),
        restart: YesNoSchema.optional().describe('Restart affected services (yes/no).'),
        dryRun: z.boolean().optional(),
        confirm: z.boolean().optional(),
      }),
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false },
    },
    async (input) => {
      try {
        let command: string;
        let args: string[] = [];

        switch (input.action) {
          case 'list':
            command = 'v-list-users';
            break;
          case 'packages':
            command = 'v-list-user-packages';
            break;
          case 'get':
            command = 'v-list-user';
            args = [requireField(input.user, 'user', input.action)];
            break;
          case 'stats':
            command = 'v-list-user-stats';
            args = [requireField(input.user, 'user', input.action)];
            break;
          case 'ssh_keys':
            command = 'v-list-user-ssh-key';
            args = [requireField(input.user, 'user', input.action)];
            break;
          case 'log':
            command = 'v-list-user-log';
            args = [requireField(input.user, 'user', input.action)];
            break;
          case 'list_directory': {
            const targetUser = requireField(input.user, 'user', input.action);
            command = 'v-list-fs-directory';
            const rawDir = rejectTraversal(input.directory, 'directory');
            if (rawDir && rawDir.length > 0) {
              const normalizedDir = rawDir.startsWith('/')
                ? rawDir
                : `/home/${targetUser}/${rawDir.replace(/^\.\/+/, '')}`;
              args = [targetUser, normalizedDir];
            } else {
              args = [targetUser];
            }
            break;
          }
          case 'update_disk':
            command = 'v-update-user-disk';
            args = [requireField(input.user, 'user', input.action)];
            break;
          case 'add':
            command = 'v-add-user';
            args = buildPositionalArgs([
              requireField(input.user, 'user', input.action),
              requireField(input.password, 'password', input.action),
              requireField(input.email, 'email', input.action),
              input.pkg,
              input.firstName,
              input.lastName,
            ]);
            break;
          case 'change_package':
            command = 'v-change-user-package';
            args = buildPositionalArgs([
              requireField(input.user, 'user', input.action),
              requireField(input.pkg, 'pkg', input.action),
              input.force,
            ]);
            break;
          case 'change_password':
            command = 'v-change-user-password';
            args = [
              requireField(input.user, 'user', input.action),
              requireField(input.password, 'password', input.action),
            ];
            break;
          case 'change_php_cli':
            command = 'v-change-user-php-cli';
            args = [
              requireField(input.user, 'user', input.action),
              requireField(input.phpVersion, 'phpVersion', input.action),
            ];
            break;
          case 'add_ssh_key':
            command = 'v-add-user-ssh-key';
            args = [
              requireField(input.user, 'user', input.action),
              requireField(input.sshKey, 'sshKey', input.action),
            ];
            break;
          case 'delete_ssh_key':
            command = 'v-delete-user-ssh-key';
            args = [
              requireField(input.user, 'user', input.action),
              requireField(input.sshKey, 'sshKey', input.action),
            ];
            break;
          case 'suspend':
            command = 'v-suspend-user';
            args = buildPositionalArgs([requireField(input.user, 'user', input.action), input.restart]);
            break;
          case 'unsuspend':
            command = 'v-unsuspend-user';
            args = buildPositionalArgs([requireField(input.user, 'user', input.action), input.restart]);
            break;
          case 'rebuild':
            command = 'v-rebuild-user';
            args = buildPositionalArgs([requireField(input.user, 'user', input.action), input.restart]);
            break;
          case 'enable_sftp_jail':
            command = 'v-add-user-sftp-jail';
            args = buildPositionalArgs([requireField(input.user, 'user', input.action), input.restart]);
            break;
          case 'disable_sftp_jail':
            command = 'v-delete-user-sftp-jail';
            args = [requireField(input.user, 'user', input.action)];
            break;
          case 'change_shell':
            command = 'v-change-user-shell';
            args = [
              requireField(input.user, 'user', input.action),
              requireField(input.shell, 'shell', input.action),
            ];
            break;
          case 'delete':
            command = 'v-delete-user';
            args = buildPositionalArgs([requireField(input.user, 'user', input.action), input.restart]);
            break;
        }

        return toToolResult(
          await executor.run({
            server: input.server,
            command,
            args,
            dryRun: input.dryRun,
            confirm: input.confirm,
          }),
        );
      } catch (err) {
        return errorResult(err instanceof Error ? err.message : String(err));
      }
    },
  );

  // 6. Web Domains (100% native templates, PHP backend, SSL, FastCGI cache, redirects, FTP)
  server.registerTool(
    'hestia_web',
    {
      title: 'Manage HestiaCP Web Domains',
      description:
        'Manage web domains strictly via native HestiaCP CLI commands: list/get domains, SSL, and access/error logs; refresh web disk usage; add domains/aliases, switch native web/PHP-FPM backend/proxy templates (never raw nginx config edits), set custom docroot, issue Let\'s Encrypt, toggle HTTPS force/HSTS/FastCGI cache/redirects, purge nginx cache, manage domain FTP, rebuild, or delete.',
      inputSchema: z.object({
        server: z.string().optional().describe('Target server ID.'),
        action: z.enum([
          'list',
          'get',
          'ssl',
          'access_log',
          'error_log',
          'update_disk',
          'add',
          'add_alias',
          'delete_alias',
          'change_tpl',
          'change_backend_tpl',
          'change_proxy_tpl',
          'change_docroot',
          'add_letsencrypt',
          'delete_letsencrypt',
          'delete_ssl',
          'enable_ssl_force',
          'disable_ssl_force',
          'enable_ssl_hsts',
          'disable_ssl_hsts',
          'enable_fastcgi_cache',
          'disable_fastcgi_cache',
          'purge_cache',
          'set_redirect',
          'delete_redirect',
          'add_ftp',
          'change_ftp_password',
          'delete_ftp',
          'suspend',
          'unsuspend',
          'rebuild',
          'delete',
        ]),
        user: z.string().describe('HestiaCP user account owner.'),
        domain: z.string().optional().describe('Primary web domain (required for all actions except list and update_disk).'),
        lines: z
          .number()
          .int()
          .min(1)
          .max(1000)
          .optional()
          .describe('Number of recent log lines to return for access_log / error_log (default: 70, max: 1000).'),
        ip: z.string().optional().describe('Server IP for add.'),
        aliases: z
          .string()
          .optional()
          .describe('Comma-separated aliases (or "none" for add; single alias for delete_alias).'),
        template: z
          .string()
          .optional()
          .describe('Native HestiaCP template name (e.g. default, wordpress, PHP-8_3, PHP-8_4). Check hestia_system web_templates/backend_templates/proxy_templates first.'),
        proxyExtensions: z
          .string()
          .optional()
          .describe('Comma-separated static extensions for proxy template (optional).'),
        targetDomain: z
          .string()
          .optional()
          .describe('Target domain for change_docroot (usually same as domain).'),
        directory: z.string().optional().describe('Relative subdirectory for change_docroot (e.g. public).'),
        includeMail: YesNoSchema.optional().describe('Include mail.<domain> in Let\'s Encrypt cert (yes/no).'),
        keyAlgo: z
          .enum(['ecdsa-256', 'ecdsa-384', 'rsa'])
          .optional()
          .describe('Let\'s Encrypt key algorithm (for add_letsencrypt).'),
        cacheDuration: z
          .string()
          .optional()
          .describe('FastCGI cache duration, e.g. 15m, 30m, 1d (for enable_fastcgi_cache).'),
        redirectTarget: z
          .string()
          .optional()
          .describe('Redirect target domain or URL (for set_redirect).'),
        httpCode: z.enum(['301', '302', '307', '308']).optional().describe('Redirect HTTP status code (default 301).'),
        ftpUser: z.string().optional().describe('Additional FTP username suffix (for FTP actions).'),
        ftpPassword: z.string().optional().describe('Additional FTP password.'),
        ftpPath: z.string().optional().describe('Relative path inside domain for add_ftp.'),
        restart: YesNoSchema.optional().describe('Restart web services after change (yes/no).'),
        dryRun: z.boolean().optional(),
        confirm: z.boolean().optional(),
      }),
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false },
    },
    async (input) => {
      try {
        const user = input.user.trim();
        let command: string;
        let args: string[] = [];

        switch (input.action) {
          case 'list':
            command = 'v-list-web-domains';
            args = [user];
            break;
          case 'get':
            command = 'v-list-web-domain';
            args = [user, requireField(input.domain, 'domain', input.action)];
            break;
          case 'ssl':
            command = 'v-list-web-domain-ssl';
            args = [user, requireField(input.domain, 'domain', input.action)];
            break;
          case 'access_log':
            command = 'v-list-web-domain-accesslog';
            args = [
              user,
              requireField(input.domain, 'domain', input.action),
              String(input.lines ?? 70),
            ];
            break;
          case 'error_log':
            command = 'v-list-web-domain-errorlog';
            args = [
              user,
              requireField(input.domain, 'domain', input.action),
              String(input.lines ?? 70),
            ];
            break;
          case 'update_disk':
            command = 'v-update-web-domains-disk';
            args = [user];
            break;
          case 'add':
            command = 'v-add-web-domain';
            args = buildPositionalArgs([
              user,
              requireField(input.domain, 'domain', input.action),
              input.ip,
              input.restart,
              input.aliases,
              input.proxyExtensions,
            ]);
            break;
          case 'add_alias':
            command = 'v-add-web-domain-alias';
            args = buildPositionalArgs([
              user,
              requireField(input.domain, 'domain', input.action),
              requireField(input.aliases, 'aliases', input.action),
              input.restart,
            ]);
            break;
          case 'delete_alias':
            command = 'v-delete-web-domain-alias';
            args = buildPositionalArgs([
              user,
              requireField(input.domain, 'domain', input.action),
              requireField(input.aliases, 'aliases', input.action),
              input.restart,
            ]);
            break;
          case 'change_tpl':
            command = 'v-change-web-domain-tpl';
            args = buildPositionalArgs([
              user,
              requireField(input.domain, 'domain', input.action),
              requireField(input.template, 'template', input.action),
              input.restart,
            ]);
            break;
          case 'change_backend_tpl':
            command = 'v-change-web-domain-backend-tpl';
            args = buildPositionalArgs([
              user,
              requireField(input.domain, 'domain', input.action),
              requireField(input.template, 'template', input.action),
              input.restart,
            ]);
            break;
          case 'change_proxy_tpl':
            command = 'v-change-web-domain-proxy-tpl';
            args = buildPositionalArgs([
              user,
              requireField(input.domain, 'domain', input.action),
              requireField(input.template, 'template', input.action),
              input.proxyExtensions,
              input.restart,
            ]);
            break;
          case 'change_docroot':
            command = 'v-change-web-domain-docroot';
            args = buildPositionalArgs([
              user,
              requireField(input.domain, 'domain', input.action),
              input.targetDomain ?? requireField(input.domain, 'domain', input.action),
              rejectTraversal(input.directory, 'directory'),
            ]);
            break;
          case 'add_letsencrypt':
            command = 'v-add-letsencrypt-domain';
            args = buildPositionalArgs([
              user,
              requireField(input.domain, 'domain', input.action),
              input.aliases,
              input.includeMail,
              input.keyAlgo,
            ]);
            break;
          case 'delete_letsencrypt':
            command = 'v-delete-letsencrypt-domain';
            args = buildPositionalArgs([
              user,
              requireField(input.domain, 'domain', input.action),
              input.restart,
              input.includeMail,
            ]);
            break;
          case 'delete_ssl':
            command = 'v-delete-web-domain-ssl';
            args = buildPositionalArgs([
              user,
              requireField(input.domain, 'domain', input.action),
              input.restart,
            ]);
            break;
          case 'enable_ssl_force':
            command = 'v-add-web-domain-ssl-force';
            args = buildPositionalArgs([
              user,
              requireField(input.domain, 'domain', input.action),
              input.restart,
            ]);
            break;
          case 'disable_ssl_force':
            command = 'v-delete-web-domain-ssl-force';
            args = buildPositionalArgs([
              user,
              requireField(input.domain, 'domain', input.action),
              input.restart,
            ]);
            break;
          case 'enable_ssl_hsts':
            command = 'v-add-web-domain-ssl-hsts';
            args = buildPositionalArgs([
              user,
              requireField(input.domain, 'domain', input.action),
              input.restart,
            ]);
            break;
          case 'disable_ssl_hsts':
            command = 'v-delete-web-domain-ssl-hsts';
            args = buildPositionalArgs([
              user,
              requireField(input.domain, 'domain', input.action),
              input.restart,
            ]);
            break;
          case 'enable_fastcgi_cache':
            command = 'v-add-fastcgi-cache';
            args = buildPositionalArgs([
              user,
              requireField(input.domain, 'domain', input.action),
              input.cacheDuration,
              input.restart,
            ]);
            break;
          case 'disable_fastcgi_cache':
            command = 'v-delete-fastcgi-cache';
            args = buildPositionalArgs([
              user,
              requireField(input.domain, 'domain', input.action),
              input.restart,
            ]);
            break;
          case 'purge_cache':
            command = 'v-purge-nginx-cache';
            args = [user, requireField(input.domain, 'domain', input.action)];
            break;
          case 'set_redirect':
            command = 'v-add-web-domain-redirect';
            args = buildPositionalArgs([
              user,
              requireField(input.domain, 'domain', input.action),
              requireField(input.redirectTarget, 'redirectTarget', input.action),
              input.httpCode ?? '301',
              input.restart,
            ]);
            break;
          case 'delete_redirect':
            command = 'v-delete-web-domain-redirect';
            args = buildPositionalArgs([
              user,
              requireField(input.domain, 'domain', input.action),
              input.restart,
            ]);
            break;
          case 'add_ftp':
            command = 'v-add-web-domain-ftp';
            args = buildPositionalArgs([
              user,
              requireField(input.domain, 'domain', input.action),
              requireField(input.ftpUser, 'ftpUser', input.action),
              requireField(input.ftpPassword, 'ftpPassword', input.action),
              rejectTraversal(input.ftpPath, 'ftpPath'),
            ]);
            break;
          case 'change_ftp_password':
            command = 'v-change-web-domain-ftp-password';
            args = [
              user,
              requireField(input.domain, 'domain', input.action),
              requireField(input.ftpUser, 'ftpUser', input.action),
              requireField(input.ftpPassword, 'ftpPassword', input.action),
            ];
            break;
          case 'delete_ftp':
            command = 'v-delete-web-domain-ftp';
            args = [
              user,
              requireField(input.domain, 'domain', input.action),
              requireField(input.ftpUser, 'ftpUser', input.action),
            ];
            break;
          case 'suspend':
            command = 'v-suspend-web-domain';
            args = buildPositionalArgs([
              user,
              requireField(input.domain, 'domain', input.action),
              input.restart,
            ]);
            break;
          case 'unsuspend':
            command = 'v-unsuspend-web-domain';
            args = buildPositionalArgs([
              user,
              requireField(input.domain, 'domain', input.action),
              input.restart,
            ]);
            break;
          case 'rebuild':
            command = 'v-rebuild-web-domain';
            args = buildPositionalArgs([
              user,
              requireField(input.domain, 'domain', input.action),
              input.restart,
            ]);
            break;
          case 'delete':
            command = 'v-delete-web-domain';
            args = buildPositionalArgs([
              user,
              requireField(input.domain, 'domain', input.action),
              input.restart,
            ]);
            break;
        }

        return toToolResult(
          await executor.run({
            server: input.server,
            command,
            args,
            dryRun: input.dryRun,
            confirm: input.confirm,
          }),
        );
      } catch (err) {
        return errorResult(err instanceof Error ? err.message : String(err));
      }
    },
  );

  // 7. DNS
  server.registerTool(
    'hestia_dns',
    {
      title: 'Manage HestiaCP DNS Zones & Records',
      description:
        'List DNS zones, records, and DNSSEC keys; create/update DNS zones and records or toggle DNSSEC (write mode); or delete records/zones (full mode + confirm=true).',
      inputSchema: z.object({
        server: z.string().optional().describe('Target server ID.'),
        action: z.enum([
          'list_domains',
          'list_records',
          'dnssec_key',
          'add_domain',
          'add_record',
          'change_record',
          'set_dnssec',
          'suspend_domain',
          'unsuspend_domain',
          'delete_record',
          'delete_domain',
        ]),
        user: z.string().describe('HestiaCP user account owner.'),
        domain: z.string().optional().describe('DNS zone domain name.'),
        ip: z.string().optional().describe('Default A record IP (for add_domain).'),
        record: z.string().optional().describe('Record name, e.g. @, www, mail.'),
        type: z.string().optional().describe('Record type, e.g. A, AAAA, CNAME, MX, TXT, SRV, CAA.'),
        value: z.string().optional().describe('Record value/target.'),
        priority: z.string().optional().describe('MX/SRV priority (optional).'),
        recordId: z.string().optional().describe('Numeric DNS record ID (for change_record / delete_record).'),
        ttl: z.string().optional().describe('Record TTL in seconds (optional).'),
        dnssecStatus: YesNoSchema.optional().describe('Enable/disable DNSSEC (yes/no).'),
        restart: YesNoSchema.optional().describe('Reload DNS service (yes/no).'),
        dryRun: z.boolean().optional(),
        confirm: z.boolean().optional(),
      }),
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false },
    },
    async (input) => {
      try {
        const user = input.user.trim();
        let command: string;
        let args: string[] = [];

        switch (input.action) {
          case 'list_domains':
            command = 'v-list-dns-domains';
            args = [user];
            break;
          case 'list_records':
            command = 'v-list-dns-records';
            args = [user, requireField(input.domain, 'domain', input.action)];
            break;
          case 'dnssec_key':
            command = 'v-list-dnssec-public-key';
            args = [user, requireField(input.domain, 'domain', input.action)];
            break;
          case 'add_domain':
            command = 'v-add-dns-domain';
            args = [
              user,
              requireField(input.domain, 'domain', input.action),
              requireField(input.ip, 'ip', input.action),
            ];
            break;
          case 'add_record':
            command = 'v-add-dns-record';
            args = buildPositionalArgs([
              user,
              requireField(input.domain, 'domain', input.action),
              requireField(input.record, 'record', input.action),
              requireField(input.type, 'type', input.action),
              requireField(input.value, 'value', input.action),
              input.priority,
              input.recordId,
              input.restart,
              input.ttl,
            ]);
            break;
          case 'change_record':
            command = 'v-change-dns-record';
            args = buildPositionalArgs([
              user,
              requireField(input.domain, 'domain', input.action),
              requireField(input.recordId, 'recordId', input.action),
              requireField(input.record, 'record', input.action),
              requireField(input.type, 'type', input.action),
              requireField(input.value, 'value', input.action),
              input.priority,
              input.restart,
              input.ttl,
            ]);
            break;
          case 'set_dnssec':
            command = 'v-change-dns-domain-dnssec';
            args = [
              user,
              requireField(input.domain, 'domain', input.action),
              requireField(input.dnssecStatus, 'dnssecStatus', input.action),
            ];
            break;
          case 'suspend_domain':
            command = 'v-suspend-dns-domain';
            args = buildPositionalArgs([
              user,
              requireField(input.domain, 'domain', input.action),
              input.restart,
            ]);
            break;
          case 'unsuspend_domain':
            command = 'v-unsuspend-dns-domain';
            args = [user, requireField(input.domain, 'domain', input.action)];
            break;
          case 'delete_record':
            command = 'v-delete-dns-record';
            args = buildPositionalArgs([
              user,
              requireField(input.domain, 'domain', input.action),
              requireField(input.recordId, 'recordId', input.action),
              input.restart,
            ]);
            break;
          case 'delete_domain':
            command = 'v-delete-dns-domain';
            args = [user, requireField(input.domain, 'domain', input.action)];
            break;
        }

        return toToolResult(
          await executor.run({
            server: input.server,
            command,
            args,
            dryRun: input.dryRun,
            confirm: input.confirm,
          }),
        );
      } catch (err) {
        return errorResult(err instanceof Error ? err.message : String(err));
      }
    },
  );

  // 8. Mail
  server.registerTool(
    'hestia_mail',
    {
      title: 'Manage HestiaCP Mail Domains & Accounts',
      description:
        'List mail domains, mailboxes, SSL, and DKIM DNS records; create/update mail domains, mailboxes, DKIM, catch-all, aliases, forwards, and autoreply (write mode); or delete mail resources (full mode + confirm=true).',
      inputSchema: z.object({
        server: z.string().optional().describe('Target server ID.'),
        action: z.enum([
          'list_domains',
          'list_accounts',
          'get_account',
          'ssl',
          'dkim_dns',
          'add_domain',
          'enable_dkim',
          'set_catchall',
          'enable_webmail',
          'disable_webmail',
          'suspend_domain',
          'unsuspend_domain',
          'delete_domain',
          'add_account',
          'change_password',
          'change_quota',
          'add_alias',
          'delete_alias',
          'add_forward',
          'delete_forward',
          'set_autoreply',
          'delete_autoreply',
          'suspend_account',
          'unsuspend_account',
          'delete_account',
          'update_disk',
        ]),
        user: z.string().describe('HestiaCP user account owner.'),
        domain: z.string().optional().describe('Mail domain name.'),
        account: z.string().optional().describe('Mailbox local-part (before @).'),
        password: z.string().optional().describe('Mailbox password.'),
        quota: z.string().optional().describe('Mailbox quota in MB or "unlimited".'),
        alias: z.string().optional().describe('Mailbox alias local-part (for add_alias / delete_alias).'),
        email: z.string().optional().describe('Target email address (for set_catchall / add_forward / delete_forward).'),
        message: z.string().optional().describe('Autoreply message text (for set_autoreply).'),
        antispam: YesNoSchema.optional(),
        antivirus: YesNoSchema.optional(),
        dkim: YesNoSchema.optional(),
        dkimSize: z.enum(['1024', '2048', '4096']).optional(),
        webmail: z.string().optional().describe('Webmail client name (e.g. roundcube, snappymail).'),
        restart: YesNoSchema.optional(),
        dryRun: z.boolean().optional(),
        confirm: z.boolean().optional(),
      }),
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false },
    },
    async (input) => {
      try {
        const user = input.user.trim();
        let command: string;
        let args: string[] = [];

        switch (input.action) {
          case 'list_domains':
            command = 'v-list-mail-domains';
            args = [user];
            break;
          case 'list_accounts':
            command = 'v-list-mail-accounts';
            args = [user, requireField(input.domain, 'domain', input.action)];
            break;
          case 'get_account':
            command = 'v-list-mail-account';
            args = [
              user,
              requireField(input.domain, 'domain', input.action),
              requireField(input.account, 'account', input.action),
            ];
            break;
          case 'ssl':
            command = 'v-list-mail-domain-ssl';
            args = [user, requireField(input.domain, 'domain', input.action)];
            break;
          case 'dkim_dns':
            command = 'v-list-mail-domain-dkim-dns';
            args = [user, requireField(input.domain, 'domain', input.action)];
            break;
          case 'add_domain':
            command = 'v-add-mail-domain';
            args = buildPositionalArgs([
              user,
              requireField(input.domain, 'domain', input.action),
              input.antispam,
              input.antivirus,
              input.dkim,
              input.dkimSize,
              input.restart,
            ]);
            break;
          case 'enable_dkim':
            command = 'v-add-mail-domain-dkim';
            args = buildPositionalArgs([
              user,
              requireField(input.domain, 'domain', input.action),
              input.dkimSize,
            ]);
            break;
          case 'set_catchall':
            command = 'v-change-mail-domain-catchall';
            args = [
              user,
              requireField(input.domain, 'domain', input.action),
              requireField(input.email, 'email', input.action),
            ];
            break;
          case 'enable_webmail':
            command = 'v-add-mail-domain-webmail';
            args = buildPositionalArgs([
              user,
              requireField(input.domain, 'domain', input.action),
              input.webmail,
              input.restart,
            ]);
            break;
          case 'disable_webmail':
            command = 'v-delete-mail-domain-webmail';
            args = buildPositionalArgs([
              user,
              requireField(input.domain, 'domain', input.action),
              input.restart,
            ]);
            break;
          case 'suspend_domain':
            command = 'v-suspend-mail-domain';
            args = [user, requireField(input.domain, 'domain', input.action)];
            break;
          case 'unsuspend_domain':
            command = 'v-unsuspend-mail-domain';
            args = [user, requireField(input.domain, 'domain', input.action)];
            break;
          case 'delete_domain':
            command = 'v-delete-mail-domain';
            args = [user, requireField(input.domain, 'domain', input.action)];
            break;
          case 'add_account':
            command = 'v-add-mail-account';
            args = buildPositionalArgs([
              user,
              requireField(input.domain, 'domain', input.action),
              requireField(input.account, 'account', input.action),
              requireField(input.password, 'password', input.action),
              input.quota,
            ]);
            break;
          case 'change_password':
            command = 'v-change-mail-account-password';
            args = [
              user,
              requireField(input.domain, 'domain', input.action),
              requireField(input.account, 'account', input.action),
              requireField(input.password, 'password', input.action),
            ];
            break;
          case 'change_quota':
            command = 'v-change-mail-account-quota';
            args = [
              user,
              requireField(input.domain, 'domain', input.action),
              requireField(input.account, 'account', input.action),
              requireField(input.quota, 'quota', input.action),
            ];
            break;
          case 'add_alias':
            command = 'v-add-mail-account-alias';
            args = [
              user,
              requireField(input.domain, 'domain', input.action),
              requireField(input.account, 'account', input.action),
              requireField(input.alias, 'alias', input.action),
            ];
            break;
          case 'delete_alias':
            command = 'v-delete-mail-account-alias';
            args = [
              user,
              requireField(input.domain, 'domain', input.action),
              requireField(input.account, 'account', input.action),
              requireField(input.alias, 'alias', input.action),
            ];
            break;
          case 'add_forward':
            command = 'v-add-mail-account-forward';
            args = [
              user,
              requireField(input.domain, 'domain', input.action),
              requireField(input.account, 'account', input.action),
              requireField(input.email, 'email', input.action),
            ];
            break;
          case 'delete_forward':
            command = 'v-delete-mail-account-forward';
            args = [
              user,
              requireField(input.domain, 'domain', input.action),
              requireField(input.account, 'account', input.action),
              requireField(input.email, 'email', input.action),
            ];
            break;
          case 'set_autoreply':
            command = 'v-add-mail-account-autoreply';
            args = [
              user,
              requireField(input.domain, 'domain', input.action),
              requireField(input.account, 'account', input.action),
              requireField(input.message, 'message', input.action),
            ];
            break;
          case 'delete_autoreply':
            command = 'v-delete-mail-account-autoreply';
            args = [
              user,
              requireField(input.domain, 'domain', input.action),
              requireField(input.account, 'account', input.action),
            ];
            break;
          case 'suspend_account':
            command = 'v-suspend-mail-account';
            args = [
              user,
              requireField(input.domain, 'domain', input.action),
              requireField(input.account, 'account', input.action),
            ];
            break;
          case 'unsuspend_account':
            command = 'v-unsuspend-mail-account';
            args = [
              user,
              requireField(input.domain, 'domain', input.action),
              requireField(input.account, 'account', input.action),
            ];
            break;
          case 'delete_account':
            command = 'v-delete-mail-account';
            args = [
              user,
              requireField(input.domain, 'domain', input.action),
              requireField(input.account, 'account', input.action),
            ];
            break;
          case 'update_disk':
            command = 'v-update-mail-domains-disk';
            args = [user];
            break;
        }

        return toToolResult(
          await executor.run({
            server: input.server,
            command,
            args,
            dryRun: input.dryRun,
            confirm: input.confirm,
          }),
        );
      } catch (err) {
        return errorResult(err instanceof Error ? err.message : String(err));
      }
    },
  );

  // 9. Databases
  server.registerTool(
    'hestia_databases',
    {
      title: 'Manage HestiaCP Databases',
      description:
        'List databases, DB hosts, and DB server status; create/dump/suspend databases or rotate passwords (write mode); or delete databases (full mode + confirm=true).',
      inputSchema: z.object({
        server: z.string().optional().describe('Target server ID.'),
        action: z.enum([
          'list',
          'hosts',
          'status',
          'add',
          'change_password',
          'dump',
          'suspend',
          'unsuspend',
          'delete',
          'update_disk',
        ]),
        user: z.string().optional().describe('HestiaCP user account owner (required for user-scoped actions).'),
        database: z.string().optional().describe('Database name (note: Hestia prefixes with user_ on add).'),
        dbUser: z.string().optional().describe('Database username (for add).'),
        dbPassword: z.string().optional().describe('Database password (for add / change_password).'),
        dbType: z.enum(['mysql', 'pgsql']).optional().describe('Database type (default: mysql).'),
        dbHost: z.string().optional().describe('Database host (default: localhost).'),
        charset: z.string().optional().describe('Database charset (default: utf8mb4).'),
        dumpFile: z.string().optional().describe('Dump file path/name (for dump).'),
        compression: z.string().optional().describe('Dump compression level/codec (for dump).'),
        dryRun: z.boolean().optional(),
        confirm: z.boolean().optional(),
      }),
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false },
    },
    async (input) => {
      try {
        let command: string;
        let args: string[] = [];

        switch (input.action) {
          case 'hosts':
            command = 'v-list-database-hosts';
            break;
          case 'status':
            command = 'v-list-sys-db-status';
            break;
          case 'list':
            command = 'v-list-databases';
            args = [requireField(input.user, 'user', input.action)];
            break;
          case 'add':
            command = 'v-add-database';
            args = buildPositionalArgs([
              requireField(input.user, 'user', input.action),
              requireField(input.database, 'database', input.action),
              requireField(input.dbUser, 'dbUser', input.action),
              requireField(input.dbPassword, 'dbPassword', input.action),
              input.dbType,
              input.dbHost,
              input.charset,
            ]);
            break;
          case 'change_password':
            command = 'v-change-database-password';
            args = [
              requireField(input.user, 'user', input.action),
              requireField(input.database, 'database', input.action),
              requireField(input.dbPassword, 'dbPassword', input.action),
            ];
            break;
          case 'dump':
            command = 'v-dump-database';
            args = buildPositionalArgs([
              requireField(input.user, 'user', input.action),
              requireField(input.database, 'database', input.action),
              rejectTraversal(input.dumpFile, 'dumpFile'),
              input.compression,
            ]);
            break;
          case 'suspend':
            command = 'v-suspend-database';
            args = [
              requireField(input.user, 'user', input.action),
              requireField(input.database, 'database', input.action),
            ];
            break;
          case 'unsuspend':
            command = 'v-unsuspend-database';
            args = [
              requireField(input.user, 'user', input.action),
              requireField(input.database, 'database', input.action),
            ];
            break;
          case 'delete':
            command = 'v-delete-database';
            args = [
              requireField(input.user, 'user', input.action),
              requireField(input.database, 'database', input.action),
            ];
            break;
          case 'update_disk':
            command = 'v-update-databases-disk';
            args = [requireField(input.user, 'user', input.action)];
            break;
        }

        return toToolResult(
          await executor.run({
            server: input.server,
            command,
            args,
            dryRun: input.dryRun,
            confirm: input.confirm,
          }),
        );
      } catch (err) {
        return errorResult(err instanceof Error ? err.message : String(err));
      }
    },
  );

  // 10. Backups
  server.registerTool(
    'hestia_backups',
    {
      title: 'Manage HestiaCP Backups & Restores',
      description:
        'List classic/Restic backups, exclusions, and backup hosts; run or schedule backups (write mode); or restore/delete backups (full mode + confirm=true).',
      inputSchema: z.object({
        server: z.string().optional().describe('Target server ID.'),
        action: z.enum([
          'list',
          'list_restic',
          'exclusions',
          'list_hosts',
          'list_hosts_restic',
          'backup_user',
          'schedule_backup',
          'backup_restic',
          'restore_user',
          'restore_web_domain',
          'restore_user_restic',
          'restore_web_domain_restic',
          'restore_database_restic',
          'delete_backup',
        ]),
        user: z.string().optional().describe('HestiaCP user account.'),
        hostType: z.string().optional().describe('Backup host type (e.g. sftp, ftp, b2, rclone) for list_hosts*.'),
        backup: z.string().optional().describe('Classic backup archive filename (e.g. user.2026-01-01_00-00-00.tar).'),
        snapshot: z.string().optional().describe('Restic snapshot ID or "latest".'),
        domain: z.string().optional().describe('Web domain name (for restore_web_domain*).'),
        database: z.string().optional().describe('Database name (for restore_database_restic).'),
        web: z.string().optional().describe('Web domains to restore ("yes", "no", or comma list).'),
        dns: z.string().optional().describe('DNS zones to restore ("yes", "no", or comma list).'),
        mail: z.string().optional().describe('Mail domains to restore ("yes", "no", or comma list).'),
        db: z.string().optional().describe('Databases to restore ("yes", "no", or comma list).'),
        cron: z.string().optional().describe('Cron jobs to restore ("yes" or "no").'),
        udir: z.string().optional().describe('User dirs to restore ("yes", "no", or comma list).'),
        notify: YesNoSchema.optional().describe('Send email notification (yes/no).'),
        dryRun: z.boolean().optional(),
        confirm: z.boolean().optional(),
      }),
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false },
    },
    async (input) => {
      try {
        let command: string;
        let args: string[] = [];

        switch (input.action) {
          case 'list':
            command = 'v-list-user-backups';
            args = [requireField(input.user, 'user', input.action)];
            break;
          case 'list_restic':
            command = 'v-list-user-backups-restic';
            args = [requireField(input.user, 'user', input.action)];
            break;
          case 'exclusions':
            command = 'v-list-user-backup-exclusions';
            args = [requireField(input.user, 'user', input.action)];
            break;
          case 'list_hosts':
            command = 'v-list-backup-host';
            args = [requireField(input.hostType, 'hostType', input.action)];
            break;
          case 'list_hosts_restic':
            command = 'v-list-backup-host-restic';
            args = [requireField(input.hostType, 'hostType', input.action)];
            break;
          case 'backup_user':
            command = 'v-backup-user';
            args = buildPositionalArgs([
              requireField(input.user, 'user', input.action),
              input.notify ?? 'no',
            ]);
            break;
          case 'schedule_backup':
            command = 'v-schedule-user-backup';
            args = [requireField(input.user, 'user', input.action)];
            break;
          case 'backup_restic':
            command = 'v-backup-user-restic';
            args = buildPositionalArgs([
              requireField(input.user, 'user', input.action),
              input.notify ?? 'no',
            ]);
            break;
          case 'restore_user':
            command = 'v-restore-user';
            args = buildPositionalArgs([
              requireField(input.user, 'user', input.action),
              rejectTraversal(requireField(input.backup, 'backup', input.action), 'backup'),
              input.web,
              input.dns,
              input.mail,
              input.db,
              input.cron,
              rejectTraversal(input.udir, 'udir'),
              input.notify,
            ]);
            break;
          case 'restore_web_domain':
            command = 'v-restore-web-domain';
            args = buildPositionalArgs([
              requireField(input.user, 'user', input.action),
              rejectTraversal(requireField(input.backup, 'backup', input.action), 'backup'),
              requireField(input.domain, 'domain', input.action),
              input.notify,
            ]);
            break;
          case 'restore_user_restic':
            command = 'v-restore-user-restic';
            args = [
              requireField(input.user, 'user', input.action),
              requireField(input.snapshot, 'snapshot', input.action),
              input.web ?? 'yes',
              input.dns ?? 'yes',
              input.mail ?? 'yes',
              input.db ?? 'yes',
              input.cron ?? 'yes',
              input.udir ?? 'no',
            ];
            break;
          case 'restore_web_domain_restic':
            command = 'v-restore-web-domain-restic';
            args = [
              requireField(input.user, 'user', input.action),
              requireField(input.snapshot, 'snapshot', input.action),
              requireField(input.domain, 'domain', input.action),
            ];
            break;
          case 'restore_database_restic':
            command = 'v-restore-database-restic';
            args = [
              requireField(input.user, 'user', input.action),
              requireField(input.snapshot, 'snapshot', input.action),
              requireField(input.database, 'database', input.action),
            ];
            break;
          case 'delete_backup':
            command = 'v-delete-user-backup';
            args = [
              requireField(input.user, 'user', input.action),
              rejectTraversal(requireField(input.backup, 'backup', input.action), 'backup')!,
            ];
            break;
        }

        return toToolResult(
          await executor.run({
            server: input.server,
            command,
            args,
            dryRun: input.dryRun,
            confirm: input.confirm,
          }),
        );
      } catch (err) {
        return errorResult(err instanceof Error ? err.message : String(err));
      }
    },
  );

  // 11. Cron
  server.registerTool(
    'hestia_cron',
    {
      title: 'Manage HestiaCP Cron Jobs',
      description:
        'List cron jobs for a user; suspend/unsuspend jobs (write mode); or add/change/delete cron jobs (full mode + confirm=true).',
      inputSchema: z.object({
        server: z.string().optional().describe('Target server ID.'),
        action: z.enum(['list', 'suspend', 'unsuspend', 'add', 'change', 'delete']),
        user: z.string().describe('HestiaCP user account owner.'),
        jobId: z.string().optional().describe('Cron job ID (for suspend/unsuspend/change/delete, or optional for add).'),
        min: z.string().optional().describe('Cron minute field (e.g. "0", "*/5", "*").'),
        hour: z.string().optional().describe('Cron hour field.'),
        day: z.string().optional().describe('Cron day-of-month field.'),
        month: z.string().optional().describe('Cron month field.'),
        wday: z.string().optional().describe('Cron day-of-week field.'),
        cronCommand: z.string().optional().describe('Command executed by cron.'),
        restart: YesNoSchema.optional(),
        dryRun: z.boolean().optional(),
        confirm: z.boolean().optional(),
      }),
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false },
    },
    async (input) => {
      try {
        const user = input.user.trim();
        let command: string;
        let args: string[] = [];

        switch (input.action) {
          case 'list':
            command = 'v-list-cron-jobs';
            args = [user];
            break;
          case 'suspend':
            command = 'v-suspend-cron-job';
            args = buildPositionalArgs([
              user,
              requireField(input.jobId, 'jobId', input.action),
              input.restart,
            ]);
            break;
          case 'unsuspend':
            command = 'v-unsuspend-cron-job';
            args = buildPositionalArgs([
              user,
              requireField(input.jobId, 'jobId', input.action),
              input.restart,
            ]);
            break;
          case 'add':
            command = 'v-add-cron-job';
            args = buildPositionalArgs([
              user,
              requireField(input.min, 'min', input.action),
              requireField(input.hour, 'hour', input.action),
              requireField(input.day, 'day', input.action),
              requireField(input.month, 'month', input.action),
              requireField(input.wday, 'wday', input.action),
              requireField(input.cronCommand, 'cronCommand', input.action),
              input.jobId,
              input.restart,
            ]);
            break;
          case 'change':
            command = 'v-change-cron-job';
            args = [
              user,
              requireField(input.jobId, 'jobId', input.action),
              requireField(input.min, 'min', input.action),
              requireField(input.hour, 'hour', input.action),
              requireField(input.day, 'day', input.action),
              requireField(input.month, 'month', input.action),
              requireField(input.wday, 'wday', input.action),
              requireField(input.cronCommand, 'cronCommand', input.action),
            ];
            break;
          case 'delete':
            command = 'v-delete-cron-job';
            args = [user, requireField(input.jobId, 'jobId', input.action)];
            break;
        }

        return toToolResult(
          await executor.run({
            server: input.server,
            command,
            args,
            dryRun: input.dryRun,
            confirm: input.confirm,
          }),
        );
      } catch (err) {
        return errorResult(err instanceof Error ? err.message : String(err));
      }
    },
  );

  return server;
}
