export const COMMAND_DOMAINS = [
  'system',
  'firewall',
  'users',
  'web',
  'dns',
  'mail',
  'databases',
  'backups',
  'cron',
] as const;

export type CommandDomain = (typeof COMMAND_DOMAINS)[number];
export type RiskLevel = 'read' | 'write' | 'destructive' | 'system' | 'blocked';

export interface CommandEntry {
  readonly name: string;
  readonly domain: CommandDomain;
  readonly risk: Exclude<RiskLevel, 'blocked'>;
  readonly usage: string;
  readonly summary: string;
  readonly supportsJson?: boolean;
  readonly forceJson?: boolean;
  readonly defaultArgs?: Readonly<Record<number, string>>;
  readonly longRunning?: boolean;
  readonly secretArgIndices?: readonly number[];
  readonly userArgIndex?: number;
  readonly domainArgIndex?: number;
  readonly aliasesArgIndex?: number;
  readonly globalAllUsers?: boolean;
  readonly wholeAccountMutation?: boolean;
}

export interface HestiaExitCodeInfo {
  readonly code: number;
  readonly name: string;
  readonly description: string;
}

/**
 * Official HestiaCP CLI/API exit codes from /usr/local/hestia/func/main.sh.
 */
export const HESTIA_EXIT_CODES: Readonly<Record<number, HestiaExitCodeInfo>> = {
  0: { code: 0, name: 'OK', description: 'Command completed successfully.' },
  1: { code: 1, name: 'E_ARGS', description: 'Not enough arguments provided.' },
  2: { code: 2, name: 'E_INVALID', description: 'Object or argument is invalid.' },
  3: { code: 3, name: 'E_NOTEXIST', description: 'Object does not exist.' },
  4: { code: 4, name: 'E_EXISTS', description: 'Object already exists.' },
  5: { code: 5, name: 'E_SUSPENDED', description: 'Object is already suspended.' },
  6: { code: 6, name: 'E_UNSUSPENDED', description: 'Object is already unsuspended.' },
  7: { code: 7, name: 'E_INUSE', description: 'Object cannot be deleted because it is in use.' },
  8: { code: 8, name: 'E_LIMIT', description: 'Object cannot be created due to package limits.' },
  9: { code: 9, name: 'E_PASSWORD', description: 'Authentication failed / wrong password.' },
  10: { code: 10, name: 'E_FORBIDEN', description: 'Access forbidden for this key, user, or IP.' },
  11: { code: 11, name: 'E_DISABLED', description: 'Subsystem or API is disabled.' },
  12: { code: 12, name: 'E_PARSING', description: 'Configuration is broken or cannot be parsed.' },
  13: { code: 13, name: 'E_DISK', description: 'Not enough disk space.' },
  14: { code: 14, name: 'E_LA', description: 'Server load average is too high.' },
  15: { code: 15, name: 'E_CONNECT', description: 'Connection failed; remote host unreachable.' },
  16: { code: 16, name: 'E_FTP', description: 'FTP server is not responding.' },
  17: { code: 17, name: 'E_DB', description: 'Database server is not responding.' },
  18: { code: 18, name: 'E_RRD', description: 'RRDtool failed to update database.' },
  19: { code: 19, name: 'E_UPDATE', description: 'Update operation failed.' },
  20: { code: 20, name: 'E_RESTART', description: 'Service restart failed.' },
};

export function describeExitCode(code: number): HestiaExitCodeInfo {
  return (
    HESTIA_EXIT_CODES[code] ?? {
      code,
      name: `EXIT_${code}`,
      description: `Command exited with status ${code}.`,
    }
  );
}

/**
 * Internal, credential-exposing, or arbitrary-execution HestiaCP helpers.
 * Permanently blocked in all access modes.
 */
export const BLOCKED_COMMANDS: Readonly<Record<string, string>> = {
  'v-run-cli-cmd': 'Executes arbitrary CLI binaries and bypasses policy.',
  'v-open-fs-file': 'Reads arbitrary files on the host filesystem.',
  'v-open-fs-config': 'Reads arbitrary /etc and /var/lib configuration files.',
  'v-list-access-key': 'Exposes plaintext SECRET_ACCESS_KEY values.',
  'v-check-user-password': 'Internal password verification helper.',
  'v-check-user-hash': 'Internal password hash verifier.',
  'v-check-user-2fa': 'Internal 2FA verification helper.',
  'v-check-api-key': 'Internal legacy API key verifier.',
  'v-check-access-key': 'Internal access key verifier.',
  'v-check-mail-account-hash': 'Internal mail account hash verifier.',
  'v-get-user-salt': 'Internal password salt helper.',
  'v-generate-password-hash': 'Internal password hash generator accepting raw secrets.',
  'v-make-tmp-file': 'Internal API temporary file helper.',
  'v-add-sys-dependencies': 'Internal Composer dependency bootstrapper.',
  'v-update-sys-hestia-git': 'Installs unverified HestiaCP code from arbitrary Git branches.',
};

/**
 * Curated native HestiaCP CLI commands verified against upstream docs/docs/reference/cli.md.
 */
export const COMMAND_CATALOG: readonly CommandEntry[] = [
  // --- System & Services ---
  {
    name: 'v-list-sys-info',
    domain: 'system',
    risk: 'read',
    usage: 'v-list-sys-info [FORMAT]',
    summary: 'List host OS, HestiaCP version, hostname, uptime, and load average.',
    supportsJson: true,
  },
  {
    name: 'v-list-sys-services',
    domain: 'system',
    risk: 'read',
    usage: 'v-list-sys-services [FORMAT]',
    summary: 'List managed HestiaCP system services and their running state.',
    supportsJson: true,
  },
  {
    name: 'v-list-sys-disk-status',
    domain: 'system',
    risk: 'read',
    usage: 'v-list-sys-disk-status',
    summary: 'Show host disk usage (df -h), inode usage (df -ih), disk I/O stats, and partitions.',
    supportsJson: false,
  },
  {
    name: 'v-list-sys-memory-status',
    domain: 'system',
    risk: 'read',
    usage: 'v-list-sys-memory-status',
    summary: 'Show host memory and swap usage summary.',
    supportsJson: false,
  },
  {
    name: 'v-list-sys-cpu-status',
    domain: 'system',
    risk: 'read',
    usage: 'v-list-sys-cpu-status',
    summary: 'Show host CPU load, task counts, and utilization summary.',
    supportsJson: false,
  },
  {
    name: 'v-list-sys-web-status',
    domain: 'system',
    risk: 'read',
    usage: 'v-list-sys-web-status',
    summary: 'Show web server (nginx/Apache) live status summary.',
    supportsJson: false,
  },
  {
    name: 'v-list-sys-mail-status',
    domain: 'system',
    risk: 'read',
    usage: 'v-list-sys-mail-status',
    summary: 'Show mail server (Exim/Dovecot) queue and status summary.',
    supportsJson: false,
  },
  {
    name: 'v-list-sys-dns-status',
    domain: 'system',
    risk: 'read',
    usage: 'v-list-sys-dns-status',
    summary: 'Show DNS server (BIND/named) status summary.',
    supportsJson: false,
  },
  {
    name: 'v-list-sys-network-status',
    domain: 'system',
    risk: 'read',
    usage: 'v-list-sys-network-status',
    summary: 'Show network interface and socket statistics summary.',
    supportsJson: false,
  },
  {
    name: 'v-list-sys-config',
    domain: 'system',
    risk: 'read',
    usage: 'v-list-sys-config [FORMAT]',
    summary: 'List HestiaCP panel configuration (sensitive fields redacted).',
    supportsJson: true,
    forceJson: true,
  },
  {
    name: 'v-list-sys-ips',
    domain: 'system',
    risk: 'read',
    usage: 'v-list-sys-ips [FORMAT]',
    summary: 'List IP addresses assigned to the server.',
    supportsJson: true,
  },
  {
    name: 'v-list-sys-php',
    domain: 'system',
    risk: 'read',
    usage: 'v-list-sys-php [FORMAT]',
    summary: 'List installed PHP-FPM versions.',
    supportsJson: true,
  },
  {
    name: 'v-list-sys-hestia-updates',
    domain: 'system',
    risk: 'read',
    usage: 'v-list-sys-hestia-updates [FORMAT]',
    summary: 'Check available HestiaCP package updates.',
    supportsJson: true,
  },
  {
    name: 'v-list-sys-hestia-ssl',
    domain: 'system',
    risk: 'read',
    usage: 'v-list-sys-hestia-ssl [FORMAT]',
    summary: 'Inspect panel SSL certificate metadata (private key redacted).',
    supportsJson: true,
    forceJson: true,
  },
  {
    name: 'v-list-access-keys',
    domain: 'system',
    risk: 'read',
    usage: 'v-list-access-keys [USER] [FORMAT]',
    summary: 'List API access key metadata (never reveals secret keys).',
    supportsJson: true,
    userArgIndex: 0,
  },
  {
    name: 'v-restart-service',
    domain: 'system',
    risk: 'system',
    usage: 'v-restart-service SERVICE [RESTART]',
    summary: 'Restart a HestiaCP-managed system service.',
  },
  {
    name: 'v-add-web-php',
    domain: 'system',
    risk: 'system',
    usage: 'v-add-web-php VERSION',
    summary: 'Install an additional PHP-FPM version via HestiaCP.',
    longRunning: true,
  },
  {
    name: 'v-delete-web-php',
    domain: 'system',
    risk: 'system',
    usage: 'v-delete-web-php VERSION',
    summary: 'Remove a PHP-FPM version via HestiaCP.',
    longRunning: true,
  },
  {
    name: 'v-change-sys-php',
    domain: 'system',
    risk: 'system',
    usage: 'v-change-sys-php VERSION',
    summary: 'Change the default system PHP CLI version.',
  },
  {
    name: 'v-add-letsencrypt-host',
    domain: 'system',
    risk: 'system',
    usage: 'v-add-letsencrypt-host',
    summary: "Issue/renew the server hostname's Let's Encrypt certificate (panel/mail).",
    longRunning: true,
  },
  {
    name: 'v-update-letsencrypt-ssl',
    domain: 'system',
    risk: 'system',
    usage: 'v-update-letsencrypt-ssl',
    summary: "Renew expiring Let's Encrypt certificates across all users.",
    longRunning: true,
  },
  {
    name: 'v-update-sys-hestia-all',
    domain: 'system',
    risk: 'system',
    usage: 'v-update-sys-hestia-all',
    summary: 'Update HestiaCP packages to the latest stable release.',
    longRunning: true,
  },

  // --- Firewall ---
  {
    name: 'v-list-firewall',
    domain: 'firewall',
    risk: 'read',
    usage: 'v-list-firewall [FORMAT]',
    summary: 'List HestiaCP firewall rules.',
    supportsJson: true,
  },
  {
    name: 'v-list-firewall-ban',
    domain: 'firewall',
    risk: 'read',
    usage: 'v-list-firewall-ban [FORMAT]',
    summary: 'List banned IPs in HestiaCP firewall / Fail2Ban.',
    supportsJson: true,
  },
  {
    name: 'v-list-firewall-ipset',
    domain: 'firewall',
    risk: 'read',
    usage: 'v-list-firewall-ipset [FORMAT]',
    summary: 'List configured firewall IPset lists.',
    supportsJson: true,
  },
  {
    name: 'v-add-firewall-rule',
    domain: 'firewall',
    risk: 'system',
    usage: 'v-add-firewall-rule ACTION IPV4_CIDR PORT [PROTOCOL] [COMMENT] [RULE]',
    summary: 'Add a HestiaCP firewall rule.',
  },
  {
    name: 'v-delete-firewall-rule',
    domain: 'firewall',
    risk: 'system',
    usage: 'v-delete-firewall-rule RULE',
    summary: 'Delete a HestiaCP firewall rule by rule ID.',
  },
  {
    name: 'v-add-firewall-ban',
    domain: 'firewall',
    risk: 'system',
    usage: 'v-add-firewall-ban IPV4_CIDR CHAIN',
    summary: 'Ban an IP/CIDR on a HestiaCP firewall chain (SSH, MAIL, WEB, HESTIA, etc.).',
  },
  {
    name: 'v-delete-firewall-ban',
    domain: 'firewall',
    risk: 'system',
    usage: 'v-delete-firewall-ban IPV4_CIDR CHAIN',
    summary: 'Remove an IP/CIDR ban from a HestiaCP firewall chain.',
  },
  {
    name: 'v-update-firewall',
    domain: 'firewall',
    risk: 'system',
    usage: 'v-update-firewall',
    summary: 'Reload/apply HestiaCP firewall rules.',
  },

  // --- Users ---
  {
    name: 'v-list-users',
    domain: 'users',
    risk: 'read',
    usage: 'v-list-users [FORMAT]',
    summary: 'List all HestiaCP users with quotas and usage.',
    supportsJson: true,
    forceJson: true,
  },
  {
    name: 'v-list-user',
    domain: 'users',
    risk: 'read',
    usage: 'v-list-user USER [FORMAT]',
    summary: 'Get detailed configuration and limits for a single user.',
    supportsJson: true,
    forceJson: true,
    userArgIndex: 0,
  },
  {
    name: 'v-list-user-packages',
    domain: 'users',
    risk: 'read',
    usage: 'v-list-user-packages [FORMAT]',
    summary: 'List available hosting packages.',
    supportsJson: true,
  },
  {
    name: 'v-list-user-stats',
    domain: 'users',
    risk: 'read',
    usage: 'v-list-user-stats USER [FORMAT]',
    summary: 'List historical disk, bandwidth, and resource stats for a user.',
    supportsJson: true,
    userArgIndex: 0,
  },
  {
    name: 'v-list-user-ssh-key',
    domain: 'users',
    risk: 'read',
    usage: 'v-list-user-ssh-key USER [FORMAT]',
    summary: 'List SSH authorized public keys for a user.',
    supportsJson: true,
    userArgIndex: 0,
  },
  {
    name: 'v-list-user-log',
    domain: 'users',
    risk: 'read',
    usage: 'v-list-user-log USER [FORMAT]',
    summary: 'List panel activity log entries for a user.',
    supportsJson: true,
    userArgIndex: 0,
  },
  {
    name: 'v-list-fs-directory',
    domain: 'users',
    risk: 'read',
    usage: 'v-list-fs-directory USER [DIRECTORY]',
    summary: 'List entries (type, permissions, timestamp, owner, size, name) in a directory inside a user home.',
    supportsJson: false,
    userArgIndex: 0,
  },
  {
    name: 'v-update-user-disk',
    domain: 'users',
    risk: 'write',
    usage: 'v-update-user-disk USER',
    summary: 'Recalculate and refresh cached disk usage totals for a user.',
    userArgIndex: 0,
    longRunning: true,
  },
  {
    name: 'v-add-user',
    domain: 'users',
    risk: 'write',
    usage: 'v-add-user USER PASSWORD EMAIL [PACKAGE] [NAME] [LASTNAME]',
    summary: 'Create a new HestiaCP user account.',
    userArgIndex: 0,
    secretArgIndices: [1],
  },
  {
    name: 'v-change-user-package',
    domain: 'users',
    risk: 'write',
    usage: 'v-change-user-package USER PACKAGE [FORCE]',
    summary: 'Change the hosting package assigned to a user.',
    userArgIndex: 0,
  },
  {
    name: 'v-change-user-password',
    domain: 'users',
    risk: 'write',
    usage: 'v-change-user-password USER PASSWORD',
    summary: 'Change a HestiaCP user password.',
    userArgIndex: 0,
    secretArgIndices: [1],
  },
  {
    name: 'v-change-user-php-cli',
    domain: 'users',
    risk: 'write',
    usage: 'v-change-user-php-cli USER VERSION',
    summary: 'Set a user default PHP CLI version.',
    userArgIndex: 0,
  },
  {
    name: 'v-add-user-ssh-key',
    domain: 'users',
    risk: 'write',
    usage: 'v-add-user-ssh-key USER KEY',
    summary: 'Add an SSH public key to a user account.',
    userArgIndex: 0,
  },
  {
    name: 'v-delete-user-ssh-key',
    domain: 'users',
    risk: 'destructive',
    usage: 'v-delete-user-ssh-key USER KEY',
    summary: 'Remove an SSH public key from a user account.',
    userArgIndex: 0,
  },
  {
    name: 'v-suspend-user',
    domain: 'users',
    risk: 'write',
    usage: 'v-suspend-user USER [RESTART]',
    summary: 'Suspend a user account and its hosted services.',
    userArgIndex: 0,
    wholeAccountMutation: true,
  },
  {
    name: 'v-unsuspend-user',
    domain: 'users',
    risk: 'write',
    usage: 'v-unsuspend-user USER [RESTART]',
    summary: 'Unsuspend a user account.',
    userArgIndex: 0,
    wholeAccountMutation: true,
  },
  {
    name: 'v-rebuild-user',
    domain: 'users',
    risk: 'write',
    usage: 'v-rebuild-user USER [RESTART]',
    summary: 'Rebuild web, DNS, mail, and cron configs for a user from HestiaCP templates.',
    userArgIndex: 0,
    longRunning: true,
    wholeAccountMutation: true,
  },
  {
    name: 'v-delete-user',
    domain: 'users',
    risk: 'destructive',
    usage: 'v-delete-user USER [RESTART]',
    summary: 'Permanently delete a user and all of their sites, mail, DNS, and databases.',
    userArgIndex: 0,
    wholeAccountMutation: true,
  },
  {
    name: 'v-change-user-shell',
    domain: 'users',
    risk: 'system',
    usage: 'v-change-user-shell USER SHELL',
    summary: 'Change a user login shell (e.g., nologin, bash).',
    userArgIndex: 0,
  },
  {
    name: 'v-add-user-sftp-jail',
    domain: 'users',
    risk: 'write',
    usage: 'v-add-user-sftp-jail USER [RESTART]',
    summary: 'Enable SFTP chroot jail for a user.',
    userArgIndex: 0,
    longRunning: true,
  },
  {
    name: 'v-delete-user-sftp-jail',
    domain: 'users',
    risk: 'destructive',
    usage: 'v-delete-user-sftp-jail USER',
    summary: 'Disable SFTP chroot jail for a user.',
    userArgIndex: 0,
  },

  // --- Web Domains, Templates, SSL, Cache, Redirects, FTP ---
  {
    name: 'v-list-web-domains',
    domain: 'web',
    risk: 'read',
    usage: 'v-list-web-domains USER [FORMAT]',
    summary: 'List web domains owned by a user.',
    supportsJson: true,
    userArgIndex: 0,
  },
  {
    name: 'v-list-web-domain',
    domain: 'web',
    risk: 'read',
    usage: 'v-list-web-domain USER DOMAIN [FORMAT]',
    summary: 'Get full native configuration for a single web domain.',
    supportsJson: true,
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-list-web-domain-ssl',
    domain: 'web',
    risk: 'read',
    usage: 'v-list-web-domain-ssl USER DOMAIN [FORMAT]',
    summary: 'Inspect SSL certificate metadata for a web domain (private key redacted).',
    supportsJson: true,
    forceJson: true,
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-list-web-domain-accesslog',
    domain: 'web',
    risk: 'read',
    usage: 'v-list-web-domain-accesslog USER DOMAIN [LINES] [FORMAT]',
    summary: 'Read recent HTTP access log lines for a web domain.',
    supportsJson: true,
    defaultArgs: { 2: '70' },
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-list-web-domain-errorlog',
    domain: 'web',
    risk: 'read',
    usage: 'v-list-web-domain-errorlog USER DOMAIN [LINES] [FORMAT]',
    summary: 'Read recent HTTP/PHP error log lines for a web domain.',
    supportsJson: true,
    defaultArgs: { 2: '70' },
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-update-web-domains-disk',
    domain: 'web',
    risk: 'write',
    usage: 'v-update-web-domains-disk USER',
    summary: 'Recalculate cached disk usage for all web domains owned by a user.',
    userArgIndex: 0,
    longRunning: true,
  },
  {
    name: 'v-list-web-templates',
    domain: 'web',
    risk: 'read',
    usage: 'v-list-web-templates [FORMAT]',
    summary: 'List native web server templates (nginx or apache2).',
    supportsJson: true,
  },
  {
    name: 'v-list-web-templates-backend',
    domain: 'web',
    risk: 'read',
    usage: 'v-list-web-templates-backend [FORMAT]',
    summary: 'List native PHP-FPM backend templates (e.g., PHP-8_2, PHP-8_3, PHP-8_4).',
    supportsJson: true,
  },
  {
    name: 'v-list-web-templates-proxy',
    domain: 'web',
    risk: 'read',
    usage: 'v-list-web-templates-proxy [FORMAT]',
    summary: 'List native nginx proxy templates.',
    supportsJson: true,
  },
  {
    name: 'v-add-web-domain',
    domain: 'web',
    risk: 'write',
    usage: 'v-add-web-domain USER DOMAIN [IP] [RESTART] [ALIASES] [PROXY_EXTENSIONS]',
    summary: 'Add a new web domain to a user.',
    userArgIndex: 0,
    domainArgIndex: 1,
    aliasesArgIndex: 4,
  },
  {
    name: 'v-add-web-domain-alias',
    domain: 'web',
    risk: 'write',
    usage: 'v-add-web-domain-alias USER DOMAIN ALIASES [RESTART]',
    summary: 'Add one or more domain aliases to a web domain.',
    userArgIndex: 0,
    domainArgIndex: 1,
    aliasesArgIndex: 2,
  },
  {
    name: 'v-delete-web-domain-alias',
    domain: 'web',
    risk: 'destructive',
    usage: 'v-delete-web-domain-alias USER DOMAIN ALIAS [RESTART]',
    summary: 'Remove a domain alias from a web domain.',
    userArgIndex: 0,
    domainArgIndex: 1,
    aliasesArgIndex: 2,
  },
  {
    name: 'v-change-web-domain-tpl',
    domain: 'web',
    risk: 'write',
    usage: 'v-change-web-domain-tpl USER DOMAIN TEMPLATE [RESTART]',
    summary: 'Change the native HestiaCP web template for a domain.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-change-web-domain-backend-tpl',
    domain: 'web',
    risk: 'write',
    usage: 'v-change-web-domain-backend-tpl USER DOMAIN TEMPLATE [RESTART]',
    summary: 'Change the PHP-FPM backend template (PHP version) for a domain.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-change-web-domain-proxy-tpl',
    domain: 'web',
    risk: 'write',
    usage: 'v-change-web-domain-proxy-tpl USER DOMAIN TEMPLATE [EXTENSIONS] [RESTART]',
    summary: 'Change the native nginx proxy template for a domain.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-change-web-domain-docroot',
    domain: 'web',
    risk: 'write',
    usage: 'v-change-web-domain-docroot USER DOMAIN TARGET_DOMAIN [DIRECTORY] [PHP]',
    summary: 'Change the custom document root of a web domain natively.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-add-letsencrypt-domain',
    domain: 'web',
    risk: 'write',
    usage: 'v-add-letsencrypt-domain USER DOMAIN [ALIASES] [MAIL] [KEY_ALGO]',
    summary: "Issue and enable a Let's Encrypt SSL certificate for a web (and optionally mail) domain.",
    userArgIndex: 0,
    domainArgIndex: 1,
    aliasesArgIndex: 2,
    longRunning: true,
  },
  {
    name: 'v-delete-letsencrypt-domain',
    domain: 'web',
    risk: 'destructive',
    usage: 'v-delete-letsencrypt-domain USER DOMAIN [RESTART] [MAIL]',
    summary: "Disable Let's Encrypt SSL for a domain.",
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-delete-web-domain-ssl',
    domain: 'web',
    risk: 'destructive',
    usage: 'v-delete-web-domain-ssl USER DOMAIN [RESTART]',
    summary: 'Remove SSL configuration from a web domain.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-add-web-domain-ssl-force',
    domain: 'web',
    risk: 'write',
    usage: 'v-add-web-domain-ssl-force USER DOMAIN [RESTART] [QUIET]',
    summary: 'Enable automatic HTTP-to-HTTPS redirect on a web domain.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-delete-web-domain-ssl-force',
    domain: 'web',
    risk: 'destructive',
    usage: 'v-delete-web-domain-ssl-force USER DOMAIN [RESTART] [QUIET]',
    summary: 'Disable automatic HTTP-to-HTTPS redirect on a web domain.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-add-web-domain-ssl-hsts',
    domain: 'web',
    risk: 'write',
    usage: 'v-add-web-domain-ssl-hsts USER DOMAIN [RESTART] [QUIET]',
    summary: 'Enable HSTS on a web domain.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-delete-web-domain-ssl-hsts',
    domain: 'web',
    risk: 'destructive',
    usage: 'v-delete-web-domain-ssl-hsts USER DOMAIN [RESTART] [QUIET]',
    summary: 'Disable HSTS on a web domain.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-add-fastcgi-cache',
    domain: 'web',
    risk: 'write',
    usage: 'v-add-fastcgi-cache USER DOMAIN [DURATION] [RESTART]',
    summary: 'Enable native nginx FastCGI cache on a web domain.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-delete-fastcgi-cache',
    domain: 'web',
    risk: 'destructive',
    usage: 'v-delete-fastcgi-cache USER DOMAIN [RESTART]',
    summary: 'Disable native nginx FastCGI cache on a web domain.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-purge-nginx-cache',
    domain: 'web',
    risk: 'write',
    usage: 'v-purge-nginx-cache USER DOMAIN',
    summary: 'Purge nginx FastCGI/proxy cache for a web domain.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-add-web-domain-redirect',
    domain: 'web',
    risk: 'write',
    usage: 'v-add-web-domain-redirect USER DOMAIN REDIRECT [HTTPCODE] [RESTART]',
    summary: 'Enable native HestiaCP redirect for a web domain.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-delete-web-domain-redirect',
    domain: 'web',
    risk: 'destructive',
    usage: 'v-delete-web-domain-redirect USER DOMAIN [RESTART]',
    summary: 'Remove native redirect from a web domain.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-add-web-domain-ftp',
    domain: 'web',
    risk: 'write',
    usage: 'v-add-web-domain-ftp USER DOMAIN FTP_USER FTP_PASSWORD [FTP_PATH]',
    summary: 'Add an additional FTP account for a web domain.',
    userArgIndex: 0,
    domainArgIndex: 1,
    secretArgIndices: [3],
  },
  {
    name: 'v-change-web-domain-ftp-password',
    domain: 'web',
    risk: 'write',
    usage: 'v-change-web-domain-ftp-password USER DOMAIN FTP_USER FTP_PASSWORD',
    summary: 'Change password of an additional FTP account.',
    userArgIndex: 0,
    domainArgIndex: 1,
    secretArgIndices: [3],
  },
  {
    name: 'v-delete-web-domain-ftp',
    domain: 'web',
    risk: 'destructive',
    usage: 'v-delete-web-domain-ftp USER DOMAIN FTP_USER',
    summary: 'Delete an additional FTP account from a web domain.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-suspend-web-domain',
    domain: 'web',
    risk: 'write',
    usage: 'v-suspend-web-domain USER DOMAIN [RESTART]',
    summary: 'Suspend a web domain.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-unsuspend-web-domain',
    domain: 'web',
    risk: 'write',
    usage: 'v-unsuspend-web-domain USER DOMAIN [RESTART]',
    summary: 'Unsuspend a web domain.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-rebuild-web-domain',
    domain: 'web',
    risk: 'write',
    usage: 'v-rebuild-web-domain USER DOMAIN [RESTART]',
    summary: 'Rebuild web server config files for a domain from HestiaCP templates.',
    userArgIndex: 0,
    domainArgIndex: 1,
    longRunning: true,
  },
  {
    name: 'v-delete-web-domain',
    domain: 'web',
    risk: 'destructive',
    usage: 'v-delete-web-domain USER DOMAIN [RESTART]',
    summary: 'Permanently delete a web domain and its web root.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },

  // --- DNS ---
  {
    name: 'v-list-dns-domains',
    domain: 'dns',
    risk: 'read',
    usage: 'v-list-dns-domains USER [FORMAT]',
    summary: 'List DNS zones for a user.',
    supportsJson: true,
    userArgIndex: 0,
  },
  {
    name: 'v-list-dns-records',
    domain: 'dns',
    risk: 'read',
    usage: 'v-list-dns-records USER DOMAIN [FORMAT]',
    summary: 'List DNS records for a zone.',
    supportsJson: true,
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-list-dnssec-public-key',
    domain: 'dns',
    risk: 'read',
    usage: 'v-list-dnssec-public-key USER DOMAIN [FORMAT]',
    summary: 'Show DNSSEC DS/public key records for a DNS zone.',
    supportsJson: true,
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-add-dns-domain',
    domain: 'dns',
    risk: 'write',
    usage: 'v-add-dns-domain USER DOMAIN IP [NS1..NS8] [RESTART]',
    summary: 'Create a new DNS zone for a user.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-add-dns-record',
    domain: 'dns',
    risk: 'write',
    usage: 'v-add-dns-record USER DOMAIN RECORD TYPE VALUE [PRIORITY] [ID] [RESTART] [TTL]',
    summary: 'Add a DNS record to a zone.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-change-dns-record',
    domain: 'dns',
    risk: 'write',
    usage: 'v-change-dns-record USER DOMAIN ID RECORD TYPE VALUE [PRIORITY] [RESTART] [TTL]',
    summary: 'Modify an existing DNS record by record ID.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-change-dns-domain-dnssec',
    domain: 'dns',
    risk: 'write',
    usage: 'v-change-dns-domain-dnssec USER DOMAIN STATUS',
    summary: 'Enable or disable DNSSEC on a DNS zone (yes/no).',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-suspend-dns-domain',
    domain: 'dns',
    risk: 'write',
    usage: 'v-suspend-dns-domain USER DOMAIN [RESTART]',
    summary: 'Suspend a DNS zone.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-unsuspend-dns-domain',
    domain: 'dns',
    risk: 'write',
    usage: 'v-unsuspend-dns-domain USER DOMAIN',
    summary: 'Unsuspend a DNS zone.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-delete-dns-record',
    domain: 'dns',
    risk: 'destructive',
    usage: 'v-delete-dns-record USER DOMAIN ID [RESTART]',
    summary: 'Delete a DNS record by ID.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-delete-dns-domain',
    domain: 'dns',
    risk: 'destructive',
    usage: 'v-delete-dns-domain USER DOMAIN',
    summary: 'Permanently delete a DNS zone.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },

  // --- Mail ---
  {
    name: 'v-list-mail-domains',
    domain: 'mail',
    risk: 'read',
    usage: 'v-list-mail-domains USER [FORMAT]',
    summary: 'List mail domains for a user.',
    supportsJson: true,
    userArgIndex: 0,
  },
  {
    name: 'v-list-mail-accounts',
    domain: 'mail',
    risk: 'read',
    usage: 'v-list-mail-accounts USER DOMAIN [FORMAT]',
    summary: 'List mailboxes for a mail domain (password hashes redacted).',
    supportsJson: true,
    forceJson: true,
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-list-mail-account',
    domain: 'mail',
    risk: 'read',
    usage: 'v-list-mail-account USER DOMAIN ACCOUNT [FORMAT]',
    summary: 'Get details for a single mailbox (password hash redacted).',
    supportsJson: true,
    forceJson: true,
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-list-mail-domain-ssl',
    domain: 'mail',
    risk: 'read',
    usage: 'v-list-mail-domain-ssl USER DOMAIN [FORMAT]',
    summary: 'Inspect mail domain SSL certificate metadata (private key redacted).',
    supportsJson: true,
    forceJson: true,
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-list-mail-domain-dkim-dns',
    domain: 'mail',
    risk: 'read',
    usage: 'v-list-mail-domain-dkim-dns USER DOMAIN [FORMAT]',
    summary: 'Get DKIM public DNS records for a mail domain.',
    supportsJson: true,
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-add-mail-domain',
    domain: 'mail',
    risk: 'write',
    usage:
      'v-add-mail-domain USER DOMAIN [ANTISPAM] [ANTIVIRUS] [DKIM] [DKIM_SIZE] [RESTART] [REJECT_SPAM] [DKIM_SELECTOR]',
    summary: 'Create a mail domain.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-add-mail-domain-dkim',
    domain: 'mail',
    risk: 'write',
    usage: 'v-add-mail-domain-dkim USER DOMAIN [DKIM_SIZE]',
    summary: 'Enable DKIM signing on a mail domain.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-change-mail-domain-catchall',
    domain: 'mail',
    risk: 'write',
    usage: 'v-change-mail-domain-catchall USER DOMAIN EMAIL',
    summary: 'Set or change catch-all email address for a mail domain.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-add-mail-domain-webmail',
    domain: 'mail',
    risk: 'write',
    usage: 'v-add-mail-domain-webmail USER DOMAIN [WEBMAIL] [RESTART] [QUIET]',
    summary: 'Enable webmail for a mail domain.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-delete-mail-domain-webmail',
    domain: 'mail',
    risk: 'destructive',
    usage: 'v-delete-mail-domain-webmail USER DOMAIN [RESTART] [QUIET]',
    summary: 'Disable webmail for a mail domain.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-suspend-mail-domain',
    domain: 'mail',
    risk: 'write',
    usage: 'v-suspend-mail-domain USER DOMAIN',
    summary: 'Suspend a mail domain.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-unsuspend-mail-domain',
    domain: 'mail',
    risk: 'write',
    usage: 'v-unsuspend-mail-domain USER DOMAIN',
    summary: 'Unsuspend a mail domain.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-delete-mail-domain',
    domain: 'mail',
    risk: 'destructive',
    usage: 'v-delete-mail-domain USER DOMAIN',
    summary: 'Permanently delete a mail domain and all its mailboxes.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-add-mail-account',
    domain: 'mail',
    risk: 'write',
    usage: 'v-add-mail-account USER DOMAIN ACCOUNT PASSWORD [QUOTA]',
    summary: 'Create a mailbox under a mail domain.',
    userArgIndex: 0,
    domainArgIndex: 1,
    secretArgIndices: [3],
  },
  {
    name: 'v-change-mail-account-password',
    domain: 'mail',
    risk: 'write',
    usage: 'v-change-mail-account-password USER DOMAIN ACCOUNT PASSWORD',
    summary: 'Change a mailbox password.',
    userArgIndex: 0,
    domainArgIndex: 1,
    secretArgIndices: [3],
  },
  {
    name: 'v-change-mail-account-quota',
    domain: 'mail',
    risk: 'write',
    usage: 'v-change-mail-account-quota USER DOMAIN ACCOUNT QUOTA',
    summary: 'Change a mailbox storage quota (MB or unlimited).',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-add-mail-account-alias',
    domain: 'mail',
    risk: 'write',
    usage: 'v-add-mail-account-alias USER DOMAIN ACCOUNT ALIAS',
    summary: 'Add a local alias to a mailbox.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-delete-mail-account-alias',
    domain: 'mail',
    risk: 'destructive',
    usage: 'v-delete-mail-account-alias USER DOMAIN ACCOUNT ALIAS',
    summary: 'Delete an alias from a mailbox.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-add-mail-account-forward',
    domain: 'mail',
    risk: 'write',
    usage: 'v-add-mail-account-forward USER DOMAIN ACCOUNT FORWARD',
    summary: 'Add a forwarding destination to a mailbox.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-delete-mail-account-forward',
    domain: 'mail',
    risk: 'destructive',
    usage: 'v-delete-mail-account-forward USER DOMAIN ACCOUNT EMAIL',
    summary: 'Remove a forwarding destination from a mailbox.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-add-mail-account-autoreply',
    domain: 'mail',
    risk: 'write',
    usage: 'v-add-mail-account-autoreply USER DOMAIN ACCOUNT MESSAGE',
    summary: 'Configure an autoreply message on a mailbox.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-delete-mail-account-autoreply',
    domain: 'mail',
    risk: 'destructive',
    usage: 'v-delete-mail-account-autoreply USER DOMAIN ACCOUNT',
    summary: 'Remove an autoreply message from a mailbox.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-suspend-mail-account',
    domain: 'mail',
    risk: 'write',
    usage: 'v-suspend-mail-account USER DOMAIN ACCOUNT',
    summary: 'Suspend a mailbox.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-unsuspend-mail-account',
    domain: 'mail',
    risk: 'write',
    usage: 'v-unsuspend-mail-account USER DOMAIN ACCOUNT',
    summary: 'Unsuspend a mailbox.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-delete-mail-account',
    domain: 'mail',
    risk: 'destructive',
    usage: 'v-delete-mail-account USER DOMAIN ACCOUNT',
    summary: 'Permanently delete a mailbox and its messages.',
    userArgIndex: 0,
    domainArgIndex: 1,
  },
  {
    name: 'v-update-mail-domains-disk',
    domain: 'mail',
    risk: 'write',
    usage: 'v-update-mail-domains-disk USER',
    summary: 'Recalculate cached disk usage for all mail domains owned by a user.',
    userArgIndex: 0,
    longRunning: true,
  },

  // --- Databases ---
  {
    name: 'v-list-databases',
    domain: 'databases',
    risk: 'read',
    usage: 'v-list-databases USER [FORMAT]',
    summary: 'List databases owned by a user.',
    supportsJson: true,
    userArgIndex: 0,
  },
  {
    name: 'v-list-database-hosts',
    domain: 'databases',
    risk: 'read',
    usage: 'v-list-database-hosts [FORMAT]',
    summary: 'List configured database hosts (passwords redacted).',
    supportsJson: true,
    forceJson: true,
  },
  {
    name: 'v-list-sys-db-status',
    domain: 'databases',
    risk: 'read',
    usage: 'v-list-sys-db-status',
    summary: 'Show database server status summary.',
    supportsJson: false,
  },
  {
    name: 'v-add-database',
    domain: 'databases',
    risk: 'write',
    usage: 'v-add-database USER DATABASE DBUSER DBPASS [TYPE] [HOST] [CHARSET]',
    summary: 'Create a MySQL/MariaDB or PostgreSQL database.',
    userArgIndex: 0,
    secretArgIndices: [3],
  },
  {
    name: 'v-change-database-password',
    domain: 'databases',
    risk: 'write',
    usage: 'v-change-database-password USER DATABASE DBPASS',
    summary: 'Change a database password.',
    userArgIndex: 0,
    secretArgIndices: [2],
  },
  {
    name: 'v-dump-database',
    domain: 'databases',
    risk: 'write',
    usage: 'v-dump-database USER DATABASE [FILE] [COMPRESSION]',
    summary: 'Dump a database using HestiaCP native backup helper.',
    userArgIndex: 0,
    longRunning: true,
  },
  {
    name: 'v-suspend-database',
    domain: 'databases',
    risk: 'write',
    usage: 'v-suspend-database USER DATABASE',
    summary: 'Suspend a database.',
    userArgIndex: 0,
  },
  {
    name: 'v-unsuspend-database',
    domain: 'databases',
    risk: 'write',
    usage: 'v-unsuspend-database USER DATABASE',
    summary: 'Unsuspend a database.',
    userArgIndex: 0,
  },
  {
    name: 'v-delete-database',
    domain: 'databases',
    risk: 'destructive',
    usage: 'v-delete-database USER DATABASE',
    summary: 'Permanently delete a database and its database user.',
    userArgIndex: 0,
  },
  {
    name: 'v-update-databases-disk',
    domain: 'databases',
    risk: 'write',
    usage: 'v-update-databases-disk USER',
    summary: 'Recalculate cached disk usage for all databases owned by a user.',
    userArgIndex: 0,
    longRunning: true,
  },

  // --- Backups ---
  {
    name: 'v-list-user-backups',
    domain: 'backups',
    risk: 'read',
    usage: 'v-list-user-backups USER [FORMAT]',
    summary: 'List classic backup archives for a user.',
    supportsJson: true,
    userArgIndex: 0,
  },
  {
    name: 'v-list-user-backups-restic',
    domain: 'backups',
    risk: 'read',
    usage: 'v-list-user-backups-restic USER [FORMAT]',
    summary: 'List Restic backup snapshots for a user.',
    supportsJson: true,
    longRunning: true,
    userArgIndex: 0,
  },
  {
    name: 'v-list-user-backup-exclusions',
    domain: 'backups',
    risk: 'read',
    usage: 'v-list-user-backup-exclusions USER [FORMAT]',
    summary: 'List configured backup exclusions for a user.',
    supportsJson: true,
    userArgIndex: 0,
  },
  {
    name: 'v-list-backup-host',
    domain: 'backups',
    risk: 'read',
    usage: 'v-list-backup-host TYPE [FORMAT]',
    summary: 'Inspect classic remote backup host config (credentials redacted).',
    supportsJson: true,
    forceJson: true,
  },
  {
    name: 'v-list-backup-host-restic',
    domain: 'backups',
    risk: 'read',
    usage: 'v-list-backup-host-restic TYPE [FORMAT]',
    summary: 'Inspect Restic remote backup host config (credentials redacted).',
    supportsJson: true,
    forceJson: true,
  },
  {
    name: 'v-backup-user',
    domain: 'backups',
    risk: 'write',
    usage: 'v-backup-user USER [NOTIFY]',
    summary: 'Run a full classic backup for a user immediately.',
    userArgIndex: 0,
    longRunning: true,
    wholeAccountMutation: true,
  },
  {
    name: 'v-schedule-user-backup',
    domain: 'backups',
    risk: 'write',
    usage: 'v-schedule-user-backup USER',
    summary: 'Queue a classic backup for a user in HestiaCP background queue.',
    userArgIndex: 0,
    wholeAccountMutation: true,
  },
  {
    name: 'v-backup-user-restic',
    domain: 'backups',
    risk: 'write',
    usage: 'v-backup-user-restic USER [NOTIFY]',
    summary: 'Run a Restic incremental backup for a user.',
    userArgIndex: 0,
    longRunning: true,
    wholeAccountMutation: true,
  },
  {
    name: 'v-restore-user',
    domain: 'backups',
    risk: 'system',
    usage: 'v-restore-user USER BACKUP [WEB] [DNS] [MAIL] [DB] [CRON] [UDIR] [NOTIFY]',
    summary: 'Restore a user (or selected resources) from a classic backup archive.',
    userArgIndex: 0,
    longRunning: true,
    wholeAccountMutation: true,
  },
  {
    name: 'v-restore-web-domain',
    domain: 'backups',
    risk: 'system',
    usage: 'v-restore-web-domain USER BACKUP DOMAIN [NOTIFY]',
    summary: 'Restore a single web domain from a classic backup archive.',
    userArgIndex: 0,
    domainArgIndex: 2,
    longRunning: true,
  },
  {
    name: 'v-restore-user-restic',
    domain: 'backups',
    risk: 'system',
    usage: 'v-restore-user-restic USER SNAPSHOT WEB DNS MAIL DB CRON UDIR',
    summary: 'Restore a user from a Restic snapshot.',
    userArgIndex: 0,
    longRunning: true,
    wholeAccountMutation: true,
  },
  {
    name: 'v-restore-web-domain-restic',
    domain: 'backups',
    risk: 'system',
    usage: 'v-restore-web-domain-restic USER SNAPSHOT DOMAIN',
    summary: 'Restore a single web domain from a Restic snapshot.',
    userArgIndex: 0,
    domainArgIndex: 2,
    longRunning: true,
  },
  {
    name: 'v-restore-database-restic',
    domain: 'backups',
    risk: 'system',
    usage: 'v-restore-database-restic USER SNAPSHOT DATABASE',
    summary: 'Restore a single database from a Restic snapshot.',
    userArgIndex: 0,
    longRunning: true,
  },
  {
    name: 'v-delete-user-backup',
    domain: 'backups',
    risk: 'destructive',
    usage: 'v-delete-user-backup USER BACKUP',
    summary: 'Permanently delete a classic user backup archive.',
    userArgIndex: 0,
  },

  // --- Cron ---
  {
    name: 'v-list-cron-jobs',
    domain: 'cron',
    risk: 'read',
    usage: 'v-list-cron-jobs USER [FORMAT]',
    summary: 'List cron jobs for a user.',
    supportsJson: true,
    userArgIndex: 0,
  },
  {
    name: 'v-suspend-cron-job',
    domain: 'cron',
    risk: 'write',
    usage: 'v-suspend-cron-job USER JOB [RESTART]',
    summary: 'Suspend a cron job by ID.',
    userArgIndex: 0,
  },
  {
    name: 'v-unsuspend-cron-job',
    domain: 'cron',
    risk: 'write',
    usage: 'v-unsuspend-cron-job USER JOB [RESTART]',
    summary: 'Unsuspend a cron job by ID.',
    userArgIndex: 0,
  },
  {
    name: 'v-add-cron-job',
    domain: 'cron',
    risk: 'system',
    usage: 'v-add-cron-job USER MIN HOUR DAY MONTH WDAY CRON_COMMAND [JOB] [RESTART]',
    summary: 'Create a cron job for a user.',
    userArgIndex: 0,
  },
  {
    name: 'v-change-cron-job',
    domain: 'cron',
    risk: 'system',
    usage: 'v-change-cron-job USER JOB MIN HOUR DAY MONTH WDAY CRON_COMMAND',
    summary: 'Modify an existing cron job by ID.',
    userArgIndex: 0,
  },
  {
    name: 'v-delete-cron-job',
    domain: 'cron',
    risk: 'destructive',
    usage: 'v-delete-cron-job USER JOB',
    summary: 'Delete a cron job by ID.',
    userArgIndex: 0,
  },
];

const COMMAND_MAP = new Map<string, CommandEntry>(COMMAND_CATALOG.map((c) => [c.name, c]));

export interface ResolvedCommand {
  readonly name: string;
  readonly domain: CommandDomain;
  readonly risk: RiskLevel;
  readonly inCatalog: boolean;
  readonly blockedReason?: string;
  readonly entry?: CommandEntry;
}

const GLOBAL_ALL_USERS_COMMANDS = new Set([
  'v-backup-users',
  'v-backup-users-restic',
  'v-rebuild-users',
  'v-rebuild-all',
]);

export function getCatalogEntry(commandName: string): CommandEntry | undefined {
  return COMMAND_MAP.get(commandName.trim());
}

/**
 * Resolves a HestiaCP v-* command to its catalog entry or fail-closed default risk.
 * Uncataloged read commands (v-list-*, v-get-*, v-search-*) classify as 'read';
 * uncataloged v-delete-* classify as 'destructive'; all other uncataloged mutations
 * fail closed to 'system' (requiring 'full' mode + confirm).
 */
export function resolveCommand(commandName: string): ResolvedCommand {
  const name = commandName.trim();
  if (Object.hasOwn(BLOCKED_COMMANDS, name)) {
    return {
      name,
      domain: 'system',
      risk: 'blocked',
      inCatalog: false,
      blockedReason: BLOCKED_COMMANDS[name],
    };
  }

  const entry = COMMAND_MAP.get(name);
  if (entry) {
    return {
      name: entry.name,
      domain: entry.domain,
      risk: entry.risk,
      inCatalog: true,
      entry,
    };
  }

  if (
    name.startsWith('v-list-') ||
    name.startsWith('v-get-') ||
    name.startsWith('v-search-')
  ) {
    return { name, domain: inferDomain(name), risk: 'read', inCatalog: false };
  }

  if (name.startsWith('v-delete-')) {
    return { name, domain: inferDomain(name), risk: 'destructive', inCatalog: false };
  }

  return { name, domain: inferDomain(name), risk: 'system', inCatalog: false };
}

export function isGlobalAllUsersCommand(commandName: string): boolean {
  return GLOBAL_ALL_USERS_COMMANDS.has(commandName) || Boolean(COMMAND_MAP.get(commandName)?.globalAllUsers);
}

function inferDomain(name: string): CommandDomain {
  if (name.includes('-firewall')) return 'firewall';
  if (name.includes('-web-') || name.includes('-fastcgi-') || name.includes('letsencrypt')) return 'web';
  if (name.includes('-dns-') || name.includes('-dnssec-')) return 'dns';
  if (name.includes('-mail-')) return 'mail';
  if (name.includes('-database')) return 'databases';
  if (name.includes('-backup') || name.includes('-restore-')) return 'backups';
  if (name.includes('-cron-')) return 'cron';
  if (name.includes('-user')) return 'users';
  return 'system';
}

export function searchCatalog(options: {
  readonly query?: string;
  readonly domain?: CommandDomain;
  readonly risk?: Exclude<RiskLevel, 'blocked'>;
  readonly limit?: number;
} = {}): CommandEntry[] {
  const q = options.query?.trim().toLowerCase();
  const limit = Math.max(1, Math.min(100, options.limit ?? 30));

  const results: CommandEntry[] = [];
  for (const entry of COMMAND_CATALOG) {
    if (options.domain && entry.domain !== options.domain) continue;
    if (options.risk && entry.risk !== options.risk) continue;
    if (q) {
      const haystack = `${entry.name} ${entry.domain} ${entry.usage} ${entry.summary}`.toLowerCase();
      if (!haystack.includes(q)) continue;
    }
    results.push(entry);
    if (results.length >= limit) break;
  }
  return results;
}
