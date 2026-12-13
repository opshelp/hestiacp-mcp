# hestiacp-mcp

Lightweight, auditable, multi-server MCP server for **HestiaCP** (`Node >= 22`, TypeScript).

> Looking for an upgrade-safe **in-panel HestiaCP AI chat drawer and self-serve MCP token UI** powered by this server? See **[opshelp/hestiacp-ai](https://github.com/opshelp/hestiacp-ai)**.

## Design Principles

- **100% Native HestiaCP CLI (`v-*`) Only:** Every operation invokes official HestiaCP `/usr/local/hestia/bin/v-*` commands (via HestiaCP REST API or OpenSSH). Never edits raw nginx/apache/sysctl/WordPress files that HestiaCP does not support or will overwrite on rebuild/upgrade.
- **Lean Tool Surface (11 Tools):** Low LLM context overhead instead of hundreds of redundant tools, while still supporting the full native CLI via `hestia_catalog` + `hestia_run`.
- **Multi-Server Ready:** Manage multiple HestiaCP servers (`panel1`, `panel2`, ...) from one `servers.json` with independent per-server transport (`api`, `ssh`, or `local`), access mode (`readonly`, `write`, `full`), and user/domain scoping.
- **Stdio & Stateless Streamable HTTP:** Run locally over `stdio` for desktop agents or as a loopback Streamable HTTP MCP server (`--http`) with SHA-256 hashed per-user scoped Bearer tokens (`--create-token`, `--list-tokens`, `--revoke-token`). Non-admin user tokens are automatically pinned to their own account (`allowedUsers: [user]`, `protectAdmin: true`, `allowSystemCommands: false`, `mode <= write`).
- **Fail-Closed Defaults:**
  - Servers default to `mode: "readonly"` and `protectAdmin: true`.
  - 15 dangerous internal/credential-exposing `v-*` helpers (`v-run-cli-cmd`, `v-open-fs-file`, `v-open-fs-config`, `v-list-access-key`, `v-check-*`, etc.) are permanently blocked in every mode.
  - SSL private keys, mailbox `MD5` hashes, `RKEY`/`TWOFA`, PEM blocks, and passed passwords are automatically redacted.
  - All `destructive` and `system` commands require explicit `confirm: true` (and every mutation supports `dryRun: true`).

## Quick Start

```bash
npm install
npm run build
```

Copy `servers.example.json` to `servers.json` (git-ignored) or `~/.config/hestiacp-mcp/servers.json`:

```json
{
  "defaultServer": "panel1",
  "servers": {
    "panel1": {
      "transport": "api",
      "url": "https://panel1.example.com:8083",
      "accessKey": "env:PANEL1_ACCESS_KEY",
      "secretKey": "env:PANEL1_SECRET_KEY",
      "mode": "readonly",
      "protectAdmin": true
    },
    "panel2": {
      "transport": "ssh",
      "host": "panel2.example.com",
      "user": "hestia-mcp",
      "useSudo": true,
      "mode": "write",
      "protectAdmin": true
    }
  }
}
```

Validate your config (secrets are never printed):

```bash
node dist/index.js --check
```

## Transport Setup on a HestiaCP Server

### Option 1: HestiaCP REST API (Recommended)

The HestiaCP REST API (`POST https://<panel>:8083/api/`) executes native `v-*` commands and enforces Access Key permissions and IP allowlists directly on the HestiaCP server.

On your HestiaCP server (as root):

```bash
# 1. Enable API (if not already enabled) and allowlist your management IP
v-change-sys-config-value API_SYSTEM 1
v-add-sys-api-ip 203.0.113.10

# 2. Ensure the panel has a valid Let's Encrypt certificate
v-add-letsencrypt-host

# 3. Create an Access Key (scope permissions to only what you need, or '*' for full admin)
#    Read-only example:
v-add-access-key admin "v-list-sys-info,v-list-sys-services,v-list-users,v-list-web-domains,v-list-web-domain,v-list-web-domain-ssl,v-list-dns-domains,v-list-dns-records,v-list-mail-domains,v-list-mail-accounts,v-list-databases,v-list-user-backups,v-list-cron-jobs,v-list-firewall" "mcp-readonly"
```

Store `ACCESS_KEY_ID` and `SECRET_ACCESS_KEY` in environment variables referenced via `"env:PANEL1_ACCESS_KEY"` / `"env:PANEL1_SECRET_KEY"` in `servers.json`.

> **Note:** If a server still uses a self-signed certificate on `:8083`, set `"allowSelfSignedTls": true` on that server entry until you run `v-add-letsencrypt-host`.

### Option 2: OpenSSH + Minimal Sudoers (No API Port Needed)

Uses `execFile('ssh', ..., { shell: false })` and only invokes `/usr/local/hestia/bin/v-*` with strict POSIX single-quoting.

Generate a minimal `v-*`-only sudoers file for your desired mode:

```bash
node dist/index.js --print-sudoers --user hestia-mcp --mode readonly
# or: --mode write / --mode full
```

Install on the HestiaCP server as `/etc/sudoers.d/hestiacp-mcp` (`chmod 0440`) and validate with `visudo -cf /etc/sudoers.d/hestiacp-mcp`.

> **Tip:** In `ssh` transport, `user` and `port` are optional — if omitted, OpenSSH uses your `~/.ssh/config` host alias directly.

### Option 3: Local Transport (Running Directly on the HestiaCP Host)

When running `hestiacp-mcp` directly on the HestiaCP server (for example behind `--http` and a TLS reverse proxy), use `"transport": "local"` with the same minimal `/etc/sudoers.d/hestiacp-mcp` policy (no SSH loopback needed):

```json
{
  "defaultServer": "local",
  "servers": {
    "local": {
      "transport": "local",
      "useSudo": true,
      "mode": "full",
      "protectAdmin": true
    }
  }
}
```

## Streamable HTTP Mode & Per-User Scoped Tokens

`hestiacp-mcp --http` runs a stateless Streamable HTTP MCP server bound to loopback (`127.0.0.1:8787/mcp` by default; non-loopback binds require `--allow-remote-bind`). Tokens are stored as SHA-256 hashes (never cleartext on disk) and reload automatically on change:

```bash
# Mint a tenant-scoped token (pinned to alice, mode clamped <= write, host/system commands denied)
node dist/index.js --create-token --user alice --mode write --label "Claude Desktop" \
  --tokens-file /etc/hestiacp-mcp/tokens.json

# Mint an admin token (readonly, write, or full)
node dist/index.js --create-token --user admin --role admin --mode readonly --label "Ops Audit" \
  --tokens-file /etc/hestiacp-mcp/tokens.json

# List / revoke tokens
node dist/index.js --list-tokens --tokens-file /etc/hestiacp-mcp/tokens.json
node dist/index.js --revoke-token <token-id> --tokens-file /etc/hestiacp-mcp/tokens.json

# Start loopback Streamable HTTP server (place behind HTTPS reverse proxy)
node dist/index.js --http --host 127.0.0.1 --port 8787 --path /mcp \
  --tokens-file /etc/hestiacp-mcp/tokens.json

# Optional: enable stateless short-lived HMAC session tokens (hms_...) for local panel/chat UIs
# without writing ephemeral entries into tokens.json (key file must be >= 32 bytes, mode 0640)
node dist/index.js --http --host 127.0.0.1 --port 8787 --path /mcp \
  --tokens-file /etc/hestiacp-mcp/tokens.json \
  --session-key-file /etc/hestiacp-mcp/session-hmac.key

node dist/index.js --mint-session-token --user alice --role user --mode write --ttl 300 \
  --session-key-file /etc/hestiacp-mcp/session-hmac.key
```

## Access Modes

| Mode | Allowed Native Commands | Confirmation |
| :--- | :--- | :--- |
| `readonly` *(default)* | `v-list-*`, `v-get-*`, `v-search-*` (sensitive keys/fields redacted) | None |
| `write` | `readonly` + curated daily panel writes (add/update/suspend users, web domains, native templates, PHP-FPM backend templates, Let's Encrypt, SSL force/HSTS, FastCGI cache, redirects, DNS, mail, databases, backups) | `dryRun: true` optional |
| `full` | `write` + `destructive` (`v-delete-*`) + `system` (firewall, service restart, PHP installs, restores, cron add/edit, panel updates) | `confirm: true` required |

## Tools (11 Total)

| Tool | Purpose |
| :--- | :--- |
| `hestia_servers` | List configured servers, modes, and optional live `ping` (`v-list-sys-info`) |
| `hestia_catalog` | Search/inspect native HestiaCP CLI commands and exact official usage |
| `hestia_run` | Run any allowlisted native `v-*` command directly with policy, `dryRun`, and `confirm` |
| `hestia_system` | System info, services, disk/memory/CPU/web/mail/DNS/network status, IPs, PHP versions, native templates, firewall rules/bans, restarts, updates |
| `hestia_users` | Users, packages, stats, SSH keys, logs, scoped home directory listing, disk-usage refresh, password/package/SFTP jail/shell changes, rebuilds |
| `hestia_web` | Web domains, aliases, access/error logs, web disk-usage refresh, native web/PHP-FPM backend/proxy templates, docroot, Let's Encrypt, HTTPS force/HSTS, FastCGI cache & purge, redirects, FTP, rebuild |
| `hestia_dns` | DNS zones, records, DNSSEC |
| `hestia_mail` | Mail domains, mailboxes, DKIM, catch-all, webmail, aliases, forwards, autoreply |
| `hestia_databases` | Databases, DB hosts, status, password changes, dumps |
| `hestia_backups` | Classic & Restic backups, exclusions, backup hosts, restores |
| `hestia_cron` | User cron jobs |

## MCP Client Configuration

Example for Claude Code, Cursor, VS Code, or Codex (`stdio`):

```json
{
  "mcpServers": {
    "hestiacp": {
      "command": "node",
      "args": ["/path/to/hestiacp-mcp/dist/index.js"],
      "env": {
        "HESTIACP_SERVERS_FILE": "/path/to/servers.json",
        "PANEL1_ACCESS_KEY": "your-access-key",
        "PANEL1_SECRET_KEY": "your-secret-key"
      }
    }
  }
}
```

Single-server quick config via env vars (no `servers.json` needed):

```json
{
  "mcpServers": {
    "hestiacp": {
      "command": "node",
      "args": ["/path/to/hestiacp-mcp/dist/index.js"],
      "env": {
        "HESTIACP_SERVER_NAME": "panel1",
        "HESTIACP_URL": "https://panel1.example.com:8083",
        "HESTIACP_ACCESS_KEY": "your-access-key",
        "HESTIACP_SECRET_KEY": "your-secret-key",
        "HESTIACP_MODE": "readonly"
      }
    }
  }
}
```

## Development

```bash
npm run typecheck
npm test
npm run build
```
