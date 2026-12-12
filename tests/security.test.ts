import { describe, expect, it } from 'vitest';
import { BLOCKED_COMMANDS } from '../src/catalog.js';
import type { ApiServerConfig } from '../src/config.js';
import {
  buildPositionalArgs,
  buildRemoteHestiaCommand,
  evaluateInvocation,
  filterScopedCollection,
  posixQuote,
  REDACTED,
  redactJsonValue,
  redactText,
  safeJsonParse,
} from '../src/security.js';
import { generateSudoers } from '../src/sudoers.js';

function makeServer(overrides: Partial<ApiServerConfig> = {}): ApiServerConfig {
  return {
    id: 'panel1',
    transport: 'api',
    url: 'https://panel1.example.com:8083',
    accessKey: 'access-key-123456',
    secretKey: 'super-secret-value-789',
    allowSelfSignedTls: false,
    allowInsecureHttp: false,
    mode: 'readonly',
    protectAdmin: true,
    timeoutMs: 30_000,
    longRunningTimeoutMs: 300_000,
    maxOutputBytes: 1_048_576,
    ...overrides,
  };
}

describe('policy and security guardrails', () => {
  it('permanently blocks all dangerous internal commands even in full mode', () => {
    const fullServer = makeServer({ mode: 'full', protectAdmin: false });
    for (const cmd of Object.keys(BLOCKED_COMMANDS)) {
      const res = evaluateInvocation(fullServer, cmd, []);
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.code).toBe('BLOCKED_COMMAND');
      }
    }
  });

  it('blocks reading sensitive keys via v-get-*-value', () => {
    const server = makeServer({ mode: 'readonly' });
    const blocked = evaluateInvocation(server, 'v-get-user-value', ['alice', 'RKEY']);
    expect(blocked.ok).toBe(false);
    if (!blocked.ok) expect(blocked.code).toBe('BLOCKED_COMMAND');

    const blockedMd5 = evaluateInvocation(server, 'v-get-mail-account-value', [
      'alice',
      'example.com',
      'info',
      'MD5',
    ]);
    expect(blockedMd5.ok).toBe(false);

    const allowed = evaluateInvocation(server, 'v-get-user-value', ['alice', 'PACKAGE']);
    expect(allowed.ok).toBe(true);
  });

  it('enforces readonly / write / full access modes and fails closed on uncataloged mutations', () => {
    const ro = makeServer({ mode: 'readonly' });
    const wr = makeServer({ mode: 'write' });
    const full = makeServer({ mode: 'full' });

    expect(evaluateInvocation(ro, 'v-list-web-domains', ['alice']).ok).toBe(true);
    expect(evaluateInvocation(ro, 'v-add-web-domain', ['alice', 'example.com']).ok).toBe(false);

    expect(evaluateInvocation(wr, 'v-add-web-domain', ['alice', 'example.com']).ok).toBe(true);
    expect(evaluateInvocation(wr, 'v-delete-web-domain', ['alice', 'example.com']).ok).toBe(false);
    expect(evaluateInvocation(wr, 'v-restart-service', ['nginx']).ok).toBe(false);
    // Uncataloged mutation fails closed to system (denied in write mode)
    expect(evaluateInvocation(wr, 'v-some-unknown-mutation', ['arg']).ok).toBe(false);

    const delFull = evaluateInvocation(full, 'v-delete-web-domain', ['alice', 'example.com']);
    expect(delFull.ok).toBe(true);
    if (delFull.ok) expect(delFull.needsConfirm).toBe(true);
  });

  it('enforces protectAdmin, allowedUsers, deniedUsers, and allowedDomains RBAC', () => {
    const server = makeServer({
      mode: 'full',
      protectAdmin: true,
      allowedUsers: ['alice', 'admin'],
      deniedUsers: ['blockeduser'],
      allowedDomains: ['example.com', '*.client.org'],
    });

    // Reads on admin allowed, mutations on admin denied
    expect(evaluateInvocation(server, 'v-list-user', ['admin']).ok).toBe(true);
    expect(evaluateInvocation(server, 'v-suspend-user', ['admin']).ok).toBe(false);

    // Allowed user + domain passes; outside domain fails
    expect(evaluateInvocation(server, 'v-add-web-domain', ['alice', 'app.client.org']).ok).toBe(true);
    expect(evaluateInvocation(server, 'v-add-web-domain', ['alice', 'evil.net']).ok).toBe(false);
    // Alias outside allowedDomains fails
    expect(
      evaluateInvocation(server, 'v-add-web-domain', ['alice', 'example.com', '', 'yes', 'other.net'])
        .ok,
    ).toBe(false);
    // Whole-account mutation blocked when allowedDomains is active
    expect(evaluateInvocation(server, 'v-delete-user', ['alice']).ok).toBe(false);

    // Collection filtering
    const filteredUsers = filterScopedCollection(
      'v-list-users',
      { alice: {}, bob: {}, blockeduser: {} },
      server,
    );
    expect(Object.keys(filteredUsers as Record<string, unknown>)).toEqual(['alice']);

    const filteredDomains = filterScopedCollection(
      'v-list-web-domains',
      { 'example.com': {}, 'sub.client.org': {}, 'other.io': {} },
      server,
    );
    expect(Object.keys(filteredDomains as Record<string, unknown>)).toEqual([
      'example.com',
      'sub.client.org',
    ]);
  });

  it('rejects control chars, flag injection, and invalid usernames/domains', () => {
    const server = makeServer({ mode: 'write' });
    expect(evaluateInvocation(server, 'v-add-web-domain', ['alice', 'example.com\nrm -rf /']).ok).toBe(
      false,
    );
    expect(evaluateInvocation(server, 'v-list-user', ['--evil']).ok).toBe(false);
    expect(evaluateInvocation(server, 'v-list-user', ['../root']).ok).toBe(false);
    expect(evaluateInvocation(server, 'v-list-web-domain', ['alice', 'bad..domain.com']).ok).toBe(
      false,
    );
    // Secret password slot may start with '-' if free of control chars, and gets redacted
    const pwRes = evaluateInvocation(server, 'v-change-user-password', ['alice', '-S3cret!Pass']);
    expect(pwRes.ok).toBe(true);
    if (pwRes.ok) {
      expect(pwRes.redactedArgs).toEqual(['alice', REDACTED]);
      expect(pwRes.secretValues).toEqual(['-S3cret!Pass']);
    }
  });

  it('redacts PEM keys, SSL KEY fields, MD5 hashes, otpauth URIs, and runtime secrets', () => {
    const rawJson = {
      'example.com': {
        CRT: 'public-cert-data',
        KEY: 'secret-ssl-key-material',
        MD5: '$1$abc$123456',
        RKEY: 'recovery-key',
      },
    };
    const redacted = redactJsonValue(rawJson, ['my-runtime-pass']) as Record<
      string,
      Record<string, string>
    >;
    expect(redacted['example.com']!.CRT).toBe('public-cert-data');
    expect(redacted['example.com']!.KEY).toBe(REDACTED);
    expect(redacted['example.com']!.MD5).toBe(REDACTED);
    expect(redacted['example.com']!.RKEY).toBe(REDACTED);

    const text =
      '-----BEGIN PRIVATE KEY-----\nMIIE...\n-----END PRIVATE KEY-----\notpauth://totp/x?secret=ABC password=my-runtime-pass';
    const clean = redactText(text, ['my-runtime-pass']);
    expect(clean).not.toContain('MIIE');
    expect(clean).not.toContain('otpauth://');
    expect(clean).not.toContain('my-runtime-pass');
  });

  it('quotes POSIX arguments safely and blocks prototype-pollution JSON keys', () => {
    expect(posixQuote("it's $(whoami) `id`")).toBe("'it'\\''s $(whoami) `id`'");
    expect(
      buildRemoteHestiaCommand('/usr/local/hestia/bin', 'v-list-web-domain', ['alice', 'example.com'], true),
    ).toBe("sudo -n /usr/local/hestia/bin/v-list-web-domain 'alice' 'example.com'");

    expect(() => safeJsonParse('{"__proto__": {"polluted": true}}')).toThrow(/unsafe JSON key/);
    expect(buildPositionalArgs(['alice', 'example.com', undefined, 'yes', undefined])).toEqual([
      'alice',
      'example.com',
      '',
      'yes',
    ]);
  });

  it('generates minimal native v-* only sudoers policy', () => {
    const ro = generateSudoers({ user: 'hestia-mcp', mode: 'readonly' });
    expect(ro).toContain('/usr/local/hestia/bin/v-list-sys-info json');
    expect(ro).toContain('/usr/local/hestia/bin/v-list-sys-disk-status ""');
    expect(ro).toContain('/usr/local/hestia/bin/v-list-web-domain-errorlog *');
    expect(ro).toContain('/usr/local/hestia/bin/v-list-fs-directory *');
    expect(ro).not.toContain('v-update-user-disk');
    expect(ro).not.toContain('v-add-web-domain');
    expect(ro).not.toContain('v-delete-');
    expect(ro).not.toContain('/usr/bin/journalctl');
    expect(ro).not.toContain('/usr/bin/tail');

    const wr = generateSudoers({ user: 'hestia-mcp', mode: 'write' });
    expect(wr).toContain('/usr/local/hestia/bin/v-update-user-disk *');
    expect(wr).toContain('/usr/local/hestia/bin/v-update-web-domains-disk *');
  });

  it('confines v-list-fs-directory to the user home and allowedDomains and validates log line counts', () => {
    const ro = makeServer({ mode: 'readonly' });
    expect(evaluateInvocation(ro, 'v-list-fs-directory', ['ops']).ok).toBe(true);
    expect(evaluateInvocation(ro, 'v-list-fs-directory', ['ops', '/home/ops/web']).ok).toBe(true);
    // Prevent prefix collision (/home/ops vs /home/opshelp) and traversal
    expect(evaluateInvocation(ro, 'v-list-fs-directory', ['ops', '/home/opshelp/web']).ok).toBe(false);
    expect(evaluateInvocation(ro, 'v-list-fs-directory', ['ops', '/etc']).ok).toBe(false);
    expect(evaluateInvocation(ro, 'v-list-fs-directory', ['ops', '/home/ops/../other']).ok).toBe(false);

    const domainScoped = makeServer({ mode: 'readonly', allowedDomains: ['example.com'] });
    expect(evaluateInvocation(domainScoped, 'v-list-fs-directory', ['alice']).ok).toBe(false);
    expect(evaluateInvocation(domainScoped, 'v-list-fs-directory', ['alice', '/home/alice/web/example.com/private']).ok).toBe(true);
    expect(evaluateInvocation(domainScoped, 'v-list-fs-directory', ['alice', '/home/alice/web/other.com']).ok).toBe(false);

    // Log line count validation
    expect(evaluateInvocation(ro, 'v-list-web-domain-errorlog', ['alice', 'example.com', '50']).ok).toBe(true);
    expect(evaluateInvocation(ro, 'v-list-web-domain-errorlog', ['alice', 'example.com', '0']).ok).toBe(false);
    expect(evaluateInvocation(ro, 'v-list-web-domain-errorlog', ['alice', 'example.com', 'abc']).ok).toBe(false);
  });
});
