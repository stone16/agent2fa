import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
// dist-test/test/manifest.test.js -> ../../dist/manifest.json
const distManifestPath = path.resolve(__dirname, '../../dist/manifest.json');

describe('Production MV3 manifest.json strict security & minimal-permission lint', () => {
  it('enforces NO debugger, NO declarativeNetRequestFeedback, minimal host_permissions, and <all_urls> only in optional_host_permissions', () => {
    assert.equal(fs.existsSync(distManifestPath), true, `Expected built manifest at ${distManifestPath}`);
    const manifest = JSON.parse(fs.readFileSync(distManifestPath, 'utf8')) as {
      manifest_version: number;
      permissions?: string[];
      optional_permissions?: string[];
      host_permissions?: string[];
      optional_host_permissions?: string[];
      content_scripts?: Array<{ matches?: string[]; js?: string[]; run_at?: string }>;
    };

    assert.equal(manifest.manifest_version, 3);

    const perms = manifest.permissions ?? [];
    const optPerms = manifest.optional_permissions ?? [];
    const hostPerms = manifest.host_permissions ?? [];
    const optHostPerms = manifest.optional_host_permissions ?? [];

    assert.equal(perms.includes('debugger'), false, 'MUST NOT request debugger permission');
    assert.equal(optPerms.includes('debugger'), false, 'MUST NOT request debugger optional_permission');
    assert.equal(
      perms.includes('declarativeNetRequestFeedback'),
      false,
      'MUST NOT request declarativeNetRequestFeedback in production manifest'
    );
    assert.equal(
      optPerms.includes('declarativeNetRequestFeedback'),
      false,
      'MUST NOT request declarativeNetRequestFeedback in optional_permissions'
    );

    assert.equal(
      hostPerms.includes('<all_urls>'),
      false,
      'MUST NOT request <all_urls> in required host_permissions'
    );
    assert.equal(
      hostPerms.some((h) => h === 'http://*/*' || h === 'https://*/*' || h === '*://*/*'),
      false,
      'MUST NOT request wildcard all-sites in required host_permissions'
    );
    assert.ok(hostPerms.length > 0 && hostPerms.length <= 30, 'host_permissions must stay minimal');

    assert.equal(
      optHostPerms.includes('<all_urls>'),
      true,
      'MUST include <all_urls> in optional_host_permissions for 1-click All-Sites protection'
    );

    // Verify content_scripts matches do not sneak in <all_urls> either
    for (const cs of manifest.content_scripts ?? []) {
      assert.equal(cs.matches?.includes('<all_urls>'), false);
      assert.equal(cs.run_at, 'document_start');
    }

    // Verify Chrome i18n locale wiring and built _locales bundles
    const fullManifest = manifest as typeof manifest & {
      default_locale?: string;
      name?: string;
      description?: string;
    };
    assert.equal(fullManifest.default_locale, 'en');
    assert.equal(fullManifest.name, '__MSG_extName__');
    assert.equal(fullManifest.description, '__MSG_extDescription__');

    const distDir = path.dirname(distManifestPath);
    for (const loc of ['en', 'zh_CN']) {
      const msgPath = path.join(distDir, '_locales', loc, 'messages.json');
      assert.equal(fs.existsSync(msgPath), true, `Expected locale file at ${msgPath}`);
      const msgs = JSON.parse(fs.readFileSync(msgPath, 'utf8')) as Record<string, { message?: string }>;
      assert.ok(msgs.extName?.message?.trim(), `${loc} extName must be non-empty`);
      assert.ok(msgs.extDescription?.message?.trim(), `${loc} extDescription must be non-empty`);
    }
  });
});
