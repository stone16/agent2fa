import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const extDistDir = path.join(repoRoot, 'packages/extension/dist');
const releaseDir = path.join(repoRoot, 'release');
const tmpReleaseDir = '/tmp/agent2fa-release';

const REQUIRED_ENTRIES = [
  'manifest.json',
  '_locales/en/messages.json',
  '_locales/zh_CN/messages.json',
  'approve.html',
  'popup.html',
  'options.html',
  'styles/ui.css',
  'background.js',
  'content.js',
  'approve.js',
  'popup.js',
  'options.js',
  'icons/icon-16.png',
  'icons/icon-32.png',
  'icons/icon-48.png',
  'icons/icon-128.png',
];

function copyCleanFiles(src, dest) {
  fs.mkdirSync(dest, { recursive: true });
  const entries = fs.readdirSync(src, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    if (entry.name.startsWith('.') || entry.name.endsWith('.map')) {
      continue;
    }
    const srcPath = path.join(src, entry.name);
    const destPath = path.join(dest, entry.name);
    if (entry.isDirectory()) {
      copyCleanFiles(srcPath, destPath);
    } else {
      fs.copyFileSync(srcPath, destPath);
      // Normalize timestamps for deterministic zip hashes
      const fixedTime = new Date('2026-11-29T00:00:00Z');
      fs.utimesSync(destPath, fixedTime, fixedTime);
    }
  }
}

function listRelativeFiles(dir, prefix = '') {
  const out = [];
  const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...listRelativeFiles(full, rel));
    } else {
      out.push(rel);
    }
  }
  return out;
}

function main() {
  const manifestPath = path.join(extDistDir, 'manifest.json');
  if (!fs.existsSync(manifestPath)) {
    throw new Error(`Missing built extension at ${extDistDir}. Run "npm run build" first.`);
  }

  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  const version = manifest.version || '0.1.0';
  const zipName = `agent2fa-v${version}-chrome.zip`;

  // Security sanity checks on packaged manifest
  const perms = manifest.permissions || [];
  const optPerms = manifest.optional_permissions || [];
  const hostPerms = manifest.host_permissions || [];
  if (perms.includes('debugger') || optPerms.includes('debugger')) {
    throw new Error('Refusing to package: manifest contains forbidden "debugger" permission');
  }
  if (perms.includes('declarativeNetRequestFeedback') || optPerms.includes('declarativeNetRequestFeedback')) {
    throw new Error('Refusing to package: manifest contains forbidden "declarativeNetRequestFeedback" permission');
  }
  if (hostPerms.includes('<all_urls>')) {
    throw new Error('Refusing to package: manifest contains "<all_urls>" in required host_permissions');
  }

  const stagingDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agent2fa-cws-stage-'));
  try {
    copyCleanFiles(extDistDir, stagingDir);
    const files = listRelativeFiles(stagingDir);

    for (const req of REQUIRED_ENTRIES) {
      if (!files.includes(req)) {
        throw new Error(`Missing required CWS file in staging directory: ${req}`);
      }
    }
    for (const f of files) {
      if (f.endsWith('.map')) {
        throw new Error(`Source map must not be included in CWS zip: ${f}`);
      }
    }

    fs.mkdirSync(releaseDir, { recursive: true });
    fs.mkdirSync(tmpReleaseDir, { recursive: true });

    const outZip = path.join(releaseDir, zipName);
    const tmpZip = path.join(tmpReleaseDir, zipName);
    fs.rmSync(outZip, { force: true });

    execFileSync('zip', ['-X', '-q', '-9', outZip, ...files], { cwd: stagingDir });

    // Verify zip contents with unzip -Z1
    const listing = execFileSync('unzip', ['-Z1', outZip], { encoding: 'utf8' })
      .trim()
      .split('\n')
      .filter(Boolean);

    for (const req of REQUIRED_ENTRIES) {
      if (!listing.includes(req)) {
        throw new Error(`Zip verification failed: missing ${req}`);
      }
    }
    if (listing.some((f) => f.endsWith('.map') || f.includes('.DS_Store'))) {
      throw new Error('Zip verification failed: found .map or .DS_Store inside archive');
    }

    fs.copyFileSync(outZip, tmpZip);
    const sha256 = crypto.createHash('sha256').update(fs.readFileSync(outZip)).digest('hex');
    const sizeKb = (fs.statSync(outZip).size / 1024).toFixed(1);

    console.log(`[package:cws] Built ${outZip} (${sizeKb} KB, ${listing.length} files)`);
    console.log(`[package:cws] Copied to ${tmpZip}`);
    console.log(`[package:cws] SHA-256: ${sha256}`);
  } finally {
    fs.rmSync(stagingDir, { recursive: true, force: true });
  }
}

main();
