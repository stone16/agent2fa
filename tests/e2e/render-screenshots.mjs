import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { CdpClient, createPageSession, evalInSession, waitFor } from './harness.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '../..');
const prodDistDir = path.join(repoRoot, 'packages/extension/dist');
const outDir = process.env.AGENT2FA_SCREENSHOT_DIR || '/tmp/agent2fa-ui-v2';
const beforeDir =
  process.env.AGENT2FA_BEFORE_DIR ||
  (fs.existsSync('/tmp/agent2fa-m1-screenshots/approve.png')
    ? '/tmp/agent2fa-m1-screenshots'
    : '/Volumes/homes/studio-data/agents/research/2026-11-28-agent-browser-firewall/screenshots-m1');

const HEADLESS_SHELL_BIN =
  process.env.AGENT2FA_HEADLESS_SHELL ||
  '/Users/stometa/Library/Caches/ms-playwright/chromium_headless_shell-1255/chrome-headless-shell-mac-arm64/chrome-headless-shell';

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.json': 'application/json; charset=utf-8',
  '.map': 'application/json; charset=utf-8',
};

function startStaticServer(roots) {
  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || '/', 'http://127.0.0.1');
    const pathname = decodeURIComponent(reqUrl.pathname);

    if (pathname === '/__before-after.html') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(buildComparisonHtml());
      return;
    }

    for (const { prefix, dir } of roots) {
      if (pathname.startsWith(prefix)) {
        const rel = pathname.slice(prefix.length).replace(/^\/+/, '');
        const full = path.resolve(dir, rel);
        if (!full.startsWith(path.resolve(dir))) {
          res.writeHead(403);
          res.end('Forbidden');
          return;
        }
        if (fs.existsSync(full) && fs.statSync(full).isFile()) {
          const ext = path.extname(full).toLowerCase();
          res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
          fs.createReadStream(full).pipe(res);
          return;
        }
      }
    }

    res.writeHead(404);
    res.end('Not found');
  });

  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        baseUrl: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise((r) => server.close(() => r())),
      });
    });
  });
}

function buildComparisonHtml() {
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <title>Agent2FA — Before (v1) vs After (v2 EN &amp; 中文)</title>
    <style>
      * { box-sizing: border-box; }
      body {
        margin: 0;
        padding: 40px 44px 52px;
        background: #f2f3f5;
        color: #111317;
        font-family: -apple-system, BlinkMacSystemFont, "SF Pro Display", "SF Pro Text", "PingFang SC", "Segoe UI", system-ui, sans-serif;
        -webkit-font-smoothing: antialiased;
      }
      header {
        margin-bottom: 36px;
        display: flex;
        align-items: baseline;
        justify-content: space-between;
        border-bottom: 1px solid #dcdfe4;
        padding-bottom: 16px;
      }
      h1 {
        margin: 0;
        font-size: 24px;
        font-weight: 600;
        letter-spacing: -0.02em;
      }
      .subtitle {
        font-size: 14px;
        color: #5b616e;
      }
      .pair {
        margin-bottom: 44px;
      }
      .pair:last-child {
        margin-bottom: 0;
      }
      .pair-title {
        margin: 0 0 14px;
        font-size: 16px;
        font-weight: 600;
        letter-spacing: -0.01em;
        color: #111317;
      }
      .grid-3 {
        display: grid;
        grid-template-columns: repeat(3, minmax(0, 1fr));
        gap: 24px;
        align-items: start;
      }
      .panel {
        background: #ffffff;
        border: 1px solid #e1e4e8;
        border-radius: 14px;
        padding: 14px;
      }
      .panel-label {
        font-size: 12.5px;
        font-weight: 600;
        color: #5b616e;
        margin-bottom: 10px;
      }
      .panel-label.after {
        color: #0d6e5b;
      }
      .img-stage {
        background: #f7f7f8;
        border: 1px solid #eceef1;
        border-radius: 10px;
        padding: 14px;
        display: flex;
        justify-content: center;
        align-items: flex-start;
      }
      .img-stage img {
        display: block;
        max-width: 100%;
        height: auto;
        border-radius: 8px;
        box-shadow: 0 2px 10px rgba(17, 24, 39, 0.08);
      }
      .img-stage.popup-stage img {
        max-width: 340px;
      }
    </style>
  </head>
  <body>
    <header>
      <h1>Agent2FA UI Redesign — Minimum Info, Maximum Decision + Bilingual i18n</h1>
      <span class="subtitle">Before (v1) · After (v2 EN) · After (v2 中文)</span>
    </header>

    <section class="pair">
      <h2 class="pair-title">1. Approval Sheet (approve.html)</h2>
      <div class="grid-3">
        <div class="panel">
          <div class="panel-label">Before (v1)</div>
          <div class="img-stage"><img src="/before/approve.png" alt="Approve v1" /></div>
        </div>
        <div class="panel">
          <div class="panel-label after">After (v2 · EN)</div>
          <div class="img-stage"><img src="/after/approve-en.png" alt="Approve v2 EN" /></div>
        </div>
        <div class="panel">
          <div class="panel-label after">After (v2 · 中文)</div>
          <div class="img-stage"><img src="/after/approve-zh.png" alt="Approve v2 ZH" /></div>
        </div>
      </div>
    </section>

    <section class="pair">
      <h2 class="pair-title">2. Toolbar Popover (popup.html)</h2>
      <div class="grid-3">
        <div class="panel">
          <div class="panel-label">Before (v1)</div>
          <div class="img-stage popup-stage"><img src="/before/popup.png" alt="Popup v1" /></div>
        </div>
        <div class="panel">
          <div class="panel-label after">After (v2 · EN)</div>
          <div class="img-stage popup-stage"><img src="/after/popup-en.png" alt="Popup v2 EN" /></div>
        </div>
        <div class="panel">
          <div class="panel-label after">After (v2 · 中文)</div>
          <div class="img-stage popup-stage"><img src="/after/popup-zh.png" alt="Popup v2 ZH" /></div>
        </div>
      </div>
    </section>

    <section class="pair">
      <h2 class="pair-title">3. Settings Page (options.html)</h2>
      <div class="grid-3">
        <div class="panel">
          <div class="panel-label">Before (v1)</div>
          <div class="img-stage"><img src="/before/options.png" alt="Options v1" /></div>
        </div>
        <div class="panel">
          <div class="panel-label after">After (v2 · EN)</div>
          <div class="img-stage"><img src="/after/options-en.png" alt="Options v2 EN" /></div>
        </div>
        <div class="panel">
          <div class="panel-label after">After (v2 · 中文)</div>
          <div class="img-stage"><img src="/after/options-zh.png" alt="Options v2 ZH" /></div>
        </div>
      </div>
    </section>
  </body>
</html>`;
}

async function launchHeadlessShell() {
  if (!fs.existsSync(HEADLESS_SHELL_BIN)) {
    throw new Error(`chrome-headless-shell not found at ${HEADLESS_SHELL_BIN}`);
  }
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agent2fa-headless-shell-'));
  const args = [
    `--user-data-dir=${userDataDir}`,
    '--remote-debugging-port=0',
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-gpu',
    '--disable-background-networking',
    '--disable-component-update',
    '--hide-scrollbars',
    'about:blank',
  ];

  const proc = spawn(HEADLESS_SHELL_BIN, args, { stdio: ['ignore', 'pipe', 'pipe'] });
  let stderrBuf = '';

  const wsUrl = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`chrome-headless-shell did not emit DevTools URL.\nStderr:\n${stderrBuf}`));
    }, 20_000);

    proc.stderr.on('data', (chunk) => {
      stderrBuf += chunk.toString('utf8');
      const match = /DevTools listening on (ws:\/\/127\.0\.0\.1:\d+\/devtools\/browser\/[^\s]+)/.exec(stderrBuf);
      if (match) {
        clearTimeout(timer);
        resolve(match[1]);
      }
    });

    proc.on('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`chrome-headless-shell exited prematurely (${code}).\nStderr:\n${stderrBuf}`));
    });
  });

  const cdp = await CdpClient.connect(wsUrl);
  let closed = false;

  const close = async () => {
    if (closed) return;
    closed = true;
    try {
      await cdp.send('Browser.close');
    } catch {
      // ignore
    }
    cdp.close();
    if (!proc.killed) {
      proc.kill('SIGTERM');
      await new Promise((r) => setTimeout(r, 250));
      if (proc.exitCode === null) proc.kill('SIGKILL');
    }
    fs.rmSync(userDataDir, { recursive: true, force: true });
  };

  return { cdp, close };
}

async function capturePage(cdp, url, outPath, { width, height, fullPage = true, deviceScaleFactor = 2 }) {
  const { targetId, sessionId } = await createPageSession(cdp, 'about:blank');
  try {
    await cdp.send(
      'Emulation.setDeviceMetricsOverride',
      {
        width,
        height,
        deviceScaleFactor,
        mobile: false,
      },
      sessionId
    );
    await cdp.send('Page.navigate', { url }, sessionId);
    await waitFor(
      () =>
        evalInSession(
          cdp,
          sessionId,
          `document.readyState === "complete" && Array.from(document.images).every((img) => img.complete && img.naturalWidth > 0)`
        ),
      { label: `loaded ${url}` }
    );
    await new Promise((r) => setTimeout(r, 250));

    let clipHeight = height;
    if (fullPage) {
      const measured = await evalInSession(
        cdp,
        sessionId,
        'Math.max(document.documentElement.scrollHeight, document.body.scrollHeight)'
      );
      clipHeight = Math.max(height, Number(measured) || height);
      await cdp.send(
        'Emulation.setDeviceMetricsOverride',
        {
          width,
          height: clipHeight,
          deviceScaleFactor,
          mobile: false,
        },
        sessionId
      );
      await new Promise((r) => setTimeout(r, 150));
    }

    const { data } = await cdp.send(
      'Page.captureScreenshot',
      {
        format: 'png',
        captureBeyondViewport: fullPage,
      },
      sessionId
    );
    fs.writeFileSync(outPath, Buffer.from(data, 'base64'));
    console.log(`[screenshots] Saved ${outPath} (${width}x${clipHeight} @${deviceScaleFactor}x)`);
  } finally {
    await cdp.send('Target.closeTarget', { targetId });
  }
}

async function main() {
  fs.mkdirSync(outDir, { recursive: true });
  const server = await startStaticServer([
    { prefix: '/dist/', dir: prodDistDir },
    { prefix: '/before/', dir: beforeDir },
    { prefix: '/after/', dir: outDir },
  ]);
  const shell = await launchHeadlessShell();

  try {
    const { cdp } = shell;
    const captures = [
      { url: 'approve.html?preview=1&lang=en', file: 'approve-en.png', width: 580, height: 590 },
      { url: 'approve.html?preview=1&lang=zh-CN', file: 'approve-zh.png', width: 580, height: 590 },
      { url: 'popup.html?preview=1&lang=en', file: 'popup-en.png', width: 360, height: 420 },
      { url: 'popup.html?preview=1&lang=zh-CN', file: 'popup-zh.png', width: 360, height: 420 },
      { url: 'options.html?preview=1&lang=en', file: 'options-en.png', width: 820, height: 960 },
      { url: 'options.html?preview=1&lang=zh-CN', file: 'options-zh.png', width: 820, height: 960 },
    ];

    for (const c of captures) {
      await capturePage(cdp, `${server.baseUrl}/dist/${c.url}`, path.join(outDir, c.file), {
        width: c.width,
        height: c.height,
        fullPage: true,
      });
    }

    if (
      fs.existsSync(path.join(beforeDir, 'approve.png')) &&
      fs.existsSync(path.join(beforeDir, 'popup.png')) &&
      fs.existsSync(path.join(beforeDir, 'options.png'))
    ) {
      await capturePage(
        cdp,
        `${server.baseUrl}/__before-after.html`,
        path.join(outDir, 'before-after.png'),
        { width: 1760, height: 1200, fullPage: true, deviceScaleFactor: 2 }
      );
    } else {
      console.warn(`[screenshots] Skipping before-after.png: missing baseline PNGs in ${beforeDir}`);
    }
  } finally {
    await shell.close();
    await server.close();
  }
}

main().catch((err) => {
  console.error('Screenshot capture failed:', err);
  process.exit(1);
});
