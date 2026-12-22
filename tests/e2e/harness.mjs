import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const CHROME_BIN = process.env.CHROME_PATH ?? '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';

export class CdpClient {
  constructor(ws) {
    this.ws = ws;
    this.nextId = 1;
    this.pending = new Map();
    this.eventListeners = new Set();

    ws.addEventListener('message', (evt) => {
      const msg = JSON.parse(String(evt.data));
      if (typeof msg.id === 'number') {
        const entry = this.pending.get(msg.id);
        if (entry) {
          this.pending.delete(msg.id);
          if (msg.error) {
            entry.reject(new Error(`CDP ${entry.method}: ${msg.error.message} (${msg.error.code})`));
          } else {
            entry.resolve(msg.result);
          }
        }
      } else if (msg.method) {
        for (const fn of this.eventListeners) {
          fn(msg);
        }
      }
    });

    ws.addEventListener('close', () => {
      for (const [, entry] of this.pending) {
        entry.reject(new Error(`CDP closed while waiting for ${entry.method}`));
      }
      this.pending.clear();
    });
  }

  static async connect(wsUrl) {
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(wsUrl);
      const timer = setTimeout(() => {
        ws.close();
        reject(new Error(`Timed out connecting to CDP ${wsUrl}`));
      }, 15_000);
      ws.addEventListener('open', () => {
        clearTimeout(timer);
        resolve(new CdpClient(ws));
      });
      ws.addEventListener('error', (err) => {
        clearTimeout(timer);
        reject(err);
      });
    });
  }

  send(method, params = {}, sessionId = undefined) {
    const id = this.nextId++;
    const payload = sessionId ? { id, method, params, sessionId } : { id, method, params };
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP timeout after 20s: ${method}`));
      }, 20_000);
      this.pending.set(id, {
        method,
        resolve: (val) => {
          clearTimeout(timer);
          resolve(val);
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(err);
        },
      });
      this.ws.send(JSON.stringify(payload));
    });
  }

  onEvent(fn) {
    this.eventListeners.add(fn);
    return () => this.eventListeners.delete(fn);
  }

  close() {
    try {
      this.ws.close();
    } catch {
      // ignore
    }
  }
}

export async function waitFor(predicate, { timeoutMs = 15_000, intervalMs = 100, label = 'condition' } = {}) {
  const start = Date.now();
  let lastErr;
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await predicate();
      if (res) return res;
    } catch (err) {
      lastErr = err;
    }
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  throw new Error(
    `Timed out waiting for ${label} after ${timeoutMs}ms${lastErr ? ` (last error: ${lastErr.message})` : ''}`
  );
}

/**
 * Launches a completely isolated headless Chrome 158 instance with a fresh temp user-data-dir,
 * loads the unpacked extension via CDP Extensions.loadUnpacked, and guarantees cleanup on close().
 * NEVER connects to port 9222 or touches the host user's daily Chrome.
 */
export async function launchIsolatedChromeWithExtension(extensionDistPath, extraArgs = []) {
  if (!fs.existsSync(CHROME_BIN)) {
    throw new Error(`Chrome binary not found at ${CHROME_BIN}`);
  }
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agent2fa-chrome-e2e-'));
  const args = [
    '--headless=new',
    `--user-data-dir=${userDataDir}`,
    '--remote-debugging-port=0',
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-gpu',
    '--disable-background-networking',
    '--disable-component-update',
    '--enable-unsafe-extension-debugging',
    ...extraArgs,
    'about:blank',
  ];

  const proc = spawn(CHROME_BIN, args, { stdio: ['ignore', 'pipe', 'pipe'] });
  let stderrBuf = '';

  const wsUrl = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`Chrome did not print DevTools WebSocket URL.\nStderr:\n${stderrBuf}`));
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
      reject(new Error(`Chrome exited prematurely (${code}).\nStderr:\n${stderrBuf}`));
    });
  });

  const cdp = await CdpClient.connect(wsUrl);
  let closed = false;

  const cleanup = async () => {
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
      await new Promise((r) => setTimeout(r, 300));
      if (proc.exitCode === null) {
        proc.kill('SIGKILL');
      }
    }
    fs.rmSync(userDataDir, { recursive: true, force: true });
  };

  try {
    const loaded = await cdp.send('Extensions.loadUnpacked', {
      path: path.resolve(extensionDistPath),
    });
    const extensionId = loaded.id;

    // Wait briefly for the MV3 service worker to start and install DNR session rules
    await waitFor(
      async () => {
        const { targetInfos } = await cdp.send('Target.getTargets');
        return targetInfos.find(
          (t) => t.type === 'service_worker' && t.url.startsWith(`chrome-extension://${extensionId}/`)
        );
      },
      { timeoutMs: 10_000, label: 'extension service worker' }
    );
    await new Promise((r) => setTimeout(r, 400));

    return {
      cdp,
      extensionId,
      proc,
      userDataDir,
      close: cleanup,
    };
  } catch (err) {
    await cleanup();
    throw err;
  }
}

export async function createPageSession(cdp, url = 'about:blank') {
  const { targetId } = await cdp.send('Target.createTarget', { url });
  const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
  await cdp.send('Page.enable', {}, sessionId);
  await cdp.send('Runtime.enable', {}, sessionId);
  return { targetId, sessionId };
}

export async function evalInSession(cdp, sessionId, expression) {
  const res = await cdp.send(
    'Runtime.evaluate',
    {
      expression,
      awaitPromise: true,
      returnByValue: true,
    },
    sessionId
  );
  if (res.exceptionDetails) {
    throw new Error(`Page eval error: ${res.exceptionDetails.text || JSON.stringify(res.exceptionDetails)}`);
  }
  return res.result?.value;
}

export async function clickSelectorWithMouse(cdp, sessionId, selector) {
  const box = await evalInSession(
    cdp,
    sessionId,
    `(() => {
      const el = document.querySelector(${JSON.stringify(selector)});
      if (!el) return null;
      el.scrollIntoView({ block: 'center' });
      const r = el.getBoundingClientRect();
      return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
    })()`
  );
  if (!box) throw new Error(`Element not found for click: ${selector}`);
  await cdp.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: box.x, y: box.y }, sessionId);
  await cdp.send(
    'Input.dispatchMouseEvent',
    { type: 'mousePressed', x: box.x, y: box.y, button: 'left', clickCount: 1 },
    sessionId
  );
  await cdp.send(
    'Input.dispatchMouseEvent',
    { type: 'mouseReleased', x: box.x, y: box.y, button: 'left', clickCount: 1 },
    sessionId
  );
}
