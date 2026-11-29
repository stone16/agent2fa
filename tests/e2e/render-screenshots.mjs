import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  createPageSession,
  evalInSession,
  launchIsolatedChromeWithExtension,
  waitFor,
} from './harness.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '../..');
const prodDistDir = path.join(repoRoot, 'packages/extension/dist');
const outDir =
  process.env.AGENT2FA_SCREENSHOT_DIR ||
  '/Volumes/homes/studio-data/agents/research/2026-11-28-agent-browser-firewall/screenshots-m1';

async function capturePage(cdp, url, outPath, { width, height, fullPage = false }) {
  const { targetId, sessionId } = await createPageSession(cdp, 'about:blank');
  try {
    await cdp.send(
      'Emulation.setDeviceMetricsOverride',
      {
        width,
        height,
        deviceScaleFactor: 2,
        mobile: false,
      },
      sessionId
    );
    await cdp.send('Page.navigate', { url }, sessionId);
    await waitFor(
      () => evalInSession(cdp, sessionId, 'document.readyState === "complete"'),
      { label: `loaded ${url}` }
    );
    // Allow preview JS & fonts/layout to settle
    await new Promise((r) => setTimeout(r, 350));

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
          deviceScaleFactor: 2,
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
    console.log(`[screenshots] Saved ${outPath} (${width}x${clipHeight} @2x)`);
  } finally {
    await cdp.send('Target.closeTarget', { targetId });
  }
}

async function main() {
  fs.mkdirSync(outDir, { recursive: true });
  const chrome = await launchIsolatedChromeWithExtension(prodDistDir);
  try {
    const { cdp, extensionId } = chrome;
    await capturePage(
      cdp,
      `chrome-extension://${extensionId}/approve.html?preview=1`,
      path.join(outDir, 'approve.png'),
      { width: 760, height: 760, fullPage: true }
    );
    await capturePage(
      cdp,
      `chrome-extension://${extensionId}/popup.html?preview=1`,
      path.join(outDir, 'popup.png'),
      { width: 360, height: 610, fullPage: true }
    );
    await capturePage(
      cdp,
      `chrome-extension://${extensionId}/options.html?preview=1`,
      path.join(outDir, 'options.png'),
      { width: 1120, height: 1100, fullPage: true }
    );
  } finally {
    await chrome.close();
  }
}

main().catch((err) => {
  console.error('Screenshot capture failed:', err);
  process.exit(1);
});
