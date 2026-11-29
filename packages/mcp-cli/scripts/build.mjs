import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import esbuild from 'esbuild';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(__dirname, '..');
const distDir = path.join(pkgRoot, 'dist');
const outFile = path.join(distDir, 'index.js');

async function build() {
  fs.rmSync(distDir, { recursive: true, force: true });
  fs.mkdirSync(distDir, { recursive: true });

  await esbuild.build({
    entryPoints: [path.join(pkgRoot, 'src/index.ts')],
    outfile: outFile,
    bundle: true,
    platform: 'node',
    format: 'esm',
    target: 'node20',
    sourcemap: false,
    minify: false,
    banner: {
      js: '#!/usr/bin/env node',
    },
    logLevel: 'info',
  });

  fs.chmodSync(outFile, 0o755);
  console.log(`[agent2fa/mcp-cli] Built single-file CLI at ${outFile}`);
}

build().catch((err) => {
  console.error(err);
  process.exit(1);
});
