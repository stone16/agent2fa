import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';
import esbuild from 'esbuild';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const extRoot = path.resolve(__dirname, '..');
const publicDir = path.join(extRoot, 'public');
const distDir = path.join(extRoot, 'dist');

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let k = 0; k < 8; k++) {
      c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
    }
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, 'ascii');
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([len, typeBuf, data, crcBuf]);
}

/**
 * Generates crisp anti-aliased shield + latch PNG icons using pure Node zlib (zero binary bloat).
 */
function renderShieldIconPng(size) {
  const raw = Buffer.alloc((size * 4 + 1) * size);
  for (let y = 0; y < size; y++) {
    const rowStart = y * (size * 4 + 1);
    raw[rowStart] = 0; // filter none
    for (let x = 0; x < size; x++) {
      const nx = (x + 0.5) / size; // 0..1
      const ny = (y + 0.5) / size; // 0..1
      const cx = Math.abs(nx - 0.5);

      // Shield silhouette
      const topBound = 0.08 + cx * 0.14;
      const sideHalfWidth = ny < 0.52 ? 0.39 : Math.max(0, 0.39 * (1 - ((ny - 0.52) / 0.42) ** 1.35));
      const inShield = ny >= topBound && ny <= 0.93 && cx <= sideHalfWidth;

      // Inner shield border
      const innerWidth = Math.max(0, sideHalfWidth - 0.065);
      const inInner = ny >= topBound + 0.065 && ny <= 0.865 && cx <= innerWidth;

      // Lock / keyhole glyph centered inside shield
      const distHead = Math.hypot(nx - 0.5, ny - 0.46);
      const inKeyHead = distHead <= 0.095;
      const inKeyStem = cx <= 0.045 && ny >= 0.48 && ny <= 0.67;
      const inShackleOuter = Math.hypot(nx - 0.5, ny - 0.37) <= 0.15 && ny <= 0.41;
      const inShackleInner = Math.hypot(nx - 0.5, ny - 0.37) <= 0.09 && ny <= 0.41;
      const inGlyph = inKeyHead || inKeyStem || (inShackleOuter && !inShackleInner);

      let r = 0, g = 0, b = 0, a = 0;
      if (inShield) {
        if (!inInner) {
          // Crisp teal-emerald steel rim (#14b8a6)
          r = 20; g = 184; b = 166; a = 255;
        } else if (inGlyph) {
          // Bright ice-white lock glyph (#f8fafc)
          r = 248; g = 250; b = 252; a = 255;
        } else {
          // Deep obsidian-slate interior (#0f172a)
          r = 15; g = 23; b = 42; a = 255;
        }
      }

      const px = rowStart + 1 + x * 4;
      raw[px] = r;
      raw[px + 1] = g;
      raw[px + 2] = b;
      raw[px + 3] = a;
    }
  }

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const idat = zlib.deflateSync(raw, { level: 9 });
  return Buffer.concat([
    signature,
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', idat),
    pngChunk('IEND', Buffer.alloc(0)),
  ]);
}

function copyDirRecursive(src, dest) {
  fs.mkdirSync(dest, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    const srcPath = path.join(src, entry.name);
    const destPath = path.join(dest, entry.name);
    if (entry.isDirectory()) {
      copyDirRecursive(srcPath, destPath);
    } else {
      fs.copyFileSync(srcPath, destPath);
    }
  }
}

async function build() {
  fs.rmSync(distDir, { recursive: true, force: true });
  fs.mkdirSync(distDir, { recursive: true });

  copyDirRecursive(publicDir, distDir);

  const iconsDir = path.join(distDir, 'icons');
  fs.mkdirSync(iconsDir, { recursive: true });
  for (const size of [16, 32, 48, 128]) {
    fs.writeFileSync(path.join(iconsDir, `icon-${size}.png`), renderShieldIconPng(size));
  }

  const common = {
    bundle: true,
    minify: false,
    sourcemap: true,
    target: 'chrome120',
    logLevel: 'info',
  };

  await Promise.all([
    esbuild.build({
      ...common,
      entryPoints: [path.join(extRoot, 'src/background/index.ts')],
      outfile: path.join(distDir, 'background.js'),
      format: 'esm',
    }),
    esbuild.build({
      ...common,
      entryPoints: [path.join(extRoot, 'src/content/guard.ts')],
      outfile: path.join(distDir, 'content.js'),
      format: 'iife',
    }),
    esbuild.build({
      ...common,
      entryPoints: [path.join(extRoot, 'src/approve/main.ts')],
      outfile: path.join(distDir, 'approve.js'),
      format: 'esm',
    }),
    esbuild.build({
      ...common,
      entryPoints: [path.join(extRoot, 'src/popup/main.ts')],
      outfile: path.join(distDir, 'popup.js'),
      format: 'esm',
    }),
    esbuild.build({
      ...common,
      entryPoints: [path.join(extRoot, 'src/options/main.ts')],
      outfile: path.join(distDir, 'options.js'),
      format: 'esm',
    }),
  ]);

  console.log(`[agent2fa] Built extension into ${distDir}`);
}

build().catch((err) => {
  console.error(err);
  process.exit(1);
});
