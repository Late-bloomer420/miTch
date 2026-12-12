/* global console */
import { createRequire } from 'node:module';
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const appRoot = path.resolve(__dirname, '..');
const repoRoot = path.resolve(appRoot, '..', '..');

// Locate installed esbuild inside the pnpm workspace store without adding extra dependencies.
// Fail-closed if zero or multiple esbuild versions exist; PR-B replaces this with a proper package dependency.
const pnpmDir = path.join(repoRoot, 'node_modules', '.pnpm');
const esbuildDirs = fs.readdirSync(pnpmDir).filter((name) => name.startsWith('esbuild@'));

if (esbuildDirs.length === 0) {
  throw new Error('esbuild not found in node_modules/.pnpm');
}
if (esbuildDirs.length > 1) {
  throw new Error(
    `Ambiguous esbuild versions in node_modules/.pnpm (${esbuildDirs.join(', ')}); refusing to guess`
  );
}
const esbuildDir = esbuildDirs[0];

const require = createRequire(import.meta.url);
const esbuild = require(path.join(pnpmDir, esbuildDir, 'node_modules', 'esbuild'));

const outFile = path.join(appRoot, 'dist', 'worker.js');
const testOutFile = path.join(appRoot, 'dist', 'test-exports.js');
fs.mkdirSync(path.dirname(outFile), { recursive: true });

const slimOid4vpPlugin = {
  name: 'slim-oid4vp-for-worker',
  setup(build) {
    // worker.ts always supplies our pure-WebCrypto presentationValidator directly,
    // so the default @askmi/oid4vp fallback inside createAskMIConnect is unused dead code.
    build.onResolve({ filter: /^@askmi\/oid4vp$/ }, () => ({
      path: 'slim-oid4vp',
      namespace: 'slim',
    }));
    build.onLoad({ filter: /.*/, namespace: 'slim' }, () => ({
      contents: `export async function validateSDJWTPresentation() { throw new Error('worker requires injected validator'); }`,
      loader: 'js',
    }));
  },
};

const sharedBuildOptions = {
  bundle: true,
  format: 'esm',
  platform: 'browser',
  target: 'es2022',
  conditions: ['worker', 'browser', 'import', 'default'],
  mainFields: ['browser', 'module', 'main'],
  plugins: [slimOid4vpPlugin],
  alias: {
    '@askmi/connect': path.join(repoRoot, 'src', 'packages', 'connect', 'src', 'index.ts'),
    '@askmi/shared-types': path.join(
      repoRoot,
      'src',
      'packages',
      'shared-types',
      'src',
      'index.ts'
    ),
  },
  minify: true,
  sourcemap: false,
  external: ['cloudflare:*', 'node:*'],
  define: {
    'process.env.NODE_ENV': '"production"',
  },
};

await esbuild.build({
  ...sharedBuildOptions,
  entryPoints: [path.join(appRoot, 'src', 'worker.ts')],
  outfile: outFile,
});

await esbuild.build({
  ...sharedBuildOptions,
  entryPoints: [path.join(appRoot, 'src', 'test-exports.ts')],
  outfile: testOutFile,
});

const bytes = fs.statSync(outFile).size;
console.log(`Bundled Cloudflare Worker -> ${outFile} (${(bytes / 1024).toFixed(1)} KB)`);
