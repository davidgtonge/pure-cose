// Runs the portable suite in workerd, Cloudflare's Workers runtime, through
// Miniflare. Miniflare is not a dependency of the package; CI installs it for
// this job only:
//   npm install --no-save miniflare && node test/portable/miniflare.mjs
//
// workerd does not resolve the bare 'pure-cbor' import, so the built files are
// copied into a temp tree with that import rewritten to a relative path, next
// to a copy of pure-cbor's own dist.
import { cp, mkdir, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Miniflare } from 'miniflare';

const root = fileURLToPath(new URL('../../', import.meta.url));
const staged = join(tmpdir(), `pure-cose-workerd-${process.pid}`);
await rm(staged, { recursive: true, force: true });
await mkdir(join(staged, 'dist'), { recursive: true });
await mkdir(join(staged, 'test/portable'), { recursive: true });

for (const file of await readdir(join(root, 'dist'))) {
  if (!file.endsWith('.js')) continue;
  const source = await readFile(join(root, 'dist', file), 'utf8');
  await writeFile(
    join(staged, 'dist', file),
    source.replaceAll("from 'pure-cbor'", "from '../node_modules/pure-cbor/dist/index.js'"),
  );
}
await cp(join(root, 'node_modules/pure-cbor/dist'), join(staged, 'node_modules/pure-cbor/dist'), { recursive: true });
await cp(join(root, 'test/portable/suite.mjs'), join(staged, 'test/portable/suite.mjs'));
await cp(join(root, 'test/portable/workerd.mjs'), join(staged, 'test/portable/workerd.mjs'));

const miniflare = new Miniflare({
  modules: true,
  modulesRoot: staged,
  scriptPath: join(staged, 'test/portable/workerd.mjs'),
  modulesRules: [{ type: 'ESModule', include: ['**/*.mjs', '**/*.js'] }],
  compatibilityDate: '2026-01-01',
});

try {
  const response = await miniflare.dispatchFetch('http://localhost/');
  const summary = await response.json();
  for (const result of summary.results.filter((item) => !item.ok)) {
    console.log(`not ok  ${result.name}\n${result.error.replace(/^/gm, '    ')}`);
  }
  const skipped = summary.skipped ? `, ${summary.skipped} skipped` : '';
  console.log(`workerd: ${summary.passed} passed, ${summary.failed} failed${skipped}`);
  process.exitCode = summary.failed > 0 ? 1 : 0;
} finally {
  await miniflare.dispose();
  await rm(staged, { recursive: true, force: true });
}
