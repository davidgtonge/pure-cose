// Runs the portable suite from a command line: node, deno or bun.
//   node test/portable/run.mjs
//   deno run test/portable/run.mjs
//   bun test/portable/run.mjs
import { runSuite } from './suite.mjs';

const runtime = globalThis.Deno ? `Deno ${Deno.version.deno}`
  : globalThis.Bun ? `Bun ${Bun.version}`
  : `Node ${globalThis.process?.versions?.node}`;

const { passed, failed, skipped, results } = await runSuite();
for (const result of results) {
  const status = result.skipped ? 'skip' : result.ok ? 'ok' : 'not ok';
  console.log(`${status}  ${result.name} (${result.milliseconds} ms)${result.skipped ? `: ${result.error}` : ''}`);
  if (!result.ok) console.log(result.error.replace(/^/gm, '    '));
}
console.log(`${runtime}: ${passed} passed, ${failed} failed${skipped ? `, ${skipped} skipped` : ''}`);
if (failed > 0) {
  if (globalThis.Deno) Deno.exit(1);
  else globalThis.process.exitCode = 1;
}
