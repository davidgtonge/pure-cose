// Runs the portable suite in Chromium, Firefox and WebKit, on the page and in a
// web worker, through Playwright. Playwright is not a dependency of the
// package; CI installs it for this job only:
//   npm install --no-save playwright && npx playwright install --with-deps
//   node test/portable/browsers.mjs [chromium firefox webkit]
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join, normalize, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import playwright from 'playwright';

const root = fileURLToPath(new URL('../../', import.meta.url));
const contentTypes = { '.html': 'text/html', '.js': 'text/javascript', '.mjs': 'text/javascript', '.json': 'application/json' };

// A static server over the repository. dist/ imports the bare specifier
// 'pure-cbor', which a browser cannot resolve, so those files are served with
// a root-absolute URL. The page and the worker then load the same bytes.
const server = createServer(async (request, response) => {
  const requestPath = normalize(decodeURIComponent(new URL(request.url, 'http://localhost').pathname)).replace(/^[/\\]+/, '');
  const file = join(root, requestPath);
  if (file !== root && !file.startsWith(root.endsWith(sep) ? root : root + sep)) {
    console.log(`404 outside root: ${requestPath}`);
    response.writeHead(404);
    response.end();
    return;
  }
  if (requestPath === 'favicon.ico') {
    response.writeHead(404);
    response.end();
    return;
  }
  try {
    let body = await readFile(file);
    if (requestPath.startsWith('dist/') && requestPath.endsWith('.js')) {
      body = Buffer.from(body.toString('utf8').replaceAll("from 'pure-cbor'", "from '/node_modules/pure-cbor/dist/index.js'"));
    }
    response.writeHead(200, { 'content-type': contentTypes[extname(file)] ?? 'application/octet-stream' });
    response.end(body);
  } catch (error) {
    console.log(`404 ${file}: ${error instanceof Error ? error.message : error}`);
    response.writeHead(404);
    response.end();
  }
});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const url = `http://127.0.0.1:${server.address().port}/test/portable/browser.html`;

const browserNames = process.argv.slice(2).length ? process.argv.slice(2) : ['chromium', 'firefox', 'webkit'];
let failures = 0;
try {
  for (const name of browserNames) {
    const browser = await playwright[name].launch();
    try {
      const page = await browser.newPage();
      const pageErrors = [];
      page.on('pageerror', (error) => {
        const text = String(error);
        pageErrors.push(text);
        console.log(`not ok  ${name}: page error ${text}`);
      });
      page.on('console', (message) => {
        if (message.type() === 'error') console.log(`not ok  ${name}: console ${message.text()}`);
      });
      await page.goto(url);
      await page.waitForFunction(() => window.portableResults, null, { timeout: 180_000 });
      const results = await page.evaluate(() => window.portableResults);
      const version = browser.version();
      for (const [where, summary] of Object.entries(results)) {
        for (const result of summary.results.filter((item) => !item.ok)) {
          console.log(`not ok  ${name} ${where}: ${result.name}\n${result.error.replace(/^/gm, '    ')}`);
        }
        const skipped = summary.skipped ? `, ${summary.skipped} skipped` : '';
        console.log(`${name} ${version} (${where}): ${summary.passed} passed, ${summary.failed} failed${skipped}`);
        failures += summary.failed;
      }
      for (const error of pageErrors) {
        console.log(`not ok  ${name}: page error ${error}`);
        failures++;
      }
    } finally {
      await browser.close();
    }
  }
} finally {
  server.close();
}
process.exitCode = failures > 0 ? 1 : 0;
