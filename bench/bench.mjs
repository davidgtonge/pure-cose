// pure-cose against other COSE libraries, on the same keys and messages.
//
//   npm install --no-save --package-lock=false cose-js @ldclabs/cose-ts @auth0/cose
//   npm run bench
//
// The fixtures (keys, payload and messages) are made once, by WebCrypto and
// pure-cose, and shared by every library. Each (workload, library) pair runs
// in its own Node process, so one library's V8 type feedback can't skew
// another's. Before timing, each pair is checked: verifying returns the
// payload, verifying a message with one flipped byte is rejected, and signed
// output verifies. A pair that fails a check is reported and not timed.
//
// BENCH_MS (default 200) is the length of one round, BENCH_ROUNDS (default 5)
// the number of rounds; the result is the median round. One warm-up round is
// not counted.
import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { encode } from 'pure-cbor';
import { LIBRARIES } from './libraries.mjs';

const WORKLOADS = [
  ['verifySign1Es256', 'Sign1 verify, ES256'],
  ['verifySign1EdDsa', 'Sign1 verify, EdDSA'],
  ['signSign1Es256', 'Sign1 sign, ES256'],
  ['verifyMac0Hs256', 'Mac0 verify, HS256'],
  ['decryptEncrypt0A128Gcm', 'Encrypt0 decrypt, A128GCM'],
];
const durationMs = Number(process.env.BENCH_MS || 200);
const rounds = Number(process.env.BENCH_ROUNDS || 5);
const toHex = bytes => Buffer.from(bytes).toString('hex');

// ---------------------------------------------------------------- child

async function runChild(workloadName, libraryName, fixturesPath) {
  const fixtures = JSON.parse(readFileSync(fixturesPath, 'utf8'));
  const library = await LIBRARIES[libraryName](fixtures);
  if (library === undefined) return { status: 'not installed' };
  const operation = library[workloadName];
  if (operation === undefined) return { status: 'unsupported', version: library.version };

  // Correctness, before timing.
  const { verifySign1 } = await import('../dist/index.js');
  const payload = fixtures.payloadHex;
  if (workloadName.startsWith('sign')) {
    const subtle = globalThis.crypto.subtle;
    const { d: _privateScalar, key_ops: _operations, ...publicJwk } = fixtures.keys.es256;
    const publicKey = await subtle.importKey('jwk', publicJwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    const signed = await operation();
    const verified = await verifySign1(new Uint8Array(signed), publicKey);
    if (toHex(verified.payload) !== payload) return { status: 'failed check: signed payload differs', version: library.version };
  } else {
    const message = Uint8Array.from(Buffer.from(fixtures.messages[workloadName], 'hex'));
    const result = await operation(message);
    if (toHex(result) !== payload) return { status: 'failed check: wrong payload', version: library.version };
    const tampered = message.slice();
    tampered[tampered.length - 1] ^= 1; // the last byte of the signature, tag or ciphertext
    let rejected = false;
    try { const tamperedResult = await operation(tampered); rejected = tamperedResult === false; } catch { rejected = true; }
    if (!rejected) return { status: 'failed check: accepted a tampered message', version: library.version };
  }

  const message = workloadName.startsWith('sign') ? undefined : Uint8Array.from(Buffer.from(fixtures.messages[workloadName], 'hex'));
  const timeRound = async () => {
    let operations = 0;
    const start = performance.now();
    let elapsed = 0;
    while (elapsed < durationMs) {
      for (let batch = 0; batch < 16; batch++) await operation(message);
      operations += 16;
      elapsed = performance.now() - start;
    }
    return (elapsed * 1e6) / operations;
  };
  await timeRound(); // warm-up
  const nanosecondsPerRound = [];
  for (let round = 0; round < rounds; round++) nanosecondsPerRound.push(await timeRound());
  nanosecondsPerRound.sort((first, second) => first - second);
  return { status: 'ok', version: library.version, nanoseconds: nanosecondsPerRound[Math.floor(rounds / 2)] };
}

// ---------------------------------------------------------------- driver

async function makeFixtures() {
  const subtle = globalThis.crypto.subtle;
  const { sign1, mac0, encrypt0, Algorithm } = await import('../dist/index.js');
  const es256 = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const ed25519 = await subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const hmacSecret = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const aesSecret = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const hmac = await subtle.importKey('raw', hmacSecret, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const aes = await subtle.importKey('raw', aesSecret, { name: 'AES-GCM' }, false, ['encrypt']);
  // A CWT-sized claims set (RFC 8392 labels), about 200 bytes.
  const payload = encode(new Map([
    [1, 'https://issuer.example.com'], [2, 'urn:example:subject:5f2c7a19-8e3d-4b6a-9c0f-1d2e3f4a5b6c'],
    [3, 'https://audience.example.org'], [4, 1798761600], [5, 1767225600], [6, 1767225600],
    [7, globalThis.crypto.getRandomValues(new Uint8Array(16))], [-65537, 'scope:read scope:write profile email'],
  ]));
  return {
    keys: {
      es256: await subtle.exportKey('jwk', es256.privateKey),
      ed25519: await subtle.exportKey('jwk', ed25519.privateKey),
      hmacHex: toHex(hmacSecret),
      aesHex: toHex(aesSecret),
    },
    payloadHex: toHex(payload),
    messages: {
      verifySign1Es256: toHex(await sign1({ key: es256.privateKey, algorithm: Algorithm.ES256, payload })),
      verifySign1EdDsa: toHex(await sign1({ key: ed25519.privateKey, algorithm: Algorithm.EdDSA, payload })),
      verifyMac0Hs256: toHex(await mac0({ key: hmac, algorithm: Algorithm.HS256, payload })),
      decryptEncrypt0A128Gcm: toHex(await encrypt0({ key: aes, algorithm: Algorithm.A128GCM, plaintext: payload })),
    },
  };
}

const formatTime = nanoseconds => (nanoseconds >= 1e6 ? `${(nanoseconds / 1e6).toFixed(2)} ms`
  : nanoseconds >= 1e3 ? `${(nanoseconds / 1e3).toFixed(1)} µs` : `${Math.round(nanoseconds)} ns`);

async function runDriver() {
  const directory = mkdtempSync(join(tmpdir(), 'pure-cose-bench-'));
  const fixturesPath = join(directory, 'fixtures.json');
  writeFileSync(fixturesPath, JSON.stringify(await makeFixtures()));
  const libraryNames = Object.keys(LIBRARIES);
  const results = {};
  const versions = {};
  try {
    for (const [workloadName, workloadTitle] of WORKLOADS) {
      results[workloadName] = {};
      for (const libraryName of libraryNames) {
        const output = execFileSync(process.execPath, [fileURLToPath(import.meta.url), workloadName, libraryName, fixturesPath], { encoding: 'utf8' });
        const result = JSON.parse(output.trim().split('\n').at(-1));
        results[workloadName][libraryName] = result;
        if (result.version) versions[libraryName] = result.version;
        process.stderr.write(`${workloadTitle} / ${libraryName}: ${result.status === 'ok' ? formatTime(result.nanoseconds) : result.status}\n`);
      }
    }
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }

  const others = libraryNames.filter(name => name !== 'pure-cose');
  const header = `| Workload | ${libraryNames.map(name => `${name}${versions[name] ? ` ${versions[name]}` : ''}`).join(' | ')} | vs fastest other |`;
  const rule = `| --- | ${libraryNames.map(() => '---:').join(' | ')} | ---: |`;
  const rows = WORKLOADS.map(([workloadName, workloadTitle]) => {
    const row = results[workloadName];
    const cells = libraryNames.map(name => (row[name].status === 'ok' ? formatTime(row[name].nanoseconds)
      : row[name].status === 'unsupported' ? '–' : row[name].status === 'not installed' ? 'n/i' : '✗'));
    const otherTimes = others.map(name => row[name]).filter(result => result.status === 'ok').map(result => result.nanoseconds);
    const ratio = row['pure-cose'].status === 'ok' && otherTimes.length > 0
      ? `${(Math.min(...otherTimes) / row['pure-cose'].nanoseconds).toFixed(2)}×` : '';
    return `| ${workloadTitle} | ${cells.join(' | ')} | ${ratio} |`;
  });
  console.log(`Node ${process.version}, ${process.platform} ${process.arch}, ${new Date().toISOString().slice(0, 10)}; median of ${rounds} × ${durationMs} ms rounds.\n`);
  console.log([header, rule, ...rows].join('\n'));
  console.log('\n– = not supported; ✗ = failed the correctness check (see stderr); n/i = not installed.');
}

if (process.argv.length > 2) {
  const [workloadName, libraryName, fixturesPath] = process.argv.slice(2);
  console.log(JSON.stringify(await runChild(workloadName, libraryName, fixturesPath)));
} else {
  await runDriver();
}
