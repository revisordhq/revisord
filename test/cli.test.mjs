import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const BIN = fileURLToPath(new URL('../bin/revisord.js', import.meta.url));
const page = (head = '') => `<!doctype html><html><head>${head}</head><body>test</body></html>`;

// Each route answers with these headers.
const routes = {
  '/none': {},
  '/weak': {
    'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline' https:",
  },
  '/strict': {
    'Content-Security-Policy':
      "script-src 'nonce-abc123' 'strict-dynamic' https: 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'; report-to revisord",
  },
  '/report-only': {
    'Content-Security-Policy-Report-Only': "default-src 'self'; report-uri /csp",
  },
  // Two policies stack: the second one blocks what the first one allows.
  '/stacked': {
    'Content-Security-Policy': [
      "script-src 'unsafe-inline' https:; base-uri 'self'",
      "script-src 'self'; object-src 'none'",
    ],
  },
};

let server;
let base;

before(async () => {
  server = http.createServer((req, res) => {
    if (req.url === '/meta') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(
        page(
          `<meta http-equiv="Content-Security-Policy" content="default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'">`,
        ),
      );
      return;
    }
    const headers = routes[req.url];
    if (!headers) {
      res.writeHead(404, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(page());
      return;
    }
    res.statusCode = 200;
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    for (const [name, value] of Object.entries(headers)) res.setHeader(name, value);
    res.end(page());
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});

after(() => {
  server.close();
});

function run(...args) {
  return new Promise((resolve) => {
    execFile(
      process.execPath,
      [BIN, ...args],
      { env: { ...process.env, NO_COLOR: '1' } },
      (error, stdout, stderr) => {
        resolve({ code: error ? error.code : 0, stdout, stderr });
      },
    );
  });
}

test('a page without any policy is a high finding', async () => {
  const r = await run('check', `${base}/none`);
  assert.equal(r.code, 1);
  assert.match(r.stdout, /No Content-Security-Policy found/);
});

test("'unsafe-inline' without a nonce or hash is a high finding", async () => {
  const r = await run('check', `${base}/weak`);
  assert.equal(r.code, 1);
  assert.match(r.stdout, /'unsafe-inline' lets any inline script run/);
  assert.match(r.stdout, /https: allows scripts from almost anywhere/);
});

test('a strict policy with fallbacks passes', async () => {
  const r = await run('check', `${base}/strict`);
  assert.equal(r.code, 0);
  assert.match(r.stdout, /0 high · 0 medium/);
});

test('a Report-Only policy is flagged as not blocking', async () => {
  const r = await run('check', `${base}/report-only`);
  assert.equal(r.code, 0);
  assert.match(r.stdout, /Only Content-Security-Policy-Report-Only is set/);
});

test('stacked policies are judged together', async () => {
  const r = await run('check', `${base}/stacked`);
  assert.equal(r.code, 0);
  assert.doesNotMatch(r.stdout, /HIGH/);
});

test('a policy in a meta tag is read', async () => {
  const r = await run('check', `${base}/meta`);
  assert.equal(r.code, 0);
  assert.match(r.stdout, /<meta> tag/);
});

test('--json prints machine-readable output', async () => {
  const r = await run('check', `${base}/weak`, '--json');
  assert.equal(r.code, 1);
  const data = JSON.parse(r.stdout);
  assert.equal(data.tool, 'revisord');
  assert.ok(data.findings.some((f) => f.severity === 'high'));
});

test('an unknown option is a usage error', async () => {
  const r = await run('check', 'example.com', '--nope');
  assert.equal(r.code, 2);
});

test('a missing URL is a usage error', async () => {
  const r = await run();
  assert.equal(r.code, 2);
});

test('a site that cannot be fetched exits with 2', async () => {
  const r = await run('check', 'http://127.0.0.1:1/');
  assert.equal(r.code, 2);
  assert.match(r.stderr, /could not fetch/);
});

test('--version prints the version', async () => {
  const r = await run('--version');
  assert.equal(r.code, 0);
  assert.match(r.stdout, /^\d+\.\d+\.\d+/);
});
