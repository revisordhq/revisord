#!/usr/bin/env node
// revisord: check a website's Content Security Policy from the command line.
// https://revisord.com

import { readFileSync } from 'node:fs';

const VERSION = JSON.parse(
  readFileSync(new URL('../package.json', import.meta.url), 'utf8'),
).version;

const useColor = Boolean(process.stdout.isTTY) && !('NO_COLOR' in process.env);
const paint = (code) => (text) => (useColor ? `\x1b[${code}m${text}\x1b[0m` : text);
const c = {
  bold: paint('1'),
  dim: paint('2'),
  red: paint('31'),
  green: paint('32'),
  yellow: paint('33'),
};

const HELP = `revisord ${VERSION} · Content Security Policy checker

Usage
  revisord check <url> [--json]
  revisord <url> [--json]

Options
  --json          print machine-readable JSON
  -h, --help      show this help
  -v, --version   show the version

Exit codes
  0  no high-severity findings
  1  high-severity findings, or no policy at all
  2  usage error, or the site could not be fetched

https://revisord.com`;

const KNOWN_FLAGS = new Set(['--json', '-h', '--help', '-v', '--version']);

function usageError(message) {
  console.error(`revisord: ${message}\n\n${HELP}`);
  process.exit(2);
}

function normalizeUrl(input) {
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(input) ? input : `https://${input}`;
  let url;
  try {
    url = new URL(withScheme);
  } catch {
    throw new Error(`not a valid URL: ${input}`);
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new Error('only http:// and https:// URLs are supported');
  }
  return url.toString();
}

async function load(url) {
  const res = await fetch(url, {
    redirect: 'follow',
    headers: {
      'user-agent': `revisord/${VERSION} (+https://revisord.com)`,
      accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.8',
    },
    signal: AbortSignal.timeout(15000),
  });
  let html = '';
  const type = res.headers.get('content-type') || '';
  if (type.includes('html')) {
    html = (await res.text()).slice(0, 1_000_000);
  } else if (res.body) {
    await res.body.cancel();
  }
  return { res, html };
}

// A header can carry several policies separated by commas; each one applies.
function splitPolicyList(value) {
  if (!value) return [];
  return value.split(',').map((p) => p.trim()).filter(Boolean);
}

function parsePolicy(text) {
  const directives = new Map();
  const duplicates = [];
  for (const part of text.split(';')) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (tokens.length === 0) continue;
    const name = tokens[0].toLowerCase();
    if (directives.has(name)) {
      duplicates.push(name);
      continue;
    }
    directives.set(name, tokens.slice(1));
  }
  return { directives, duplicates };
}

function decodeEntities(text) {
  return text
    .replace(/&quot;/g, '"')
    .replace(/&#0*39;|&apos;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&');
}

// <meta http-equiv="Content-Security-Policy" content="...">. Browsers ignore Report-Only in <meta>.
function metaPolicies(html) {
  const found = [];
  for (const tag of html.match(/<meta\b[^>]*>/gi) || []) {
    if (!/http-equiv\s*=\s*["']?content-security-policy["'\s/>]/i.test(tag)) continue;
    const m = tag.match(/\bcontent\s*=\s*(?:"([^"]*)"|'([^']*)')/i);
    if (m) found.push(decodeEntities(m[1] ?? m[2]).trim());
  }
  return found.filter(Boolean);
}

function collectPolicies(res, html) {
  const policies = [];
  for (const text of splitPolicyList(res.headers.get('content-security-policy'))) {
    policies.push({ source: 'header', mode: 'enforce', text, ...parsePolicy(text) });
  }
  for (const text of splitPolicyList(res.headers.get('content-security-policy-report-only'))) {
    policies.push({ source: 'header', mode: 'report-only', text, ...parsePolicy(text) });
  }
  for (const text of metaPolicies(html)) {
    policies.push({ source: 'meta', mode: 'enforce', text, ...parsePolicy(text) });
  }
  return policies;
}

const lower = (values) => values.map((v) => v.toLowerCase());
const BROAD_SOURCES = ['*', 'http:', 'https:', 'data:'];

function listJoin(items) {
  if (items.length < 2) return items.join('');
  return `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`;
}

function isNone(values) {
  return Array.isArray(values) && values.length === 1 && values[0].toLowerCase() === "'none'";
}

// What a single policy does to scripts.
function scriptView(policy) {
  const d = policy.directives;
  const name = d.has('script-src') ? 'script-src' : d.has('default-src') ? 'default-src' : null;
  if (!name) return null;
  const s = lower(d.get(name));
  const nonceOrHash = s.some((t) => t.startsWith("'nonce-") || /^'sha(256|384|512)-/.test(t));
  const strictDynamic = s.includes("'strict-dynamic'");
  const broad = s.filter((t) => BROAD_SOURCES.includes(t));
  return {
    name,
    unsafeInline: s.includes("'unsafe-inline'"),
    inlineAllowed: s.includes("'unsafe-inline'") && !nonceOrHash,
    evalAllowed: s.includes("'unsafe-eval'"),
    broad,
    broadIgnored: broad.length > 0 && strictDynamic && nonceOrHash,
  };
}

// Several policies stack: a resource has to pass every one of them,
// so a weakness only counts when no policy closes it.
function analyze(policies, headers) {
  const findings = [];
  const add = (severity, message, policy) =>
    findings.push(policy ? { severity, message, policy } : { severity, message });

  if (policies.length === 0) {
    add('high', 'No Content-Security-Policy found: no header and no <meta> tag.');
    return findings;
  }
  const enforced = policies.filter((p) => p.mode === 'enforce');
  if (enforced.length === 0) {
    add('medium', 'Only Content-Security-Policy-Report-Only is set: violations are reported, but nothing is blocked.');
  }
  const set = enforced.length ? enforced : policies;

  const views = set.map(scriptView).filter(Boolean);
  if (views.length === 0) {
    add('high', 'Neither script-src nor default-src is set, so scripts are not restricted.');
  } else {
    const first = views[0];
    if (views.every((v) => v.inlineAllowed)) {
      add('high', `${first.name}: 'unsafe-inline' lets any inline script run, so the policy does not stop most XSS.`);
    } else if (views.some((v) => v.unsafeInline && !v.inlineAllowed)) {
      add('info', `${first.name}: 'unsafe-inline' is ignored by modern browsers because a nonce or hash is present (it only helps old browsers).`);
    }
    if (views.every((v) => v.evalAllowed)) {
      add('medium', `${first.name}: 'unsafe-eval' allows eval() and new Function().`);
    }
    if (views.every((v) => v.broad.length > 0 && !v.broadIgnored)) {
      add('high', `${first.name}: ${first.broad.join(' ')} allows scripts from almost anywhere.`);
    } else {
      const ignored = views.find((v) => v.broadIgnored);
      if (ignored) {
        add('info', `${ignored.name}: ${ignored.broad.join(' ')} is ignored by browsers that support 'strict-dynamic' (it only helps old browsers).`);
      }
    }
  }

  if (!set.some((p) => isNone(p.directives.get('object-src') ?? p.directives.get('default-src')))) {
    add('medium', "object-src is not 'none', so <object> and <embed> can still load content.");
  }
  if (!set.some((p) => p.directives.has('base-uri'))) {
    add('medium', "base-uri is not set, so an injected <base> tag can redirect relative script URLs. Use base-uri 'none' or 'self'.");
  }
  const fromHeaders = set.filter((p) => p.source === 'header');
  if (!fromHeaders.some((p) => p.directives.has('frame-ancestors')) && !headers.get('x-frame-options')) {
    add('info', 'frame-ancestors is not set (and there is no X-Frame-Options), so other sites can frame this page.');
  }
  if (!fromHeaders.some((p) => p.directives.has('report-uri') || p.directives.has('report-to'))) {
    add('info', 'There is no report-uri or report-to, so violations are not reported anywhere.');
  }

  set.forEach((p, i) => {
    const label = set.length > 1 ? `${p.mode} #${i + 1}` : null;
    if (p.source === 'meta') {
      const ignored = ['frame-ancestors', 'report-uri', 'sandbox'].filter((n) => p.directives.has(n));
      const note = ignored.length ? ` Browsers ignore ${listJoin(ignored)} there.` : '';
      add('info', `The policy is set in a <meta> tag.${note} An HTTP header is more reliable.`, label);
    }
    for (const name of new Set(p.duplicates)) {
      add('info', `${name} appears more than once; browsers use only the first one.`, label);
    }
  });

  const order = { high: 0, medium: 1, info: 2 };
  return findings.sort((a, b) => order[a.severity] - order[b.severity]);
}

function printHuman(result) {
  const { finalUrl, status, policies, findings } = result;
  console.log(`${c.bold('revisord')} ${VERSION} · ${finalUrl} ${c.dim(`(HTTP ${status})`)}\n`);

  if (policies.length === 0) {
    console.log(`${c.red('●')} ${c.bold('no policy')}\n`);
  }
  for (const p of policies) {
    const dot = p.mode === 'enforce' ? c.green('●') : c.yellow('○');
    const title =
      p.source === 'meta'
        ? '<meta http-equiv="Content-Security-Policy">'
        : p.mode === 'enforce'
          ? 'Content-Security-Policy'
          : 'Content-Security-Policy-Report-Only';
    console.log(`${dot} ${c.bold(p.mode)}  ${c.dim(title)}`);
    for (const [name, values] of Object.entries(p.directives)) {
      console.log(`  ${name}${values.length ? ` ${values.join(' ')}` : ''}`);
    }
    console.log('');
  }

  if (findings.length) {
    console.log(c.bold('Findings'));
    for (const f of findings) {
      const tag =
        f.severity === 'high' ? c.red('HIGH  ') : f.severity === 'medium' ? c.yellow('MEDIUM') : c.dim('INFO  ');
      console.log(`  ${tag}  ${f.message}${f.policy ? c.dim(` [${f.policy}]`) : ''}`);
    }
    console.log('');
  } else {
    console.log(`${c.green('●')} No findings.\n`);
  }

  const count = (s) => findings.filter((f) => f.severity === s).length;
  console.log(c.dim(`${count('high')} high · ${count('medium')} medium · ${count('info')} info`));
  console.log(c.dim('Watch violations and keep every version of your policy: https://revisord.com'));
}

async function main() {
  const args = process.argv.slice(2);
  const flags = args.filter((a) => a.startsWith('-'));
  const positional = args.filter((a) => !a.startsWith('-'));

  const unknown = flags.filter((f) => !KNOWN_FLAGS.has(f));
  if (unknown.length) usageError(`unknown option ${unknown[0]}`);
  if (flags.includes('-v') || flags.includes('--version')) {
    console.log(VERSION);
    return;
  }
  if (flags.includes('-h') || flags.includes('--help')) {
    console.log(HELP);
    return;
  }

  const rest = positional[0] === 'check' ? positional.slice(1) : positional;
  if (rest.length === 0) usageError('give a URL to check, e.g. revisord check example.com');
  if (rest.length > 1) usageError('check one URL at a time');

  const url = normalizeUrl(rest[0]);
  let loaded;
  try {
    loaded = await load(url);
  } catch (err) {
    const reason = err?.cause?.code || err?.cause?.message || err?.message || String(err);
    throw new Error(`could not fetch ${url}: ${reason}`);
  }
  const { res, html } = loaded;
  const policies = collectPolicies(res, html);
  const findings = analyze(policies, res.headers);

  const result = {
    tool: 'revisord',
    version: VERSION,
    url,
    finalUrl: res.url || url,
    status: res.status,
    policies: policies.map((p) => ({
      source: p.source,
      mode: p.mode,
      directives: Object.fromEntries(p.directives),
    })),
    findings,
  };

  if (flags.includes('--json')) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    printHuman(result);
  }
  process.exitCode = findings.some((f) => f.severity === 'high') ? 1 : 0;
}

main().catch((err) => {
  console.error(`revisord: ${err.message}`);
  process.exitCode = 2;
});
