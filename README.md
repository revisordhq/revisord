# revisord

Check a website's Content Security Policy from the command line.

```sh
npx revisord check example.com
```

`revisord` fetches the page, reads the `Content-Security-Policy` and `Content-Security-Policy-Report-Only` headers and any `<meta http-equiv="Content-Security-Policy">` tag, prints every directive and flags common problems:

- `'unsafe-inline'` or `'unsafe-eval'` in `script-src`
- scripts allowed from `*`, `http:`, `https:` or `data:`
- `object-src` that is not `'none'`, and a missing `base-uri` or `frame-ancestors`
- no `report-uri` or `report-to`, so violations go nowhere
- Report-Only policies that do not block anything yet

It knows that `'unsafe-inline'` is ignored when a nonce or hash is present, and that host allowlists are ignored with `'strict-dynamic'`, so strict policies with fallbacks for old browsers are not reported as problems.

## Options

- `--json` prints machine-readable output
- `-h`, `--help` shows help
- `-v`, `--version` shows the version

## Exit codes

- `0` no high-severity findings
- `1` high-severity findings, or no policy at all
- `2` usage error, or the site could not be fetched

That makes it easy to use in CI:

```sh
npx revisord check https://staging.example.com
```

Requires Node.js 18 or newer. No dependencies.

## Security

Found a vulnerability? Please report it privately, as described in [SECURITY.md](https://github.com/revisordhq/revisord/blob/main/SECURITY.md), not in a public issue.

---

Made by [Revisord](https://revisord.com): CSP violation reports, header history and alerts for teams that can't afford a broken checkout.
