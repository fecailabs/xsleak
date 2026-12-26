# xsleak

XS-Leak surface auditor. xsleak maps response headers, cookie flags and error-page
behaviour to the exploitable cross-site leak techniques they enable, so penetration
testers can enumerate leak surface during authorised web assessments.

It runs eight evidence-based checks - framing, cache probing, referrer leakage,
credentialled CORS reflection, SameSite and Secure cookie gaps, opener-policy
absence and error-page oracles - and reports each finding with the raw header
evidence and the XS-Leak technique it feeds.

## Install

```bash
git clone https://github.com/fecailabs/xsleak && cd xsleak
npx -y tsx bin/xsleak.ts -h
```

Node 22+ (Node's native `fetch` is used; no dependencies beyond the `tsx` runner).

## Usage

Probe a live target (HEAD request with GET fallback; exits 1 on any HIGH finding):

```bash
npx -y tsx bin/xsleak.ts probe https://target.example/account
npx -y tsx bin/xsleak.ts probe https://target.example/account --checks framing,cors-reflect --json
npx -y tsx bin/xsleak.ts probe https://target.example/account -t 5 -q
```

List the technique registry:

```bash
npx -y tsx bin/xsleak.ts techniques
npx -y tsx bin/xsleak.ts techniques --json
```

Audit a saved header block offline (optional `HTTP/1.1 200 OK` status line plus
`Name: value` lines; network-only checks are reported as skipped):

```bash
npx -y tsx bin/xsleak.ts headers -f saved-headers.txt
```

Example session against an unprotected page:

```
$ xsleak probe http://127.0.0.1:8080/
xsleak 0.1.0 probe report
target: http://127.0.0.1:8080/
request: HEAD -> 200 OK
checks: 8 evaluated, 7 finding(s)

[medium] cookies-samesite - Set-Cookie without SameSite: sid, prefs
    cookies that attach to cross-site requests sustain CSRF and session-state XS-Leaks such as cross-site search oracles
    evidence: set-cookie: sid=a1b2c3; Path=/
    evidence: set-cookie: prefs=dark; Path=/
    technique: cookies-samesite - Missing SameSite cookie isolation (medium)
...
verdict: no HIGH findings - 4 medium, 2 low, 1 info
```

## Checks

| Check | Fires when | Severity | Technique surface |
| --- | --- | --- | --- |
| `framing` | no `X-Frame-Options` and no CSP `frame-ancestors` restriction | medium | framing-based leaks (timing, rendering state) |
| `cache-probe` | 200 response without any `Cache-Control` | low | cache-state probing |
| `referrer-leak` | `Referrer-Policy` missing, weak or unrecognized | medium | full-URL referrer leakage |
| `cors-reflect` | ACAO reflects the request Origin (or a static origin) with `Allow-Credentials: true` | high | credentialled cross-origin reads |
| `cookies-samesite` | `Set-Cookie` without `SameSite` | medium | CSRF and session-state oracles |
| `cookies-secure-http` | cookies delivered over http without an effective Secure guarantee | low | cleartext capture and flag stripping |
| `coop-missing` | no recognised `Cross-Origin-Opener-Policy` | medium | window-name and opener-reference leaks |
| `error-page-oracle` | not-found body length varies by 16+ bytes across two random missing paths | info | error-page oracles |

For CORS reflection the probe sends the sentinel `Origin: https://xsleak.invalid`
and flags exact echoes with credentials. The error-page oracle fetches two random
missing paths with different token lengths and compares body sizes.

## Flags

| Flag | Meaning |
| --- | --- |
| `--checks <csv>` | Run only the listed check ids (default: all). |
| `-t <seconds>` | Per-request timeout for probe mode (default 10). |
| `-f <file>` | Saved header block for `headers` mode. |
| `--json` | Machine readable JSON report (ignores `-q`). |
| `-o <file>` | Write the report to a file instead of stdout. |
| `-q` | Quiet: only the final verdict line. |
| `-nc` | Disable colored output. |
| `-version` | Print the version. |

Exit codes: `0` clean or only lower severity findings, `1` at least one HIGH
finding or a runtime failure, `2` usage error.

## JSON

`--json` emits a single document with `mode`, `target`, `status`, the ordered
`findings` (each with `check`, `severity`, `title`, `detail`, `evidence` and a
linked technique), a `summary` count per severity, `evaluatedChecks`,
`skipped` checks with reasons, and the `exitCode`.

## Development

```bash
npx -y esbuild bin/*.ts lib/*.ts --outdir=/tmp/typecheck
npx -y tsx --test test/*.test.ts
```

Layout: `bin/xsleak.ts` (CLI), `lib/fetcher.ts` (native fetch probe layer),
`lib/headers.ts` (header block parser), `lib/cookies.ts` (Set-Cookie parser),
`lib/techniques.ts` (technique registry), `lib/verdict.ts` (check engine),
`lib/report.ts` (report and JSON rendering). Tests spin up local `node:http`
fixture servers (naked, hardened, cors-reflect, clean) and stay on loopback.

## Scope

xsleak is for authorised security testing and research. Only use it against systems
you own or are explicitly permitted to assess.

## License

MIT, see [LICENSE](LICENSE).
