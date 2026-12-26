# Changelog

## 0.1.0

Initial release.

- Probe mode: fetch a target with HEAD (GET fallback on 400/405/501 or transport
  failure) and run eight XS-Leak surface checks with header evidence, technique
  references and per-severity verdicts; exit 1 on any HIGH finding.
- Techniques mode: print the eight-entry XS-Leak technique registry with severities,
  required headers, descriptions and references (JSON available).
- Headers mode: offline audit of a saved header block via `-f`, with network-only
  checks reported as skipped.
- Checks: framing, cache-probe, referrer-leak, cors-reflect (sentinel origin
  `https://xsleak.invalid`), cookies-samesite, cookies-secure-http, coop-missing and
  error-page-oracle (16 byte not-found length delta heuristic).
- Flags: `--checks`, `-t`, `-f`, `--json`, `-o`, `-q`, `-nc`, `-version`.
- Local `node:http` fixture servers (naked, hardened, cors-reflect, clean) drive the
  53 node:test tests; esbuild typecheck over `bin` and `lib`.
