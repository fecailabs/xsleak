import assert from "node:assert/strict";
import test from "node:test";
import { HeaderBlock } from "../lib/headers.ts";
import { parseAllSetCookie } from "../lib/cookies.ts";
import { ORIGIN_SENTINEL } from "../lib/fetcher.ts";
import {
  checkDescription,
  listCheckIds,
  runChecks,
  sortFindings,
  summarizeFindings,
  verdictExitCode,
  type CheckContext,
  type Finding,
  type ProbeSnapshot
} from "../lib/verdict.ts";

function snapshot(headerLines: string[], options: Partial<ProbeSnapshot> = {}): ProbeSnapshot {
  return {
    url: "http://127.0.0.1:1/app",
    finalUrl: "http://127.0.0.1:1/app",
    status: 200,
    statusText: "OK",
    method: "GET",
    headers: HeaderBlock.parse(headerLines.join("\n") + "\n"),
    cookies: parseAllSetCookie(headerLines.filter((line) => line.toLowerCase().startsWith("set-cookie:")).map((line) => line.slice("set-cookie:".length).trim())),
    scheme: "http",
    ...options
  };
}

function offlineContext(headerLines: string[], options: Partial<ProbeSnapshot> = {}): CheckContext {
  return { target: snapshot(headerLines, options), net: null, offline: true };
}

function ids(findings: Finding[]): string[] {
  return findings.map((item) => item.check);
}

test("every documented check id is registered with a description", () => {
  assert.deepEqual(listCheckIds(), [
    "framing",
    "cache-probe",
    "referrer-leak",
    "cors-reflect",
    "cookies-samesite",
    "cookies-secure-http",
    "coop-missing",
    "error-page-oracle"
  ]);
  for (const id of listCheckIds()) {
    assert.ok(checkDescription(id).length > 20, `description for ${id}`);
  }
  assert.throws(() => checkDescription("nonsense"), /unknown check "nonsense"/);
});

test("a naked header block trips framing, cache-probe, referrer-leak, cookie and coop checks", async () => {
  const run = await runChecks(
    offlineContext(["Content-Type: text/html", "Set-Cookie: sid=abc; Path=/", "Set-Cookie: prefs=dark; Path=/"]),
    listCheckIds()
  );
  assert.deepEqual(run.skipped.map((entry) => entry.id), ["error-page-oracle"]);
  assert.deepEqual(ids(run.findings), [
    "cookies-samesite",
    "coop-missing",
    "framing",
    "referrer-leak",
    "cache-probe",
    "cookies-secure-http"
  ]);
  assert.deepEqual(summarizeFindings(run.findings), { high: 0, medium: 4, low: 2, info: 0 });
  assert.equal(verdictExitCode(run.findings), 0);
  const framing = run.findings.find((item) => item.check === "framing");
  assert.ok(framing !== undefined);
  assert.ok(framing.evidence.includes("x-frame-options: <absent>"));
  assert.ok(framing.evidence.includes("content-security-policy: <absent>"));
});

test("hardened headers silence every header-only check", async () => {
  const run = await runChecks(
    offlineContext([
      "X-Frame-Options: DENY",
      "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'",
      "Referrer-Policy: strict-origin-when-cross-origin",
      "Cross-Origin-Opener-Policy: same-origin",
      "Cache-Control: no-store",
      "Set-Cookie: sid=z; Path=/; SameSite=Lax; Secure"
    ]),
    listCheckIds()
  );
  assert.deepEqual(ids(run.findings), ["cookies-secure-http"]);
  assert.equal(run.findings[0].severity, "low");
  assert.match(run.findings[0].title, /Secure attribute not honoured over http/);
  assert.equal(verdictExitCode(run.findings), 0);
});

test("framing defences short-circuit individually and ALLOW-FROM stays unsafe", async () => {
  const deny = await runChecks(offlineContext(["X-Frame-Options: deny"]), ["framing"]);
  assert.deepEqual(deny.findings, []);
  const ancestors = await runChecks(offlineContext(["Content-Security-Policy: frame-ancestors 'self'"]), ["framing"]);
  assert.deepEqual(ancestors.findings, []);
  const star = await runChecks(offlineContext(["Content-Security-Policy: frame-ancestors *"]), ["framing"]);
  assert.deepEqual(ids(star.findings), ["framing"]);
  const allowFrom = await runChecks(offlineContext(["X-Frame-Options: ALLOW-FROM https://partner.example"]), ["framing"]);
  assert.deepEqual(ids(allowFrom.findings), ["framing"]);
});

test("referrer-leak accepts only origin-granular policies", async () => {
  for (const policy of ["no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin", "origin", "origin-when-cross-origin"]) {
    const run = await runChecks(offlineContext([`Referrer-Policy: ${policy}`]), ["referrer-leak"]);
    assert.deepEqual(run.findings, [], policy);
  }
  for (const policy of ["unsafe-url", "no-referrer-when-downgrade", "nonsense, unsafe-url", "totally-unknown"]) {
    const run = await runChecks(offlineContext([`Referrer-Policy: ${policy}`]), ["referrer-leak"]);
    assert.equal(run.findings.length, 1, policy);
    assert.equal(run.findings[0].severity, "medium");
  }
  const lastKnownWins = await runChecks(offlineContext(["Referrer-Policy: origin-when-cross-origin, nonsense"]), ["referrer-leak"]);
  assert.deepEqual(lastKnownWins.findings, []);
});

test("cache-probe only fires on status 200 without Cache-Control", async () => {
  const fire = await runChecks(offlineContext(["Content-Type: text/plain"]), ["cache-probe"]);
  assert.deepEqual(ids(fire.findings), ["cache-probe"]);
  const present = await runChecks(offlineContext(["Cache-Control: public, max-age=60"]), ["cache-probe"]);
  assert.deepEqual(present.findings, []);
  const notFound = await runChecks(offlineContext(["Content-Type: text/plain"], { status: 404 }), ["cache-probe"]);
  assert.deepEqual(notFound.findings, []);
  const assumed = fire.findings[0];
  assert.ok(assumed.evidence[0].includes("assumed"));
});

test("cors-reflect fires high on static allow-list and on the sentinel origin echo", async () => {
  const offline = await runChecks(
    offlineContext(["Access-Control-Allow-Origin: https://partner.example", "Access-Control-Allow-Credentials: true"]),
    ["cors-reflect"]
  );
  assert.deepEqual(ids(offline.findings), ["cors-reflect"]);
  assert.equal(offline.findings[0].severity, "high");
  const wildcard = await runChecks(
    offlineContext(["Access-Control-Allow-Origin: *", "Access-Control-Allow-Credentials: true"]),
    ["cors-reflect"]
  );
  assert.deepEqual(wildcard.findings, []);
  const echo: CheckContext = {
    target: snapshot(["Content-Type: text/plain"]),
    net: {
      fetchWithOrigin: async () => ({ status: 200, allowOrigin: ORIGIN_SENTINEL, allowCredentials: "true" }),
      fetchMissingPath: async () => ({ path: "/x", status: 404, bodyLength: 5 })
    },
    offline: false
  };
  const reflected = await runChecks(echo, ["cors-reflect"]);
  assert.deepEqual(ids(reflected.findings), ["cors-reflect"]);
  assert.ok(reflected.findings[0].title.includes("reflects"));
  assert.ok(reflected.findings[0].evidence.includes(`sentinel request origin: ${ORIGIN_SENTINEL}`));
});

test("cookies-secure-http separates missing and ineffective Secure cookies", async () => {
  const missing = await runChecks(offlineContext(["Set-Cookie: a=1; SameSite=Lax"]), ["cookies-secure-http"]);
  assert.equal(missing.findings.length, 1);
  assert.match(missing.findings[0].title, /without Secure/);
  assert.ok(missing.findings[0].evidence.includes("transport: assumed http (offline header audit)"));
  const both = await runChecks(
    offlineContext(["Set-Cookie: a=1", "Set-Cookie: b=2; Secure"]),
    ["cookies-secure-http"]
  );
  assert.equal(both.findings.length, 2);
  const httpsTarget = await runChecks(
    offlineContext(["Set-Cookie: a=1"], { scheme: "https" }),
    ["cookies-secure-http"]
  );
  assert.deepEqual(httpsTarget.findings, []);
  const noCookies = await runChecks(offlineContext(["Content-Type: text/plain"]), ["cookies-secure-http"]);
  assert.deepEqual(noCookies.findings, []);
});

test("coop-missing fires on absence and unrecognized values", async () => {
  const absent = await runChecks(offlineContext(["Content-Type: text/html"]), ["coop-missing"]);
  assert.deepEqual(ids(absent.findings), ["coop-missing"]);
  for (const value of ["same-origin", "SAME-ORIGIN-ALLOW-POPUPS", "restrict-properties"]) {
    const safe = await runChecks(offlineContext([`Cross-Origin-Opener-Policy: ${value}`]), ["coop-missing"]);
    assert.deepEqual(safe.findings, [], value);
  }
  const weak = await runChecks(offlineContext(["Cross-Origin-Opener-Policy: unsafe-none"]), ["coop-missing"]);
  assert.deepEqual(ids(weak.findings), ["coop-missing"]);
});

test("runChecks reports network-dependent checks as skipped offline and error-tolerant online", async () => {
  const offline = await runChecks(offlineContext([]), ["error-page-oracle", "framing"]);
  assert.deepEqual(offline.skipped, [{ id: "error-page-oracle", reason: "offline header audit: this check needs live requests" }]);
  assert.deepEqual(offline.evaluated, ["framing"]);
  const failingNet: CheckContext = {
    target: snapshot([]),
    net: {
      fetchWithOrigin: async () => {
        throw new Error("connection reset");
      },
      fetchMissingPath: async () => {
        throw new Error("connection reset");
      }
    },
    offline: false
  };
  const failed = await runChecks(failingNet, ["cors-reflect", "error-page-oracle"]);
  assert.deepEqual(failed.findings, []);
  assert.deepEqual(failed.skipped.map((entry) => entry.id), ["cors-reflect", "error-page-oracle"]);
  assert.match(failed.skipped[0].reason, /check failed: connection reset/);
});

test("error-page-oracle keys off a 16 byte delta between missing-path bodies", async () => {
  const makeNet = (lengths: [number, number], status = 404): CheckContext => {
    let call = 0;
    return {
      target: snapshot([]),
      net: {
        fetchWithOrigin: async () => ({ status: 200, allowOrigin: null, allowCredentials: null }),
        fetchMissingPath: async () => {
          const [short, long] = lengths;
          const length = call++ === 0 ? short : long;
          return { path: `/xsleak-missing-${call}`, status, bodyLength: length };
        }
      },
      offline: false
    };
  };
  const fires = await runChecks(makeNet([100, 132]), ["error-page-oracle"]);
  assert.deepEqual(ids(fires.findings), ["error-page-oracle"]);
  assert.equal(fires.findings[0].severity, "info");
  assert.ok(fires.findings[0].evidence.includes("length delta: 32 bytes (threshold 16)"));
  const quiet = await runChecks(makeNet([100, 110]), ["error-page-oracle"]);
  assert.deepEqual(quiet.findings, []);
  const redirect = await runChecks(makeNet([100, 200], 302), ["error-page-oracle"]);
  assert.deepEqual(redirect.findings, []);
});

test("sortFindings orders by severity rank then check id and exit code keys on high", async () => {
  const sorted = sortFindings([
    { check: "framing", severity: "medium", title: "t", detail: "d", evidence: [] },
    { check: "cors-reflect", severity: "high", title: "t", detail: "d", evidence: [] },
    { check: "cache-probe", severity: "low", title: "t", detail: "d", evidence: [] },
    { check: "coop-missing", severity: "medium", title: "t", detail: "d", evidence: [] },
    { check: "error-page-oracle", severity: "info", title: "t", detail: "d", evidence: [] }
  ]);
  assert.deepEqual(ids(sorted), ["cors-reflect", "coop-missing", "framing", "cache-probe", "error-page-oracle"]);
  assert.equal(verdictExitCode(sorted), 1);
  assert.equal(verdictExitCode([]), 0);
});
