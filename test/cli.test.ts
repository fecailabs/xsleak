import assert from "node:assert/strict";
import test from "node:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runCli } from "../bin/xsleak.ts";
import { MALFORMED_HEADERS_TEXT, SAVED_HEADERS_TEXT, startFixture, stopFixture, type Fixture } from "./helpers.ts";
import { listCheckIds } from "../lib/verdict.ts";
import { listTechniques } from "../lib/techniques.ts";

interface Decoded {
  tool: string;
  version: string;
  mode: string;
  target: string;
  method?: string;
  status?: number;
  evaluatedChecks: string[];
  skipped: { id: string; reason: string }[];
  findings: { check: string; severity: string; title: string; detail: string; evidence: string[] }[];
  summary: Record<string, number>;
  exitCode: number;
  headers?: { name: string; value: string }[];
}

function sandbox(text: string): { path: string; cleanup(): void } {
  const dir = mkdtempSync(join(tmpdir(), "xsleak-cli-"));
  const path = join(dir, "headers.txt");
  writeFileSync(path, text);
  return { path, cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}

test("probe of the naked fixture reports all seven applicable findings and exits 0", async () => {
  const fixture = await startFixture("naked");
  try {
    const run = await runCli(["probe", fixture.url, "--json"]);
    assert.equal(run.code, 0);
    const decoded = JSON.parse(run.stdout) as Decoded;
    assert.equal(decoded.tool, "xsleak");
    assert.equal(decoded.version, "0.1.0");
    assert.equal(decoded.mode, "probe");
    assert.equal(decoded.method, "HEAD");
    assert.equal(decoded.status, 200);
    assert.equal(decoded.skipped.length, 0);
    assert.deepEqual(decoded.evaluatedChecks, listCheckIds());
    assert.deepEqual(decoded.findings.map((finding) => finding.check), [
      "cookies-samesite",
      "coop-missing",
      "framing",
      "referrer-leak",
      "cache-probe",
      "cookies-secure-http",
      "error-page-oracle"
    ]);
    assert.deepEqual(decoded.summary, { high: 0, medium: 4, low: 2, info: 1 });
    assert.equal(decoded.exitCode, 0);
    for (const finding of decoded.findings) {
      assert.ok(finding.evidence.length > 0, `evidence for ${finding.check}`);
      assert.ok(finding.detail.length > 20, `detail for ${finding.check}`);
    }
    const oracle = decoded.findings.find((finding) => finding.check === "error-page-oracle");
    assert.ok(oracle !== undefined);
    assert.match(oracle.evidence[2] ?? "", /length delta: \d+ bytes/);
  } finally {
    await stopFixture(fixture);
  }
});

test("probe human output carries evidence and technique references", async () => {
  const fixture = await startFixture("naked");
  try {
    const run = await runCli(["probe", fixture.url]);
    assert.equal(run.code, 0);
    assert.ok(!run.stdout.includes("\x1b["), "no ANSI escapes without a TTY");
    assert.match(run.stdout, /xsleak 0\.1\.0 probe report/);
    assert.match(run.stdout, /request: HEAD -> 200/);
    assert.match(run.stdout, /\[medium\] framing - response can be framed by attacker pages/);
    assert.match(run.stdout, /technique: framing - Framing attacks on embeddable pages \(medium\)/);
    assert.match(run.stdout, /evidence: x-frame-options: <absent>/);
    assert.match(run.stdout, /verdict: no HIGH findings - 4 medium, 2 low, 1 info/);
  } finally {
    await stopFixture(fixture);
  }
});

test("probe of the hardened fixture collapses to the single LOW Secure finding", async () => {
  const fixture = await startFixture("hardened");
  try {
    const run = await runCli(["probe", fixture.url, "--json"]);
    assert.equal(run.code, 0);
    const decoded = JSON.parse(run.stdout) as Decoded;
    assert.equal(decoded.findings.length, 1);
    assert.equal(decoded.findings[0].check, "cookies-secure-http");
    assert.equal(decoded.findings[0].severity, "low");
    assert.match(decoded.findings[0].title, /Secure attribute not honoured over http/);
    assert.ok(decoded.findings[0].evidence.includes("set-cookie: sid=h4rd3n3d; Path=/; HttpOnly; SameSite=Lax; Secure"));
    assert.deepEqual(decoded.summary, { high: 0, medium: 0, low: 1, info: 0 });
  } finally {
    await stopFixture(fixture);
  }
});

test("probe of the fully hardened fixture without cookies is clean and exits 0", async () => {
  const fixture = await startFixture("clean");
  try {
    const run = await runCli(["probe", fixture.url]);
    assert.equal(run.code, 0);
    assert.match(run.stdout, /verdict: clean - no XS-Leak surface findings/);
    const json = await runCli(["probe", fixture.url, "--json"]);
    const decoded = JSON.parse(json.stdout) as Decoded;
    assert.deepEqual(decoded.findings, []);
  } finally {
    await stopFixture(fixture);
  }
});

test("probe of the cors reflection fixture reports HIGH and exits 1", async () => {
  const fixture = await startFixture("cors");
  try {
    const run = await runCli(["probe", fixture.url, "--json"]);
    assert.equal(run.code, 1);
    const decoded = JSON.parse(run.stdout) as Decoded;
    assert.equal(decoded.findings[0].check, "cors-reflect");
    assert.equal(decoded.findings[0].severity, "high");
    assert.match(decoded.findings[0].title, /reflects the request Origin/);
    assert.ok(decoded.findings[0].evidence.some((line) => line.includes("https://xsleak.invalid")));
    assert.equal(decoded.summary.high, 1);
    assert.equal(decoded.exitCode, 1);
    const quiet = await runCli(["probe", fixture.url, "-q"]);
    assert.equal(quiet.code, 1);
    assert.equal(quiet.stdout.trim(), "verdict: HIGH severity findings present - 1 high, 3 medium, 1 low");
  } finally {
    await stopFixture(fixture);
  }
});

test("headers mode audits the saved fixture file with exact ordered findings", async () => {
  const env = sandbox(SAVED_HEADERS_TEXT);
  try {
    const run = await runCli(["headers", "-f", env.path, "--json"]);
    assert.equal(run.code, 1);
    const decoded = JSON.parse(run.stdout) as Decoded;
    assert.equal(decoded.mode, "headers");
    assert.equal(decoded.status, 200);
    assert.deepEqual(decoded.headers, [
      { name: "Content-Type", value: "text/html; charset=utf-8" },
      { name: "Set-Cookie", value: "session=abc123; Path=/" },
      { name: "Set-Cookie", value: "prefs=dark; Path=/; SameSite=Lax" },
      { name: "Access-Control-Allow-Origin", value: "https://partner.example" },
      { name: "Access-Control-Allow-Credentials", value: "true" },
      { name: "X-Request-Id", value: "7f3a" }
    ]);
    assert.deepEqual(decoded.findings.map((finding) => finding.check), [
      "cors-reflect",
      "cookies-samesite",
      "coop-missing",
      "framing",
      "referrer-leak",
      "cache-probe",
      "cookies-secure-http"
    ]);
    assert.deepEqual(decoded.findings.map((finding) => finding.severity), ["high", "medium", "medium", "medium", "medium", "low", "low"]);
    assert.deepEqual(decoded.skipped, [{ id: "error-page-oracle", reason: "offline header audit: this check needs live requests" }]);
    const samesite = decoded.findings.find((finding) => finding.check === "cookies-samesite");
    assert.ok(samesite !== undefined);
    assert.deepEqual(samesite.evidence, ["set-cookie: session=abc123; Path=/"]);
    const human = await runCli(["headers", "-f", env.path]);
    assert.equal(human.code, 1);
    assert.match(human.stdout, /source: /);
    assert.match(human.stdout, /\[high\] cors-reflect - credentialled cross-origin reads allowed by a static origin allow-list/);
    assert.match(human.stdout, /skipped: error-page-oracle/);
  } finally {
    env.cleanup();
  }
});

test("headers mode maps unreadable files to exit 1 and malformed blocks to exit 2", async () => {
  const missing = await runCli(["headers", "-f", "/nonexistent/xsleak/headers.txt"]);
  assert.equal(missing.code, 1);
  assert.match(missing.stderr, /cannot read \/nonexistent\/xsleak\/headers\.txt/);
  const env = sandbox(MALFORMED_HEADERS_TEXT);
  try {
    const run = await runCli(["headers", "-f", env.path]);
    assert.equal(run.code, 2);
    assert.match(run.stderr, /malformed header line/);
  } finally {
    env.cleanup();
  }
});

test("unknown --checks values fail fast with exit 2 and the known id list", async () => {
  const fixture = (await startFixture("clean")) as Fixture;
  try {
    const run = await runCli(["probe", fixture.url, "--checks", "framing,nope"]);
    assert.equal(run.code, 2);
    assert.match(run.stderr, /unknown check "nope", known checks: framing, cache-probe/);
    const empty = await runCli(["probe", fixture.url, "--checks", " , "]);
    assert.equal(empty.code, 2);
    const subset = await runCli(["probe", fixture.url, "--checks", "FRAMING, cache-probe", "--json"]);
    assert.equal(subset.code, 0);
    const decoded = JSON.parse(subset.stdout) as Decoded;
    assert.deepEqual(decoded.evaluatedChecks, ["framing", "cache-probe"]);
  } finally {
    await stopFixture(fixture);
  }
});

test("techniques mode lists the registry and decodes as JSON", async () => {
  const run = await runCli(["techniques"]);
  assert.equal(run.code, 0);
  for (const technique of listTechniques()) {
    assert.ok(run.stdout.includes(`${technique.id} [${technique.severity}]`), technique.id);
    assert.ok(run.stdout.includes(technique.description), technique.id);
  }
  const json = await runCli(["techniques", "--json"]);
  assert.equal(json.code, 0);
  const decoded = JSON.parse(json.stdout) as { mode: string; techniques: { id: string; description: string }[] };
  assert.equal(decoded.mode, "techniques");
  const ids = decoded.techniques.map((technique) => technique.id);
  assert.equal(new Set(ids).size, ids.length);
  assert.ok(ids.length >= 7);
  for (const technique of decoded.techniques) {
    assert.ok(technique.description.length > 40, technique.id);
  }
});

test("version, help and usage errors use the documented exit codes", async () => {
  assert.equal((await runCli(["-version"])).stdout, "0.1.0\n");
  assert.equal((await runCli(["--version"])).code, 0);
  const help = await runCli(["-h"]);
  assert.equal(help.code, 0);
  assert.match(help.stdout, /Usage:/);
  assert.match(help.stdout, /probe, techniques or headers|xsleak probe/);
  const bare = await runCli([]);
  assert.equal(bare.code, 2);
  assert.match(bare.stderr, /Usage:/);
  assert.equal((await runCli(["bogus"])).code, 2);
  assert.match((await runCli(["bogus"])).stderr, /unknown mode "bogus"/);
  assert.equal((await runCli(["probe", "--wat"])).code, 2);
  assert.match((await runCli(["probe", "--wat"])).stderr, /unknown flag "--wat"/);
  assert.equal((await runCli(["probe"])).code, 2);
  assert.match((await runCli(["probe"])).stderr, /probe mode requires a target URL/);
  assert.equal((await runCli(["probe", "not a url"])).code, 2);
  assert.equal((await runCli(["probe", "ftp://example.com/x"])).code, 2);
  assert.equal((await runCli(["headers"])).code, 2);
  assert.match((await runCli(["headers"])).stderr, /requires -f/);
});

test("-o writes the report to a file and stdout notes the path", async () => {
  const fixture = await startFixture("hardened");
  const dir = mkdtempSync(join(tmpdir(), "xsleak-out-"));
  const report = join(dir, "report.txt");
  try {
    const run = await runCli(["probe", fixture.url, "-o", report]);
    assert.equal(run.code, 0);
    assert.equal(run.stdout.trim(), `wrote ${report}`);
    const written = readFileSync(report, "utf8");
    assert.match(written, /xsleak 0\.1\.0 probe report/);
    assert.match(written, /\[low\] cookies-secure-http/);
    const quiet = await runCli(["probe", fixture.url, "-o", report, "-q"]);
    assert.equal(quiet.stdout, "");
  } finally {
    rmSync(dir, { recursive: true, force: true });
    await stopFixture(fixture);
  }
});

test("-t and -nc are accepted and bound to the probe run", async () => {
  const fixture = await startFixture("hardened");
  try {
    const run = await runCli(["probe", fixture.url, "-t", "2", "-nc"]);
    assert.equal(run.code, 0);
    assert.equal(run.stderr, "");
    assert.match(run.stdout, /request: HEAD -> 200/);
    assert.ok(!run.stdout.includes("\x1b["));
    const bad = await runCli(["probe", fixture.url, "-t", "0"]);
    assert.equal(bad.code, 2);
    assert.match(bad.stderr, /positive number of seconds/);
  } finally {
    await stopFixture(fixture);
  }
});
