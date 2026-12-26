import assert from "node:assert/strict";
import test from "node:test";
import { formatJson, formatReport, formatTechniques, formatTechniquesJson, verdictLine, type ReportPayload } from "../lib/report.ts";
import { listTechniques } from "../lib/techniques.ts";
import type { Finding } from "../lib/verdict.ts";

function item(check: string, severity: Finding["severity"], evidence: string[] = []): Finding {
  return { check, severity, title: `${check} title`, detail: `${check} detail`, evidence };
}

function payload(findings: Finding[], mode = "probe"): ReportPayload {
  return {
    tool: "xsleak",
    version: "0.1.0",
    mode,
    target: "http://127.0.0.1:1/app",
    method: "GET",
    status: 200,
    statusText: "OK",
    statusAssumed: false,
    evaluatedChecks: ["framing", "cache-probe"],
    skipped: [{ id: "error-page-oracle", reason: "offline header audit: this check needs live requests" }],
    findings,
    summary: { high: findings.filter((f) => f.severity === "high").length, medium: findings.filter((f) => f.severity === "medium").length, low: findings.filter((f) => f.severity === "low").length, info: findings.filter((f) => f.severity === "info").length },
    exitCode: findings.some((f) => f.severity === "high") ? 1 : 0
  };
}

test("formatReport renders severity, evidence, technique reference and verdict", () => {
  const text = formatReport(payload([item("cors-reflect", "high", ["access-control-allow-origin: https://xsleak.invalid"])]));
  assert.match(text, /xsleak 0\.1\.0 probe report/);
  assert.match(text, /target: http:\/\/127\.0\.0\.1:1\/app/);
  assert.match(text, /request: GET -> 200 OK/);
  assert.match(text, /\[high\] cors-reflect - cors-reflect title/);
  assert.match(text, /evidence: access-control-allow-origin: https:\/\/xsleak\.invalid/);
  assert.match(text, /technique: cors-reflect - Reflected-origin credentialled CORS \(high\)/);
  assert.match(text, /skipped: error-page-oracle \(offline/);
  assert.match(text, /verdict: HIGH severity findings present - 1 high/);
});

test("verdictLine distinguishes high, medium-only and clean outcomes", () => {
  assert.equal(verdictLine(payload([item("cors-reflect", "high")])), "verdict: HIGH severity findings present - 1 high");
  assert.equal(verdictLine(payload([item("framing", "medium"), item("cache-probe", "low")])), "verdict: no HIGH findings - 1 medium, 1 low");
  assert.equal(verdictLine(payload([])), "verdict: clean - no XS-Leak surface findings");
});

test("clean output carries no ANSI escapes while color mode paints severity tokens", () => {
  const plain = formatReport(payload([item("framing", "medium")]));
  assert.ok(!plain.includes("\x1b["));
  const colored = formatReport(payload([item("framing", "medium"), item("cors-reflect", "high")]), true);
  assert.ok(colored.includes("\x1b[1;31m[high] cors-reflect"));
  assert.ok(colored.includes("\x1b[1;33m[medium] framing"));
  assert.ok(colored.includes("\x1b[0m"));
});

test("formatJson round trips the payload with findings and summary intact", () => {
  const decoded = JSON.parse(formatJson(payload([item("cookies-samesite", "medium", ["set-cookie: sid=abc; Path=/"])]))) as ReportPayload;
  assert.equal(decoded.tool, "xsleak");
  assert.equal(decoded.version, "0.1.0");
  assert.equal(decoded.findings.length, 1);
  assert.equal(decoded.findings[0].check, "cookies-samesite");
  assert.deepEqual(decoded.summary, { high: 0, medium: 1, low: 0, info: 0 });
  assert.equal(decoded.exitCode, 0);
});

test("techniques listings cover every registry entry in both formats", () => {
  const text = formatTechniques("9.9.9");
  assert.match(text, /xsleak 9\.9\.9 technique registry - 8 entries/);
  for (const technique of listTechniques()) {
    assert.ok(text.includes(`${technique.id} [${technique.severity}] requires: ${technique.headers.join(", ")}`), technique.id);
    assert.ok(text.includes(technique.description), technique.id);
  }
  const decoded = JSON.parse(formatTechniquesJson("9.9.9")) as { mode: string; techniques: { id: string }[] };
  assert.equal(decoded.mode, "techniques");
  assert.equal(decoded.techniques.length, 8);
});
