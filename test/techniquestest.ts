import assert from "node:assert/strict";
import test from "node:test";
import {
  getTechnique,
  isSeverity,
  listTechniques,
  severityRank,
  SEVERITY_ORDER,
  TechniqueNotFoundError,
  TECHNIQUES
} from "../lib/techniques.ts";

test("registry holds at least seven entries with unique ids", () => {
  assert.ok(TECHNIQUES.length >= 7, `registry size ${TECHNIQUES.length}`);
  const ids = TECHNIQUES.map((technique) => technique.id);
  assert.equal(new Set(ids).size, ids.length);
});

test("every technique carries a description, required headers and a valid severity", () => {
  for (const technique of listTechniques()) {
    assert.ok(technique.description.length > 40, `description for ${technique.id}`);
    assert.ok(technique.headers.length > 0, `headers for ${technique.id}`);
    assert.ok(isSeverity(technique.severity), `severity for ${technique.id}`);
    assert.ok(technique.title.length > 10, `title for ${technique.id}`);
  }
});

test("documented technique ids are all present", () => {
  assert.deepEqual(
    listTechniques().map((technique) => technique.id),
    [
      "framing",
      "cache-probing",
      "referrer-leak",
      "cors-reflect",
      "cookies-samesite",
      "cookies-secure-http",
      "coop-missing",
      "error-page-oracle"
    ]
  );
});

test("severity assignment matches the audit contract", () => {
  const severities = new Map(listTechniques().map((technique) => [technique.id, technique.severity]));
  assert.equal(severities.get("cors-reflect"), "high");
  assert.equal(severities.get("framing"), "medium");
  assert.equal(severities.get("referrer-leak"), "medium");
  assert.equal(severities.get("cookies-samesite"), "medium");
  assert.equal(severities.get("coop-missing"), "medium");
  assert.equal(severities.get("cache-probing"), "low");
  assert.equal(severities.get("cookies-secure-http"), "low");
  assert.equal(severities.get("error-page-oracle"), "info");
});

test("getTechnique returns an isolated copy and rejects unknown ids", () => {
  const technique = getTechnique("framing");
  technique.headers.push("injected");
  assert.deepEqual(getTechnique("framing").headers, ["X-Frame-Options", "Content-Security-Policy: frame-ancestors"]);
  assert.throws(
    () => getTechnique("no-such-leak"),
    (error: unknown) =>
      error instanceof TechniqueNotFoundError && error.message.includes('unknown technique "no-such-leak"')
  );
});

test("severityRank orders high before medium before low before info", () => {
  const ranks = SEVERITY_ORDER.map((severity) => severityRank(severity));
  assert.deepEqual(ranks, [0, 1, 2, 3]);
  assert.equal(isSeverity("catastrophic"), false);
  assert.equal(isSeverity("info"), true);
});
