import assert from "node:assert/strict";
import test from "node:test";
import { HeaderBlock, HeaderParseError } from "../lib/headers.ts";

test("parse reads a status line plus headers with exact values preserved", () => {
  const block = HeaderBlock.parse(
    ["HTTP/1.1 404 Not Found", "Content-Type: text/html", "Content-Length: 42", ""].join("\n")
  );
  assert.equal(block.status, 404);
  assert.equal(block.statusText, "Not Found");
  assert.equal(block.statusAssumed, false);
  assert.deepEqual(block.entries, [
    { name: "Content-Type", value: "text/html" },
    { name: "Content-Length", value: "42" }
  ]);
});

test("parse without a status line assumes status 200 and flags the assumption", () => {
  const block = HeaderBlock.parse("X-Test: yes\n");
  assert.equal(block.status, 200);
  assert.equal(block.statusText, "");
  assert.equal(block.statusAssumed, true);
});

test("get and getAll are case insensitive and keep duplicate header values", () => {
  const block = HeaderBlock.parse(
    ["Set-Cookie: a=1; Path=/", "set-cookie: b=2; Path=/", "Content-Security-Policy: default-src 'none'", ""].join("\n")
  );
  assert.equal(block.get("SET-COOKIE"), "a=1; Path=/");
  assert.deepEqual(block.getAll("set-cookie"), ["a=1; Path=/", "b=2; Path=/"]);
  assert.equal(block.get("content-security-policy"), "default-src 'none'");
  assert.equal(block.get("missing-header"), null);
  assert.equal(block.has("Set-Cookie"), true);
  assert.equal(block.has("Set-Cookies"), false);
});

test("obs-fold continuation lines are folded into the previous value", () => {
  const block = HeaderBlock.parse("Content-Security-Policy: default-src 'self';\n  frame-ancestors 'none'\n");
  assert.equal(block.get("Content-Security-Policy"), "default-src 'self'; frame-ancestors 'none'");
});

test("malformed input raises HeaderParseError with the offending line", () => {
  for (const text of ["no colon here", ": value only", "Bad Header: x", "X-A: 1\nHTTP/1.1 200 OK\n"]) {
    assert.throws(() => HeaderBlock.parse(text), (error: unknown) => error instanceof HeaderParseError);
  }
  assert.throws(() => HeaderBlock.parse("  folded: without header"), HeaderParseError);
});

test("parse rejects header names containing whitespace", () => {
  assert.throws(
    () => HeaderBlock.parse("X Space Header: 1"),
    (error: unknown) => error instanceof HeaderParseError && error.message.includes("malformed header name")
  );
});

test("blank lines are skipped and a constructed block keeps explicit status", () => {
  const block = HeaderBlock.parse("\n\nX-A: 1\n\n\nX-B: 2\n");
  assert.deepEqual(block.entries, [
    { name: "X-A", value: "1" },
    { name: "X-B", value: "2" }
  ]);
  const online = new HeaderBlock([{ name: "X-A", value: "1" }], 201, "Created", false);
  assert.equal(online.status, 201);
  assert.equal(online.statusText, "Created");
  assert.equal(online.statusAssumed, false);
});
