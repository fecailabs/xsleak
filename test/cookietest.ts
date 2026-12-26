import assert from "node:assert/strict";
import test from "node:test";
import {
  cookieNames,
  hasAttribute,
  isSecure,
  parseAllSetCookie,
  parseSetCookie,
  sameSiteOf
} from "../lib/cookies.ts";

test("parseSetCookie splits the name value pair from attributes", () => {
  const cookie = parseSetCookie("session=abc123; Path=/; HttpOnly; SameSite=Lax");
  assert.equal(cookie.name, "session");
  assert.equal(cookie.value, "abc123");
  assert.equal(cookie.raw, "session=abc123; Path=/; HttpOnly; SameSite=Lax");
  assert.deepEqual(cookie.attributes, [
    { name: "path", value: "/" },
    { name: "httponly", value: null },
    { name: "samesite", value: "Lax" }
  ]);
});

test("attribute names are case insensitive and values keep their case", () => {
  const cookie = parseSetCookie("ID=token; SECURE; samesite=STRICT; Max-Age=3600");
  assert.equal(isSecure(cookie), true);
  assert.equal(sameSiteOf(cookie), "strict");
  assert.equal(hasAttribute(cookie, "max-age"), true);
});

test("SameSite detection distinguishes present, missing and valueless attributes", () => {
  assert.equal(sameSiteOf(parseSetCookie("a=1; SameSite=None; Secure")), "none");
  assert.equal(sameSiteOf(parseSetCookie("b=2; Path=/")), null);
  assert.equal(sameSiteOf(parseSetCookie("c=3; SameSite")), "");
});

test("quoted cookie values containing semicolons survive a plain split scan", () => {
  const cookie = parseSetCookie('note="a;b"; Path=/');
  assert.equal(cookie.value, '"a;b"');
  assert.deepEqual(cookie.attributes, [{ name: "path", value: "/" }]);
});

test("cookies without a value still parse with an empty value", () => {
  const cookie = parseSetCookie("flag");
  assert.equal(cookie.name, "flag");
  assert.equal(cookie.value, "");
  assert.deepEqual(cookie.attributes, []);
});

test("parseAllSetCookie maps every Set-Cookie header value in order", () => {
  const cookies = parseAllSetCookie(["a=1; Secure", "b=2; SameSite=Lax; Secure", "c=3"]);
  assert.deepEqual(cookieNames(cookies), ["a", "b", "c"]);
  assert.equal(isSecure(cookies[0]), true);
  assert.equal(sameSiteOf(cookies[1]), "lax");
  assert.equal(isSecure(cookies[2]), false);
});
