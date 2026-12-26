import assert from "node:assert/strict";
import test from "node:test";
import { createServer, type Server } from "node:http";
import { once } from "node:events";
import {
  fetchMissingPath,
  fetchWithOrigin,
  ORIGIN_SENTINEL,
  probeTarget,
  ProbeError
} from "../lib/fetcher.ts";

async function listen(handler: (request: import("node:http").IncomingMessage, response: import("node:http").ServerResponse) => void): Promise<{ server: Server; url: string }> {
  const server = createServer(handler);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  assert.ok(address !== null && typeof address === "object");
  return { server, url: `http://127.0.0.1:${address.port}` };
}

async function stop(server: Server): Promise<void> {
  server.close();
  server.closeAllConnections();
  await once(server, "close");
}

test("probeTarget prefers HEAD and keeps header pairs plus separate Set-Cookie values", async () => {
  const methods: string[] = [];
  const env = await listen((request, response) => {
    methods.push(request.method ?? "");
    response.setHeader("X-Frame-Options", "DENY");
    response.setHeader("Set-Cookie", ["a=1; Path=/", "b=2; Path=/; Secure"]);
    response.setHeader("Content-Type", "text/html");
    response.end("body");
  });
  try {
    const probe = await probeTarget(env.url);
    assert.equal(probe.method, "HEAD");
    assert.deepEqual(methods, ["HEAD"]);
    assert.equal(probe.status, 200);
    assert.equal(probe.headers.find(([name]) => name === "x-frame-options")?.[1], "DENY");
    assert.deepEqual(probe.setCookie, ["a=1; Path=/", "b=2; Path=/; Secure"]);
  } finally {
    await stop(env.server);
  }
});

test("probeTarget falls back to GET when HEAD is rejected with 405", async () => {
  const methods: string[] = [];
  const env = await listen((request, response) => {
    methods.push(request.method ?? "");
    if (request.method === "HEAD") {
      response.statusCode = 405;
      response.end();
      return;
    }
    response.setHeader("Referrer-Policy", "no-referrer");
    response.end("ok body");
  });
  try {
    const probe = await probeTarget(env.url);
    assert.equal(probe.method, "GET");
    assert.deepEqual(methods, ["HEAD", "GET"]);
    assert.equal(probe.headers.find(([name]) => name === "referrer-policy")?.[1], "no-referrer");
  } finally {
    await stop(env.server);
  }
});

test("probeTarget falls back to GET when HEAD fails at the transport level", async () => {
  const env = await listen((request, response) => {
    if (request.method === "HEAD") {
      request.destroy();
      return;
    }
    response.setHeader("Cross-Origin-Opener-Policy", "same-origin");
    response.end("visible");
  });
  try {
    const probe = await probeTarget(env.url);
    assert.equal(probe.method, "GET");
    assert.equal(probe.headers.find(([name]) => name === "cross-origin-opener-policy")?.[1], "same-origin");
  } finally {
    await stop(env.server);
  }
});

test("probeTarget maps connection failures and timeouts to ProbeError", async () => {
  await assert.rejects(
    () => probeTarget("http://127.0.0.1:9/x"),
    (error: unknown) => error instanceof ProbeError && error.message.includes("request to http://127.0.0.1:9/x failed")
  );
  const env = await listen((_request, _response) => undefined);
  try {
    await assert.rejects(
      () => probeTarget(env.url, 0.2),
      (error: unknown) => error instanceof ProbeError && error.message.includes("timed out after 0.2s")
    );
  } finally {
    await stop(env.server);
  }
});

test("fetchWithOrigin observes the sentinel origin echo and credential flag", async () => {
  const env = await listen((request, response) => {
    const origin = request.headers.origin;
    if (origin === ORIGIN_SENTINEL) {
      response.setHeader("Access-Control-Allow-Origin", origin);
      response.setHeader("Access-Control-Allow-Credentials", "true");
    }
    response.end("principal content");
  });
  try {
    const echo = await fetchWithOrigin(env.url);
    assert.equal(echo.status, 200);
    assert.equal(echo.allowOrigin, ORIGIN_SENTINEL);
    assert.equal(echo.allowCredentials, "true");
  } finally {
    await stop(env.server);
  }
});

test("fetchMissingPath returns differing random path lengths with body sizes", async () => {
  const seen: string[] = [];
  const env = await listen((request, response) => {
    seen.push(request.url ?? "");
    response.statusCode = 404;
    response.end(`not found: ${request.url}`);
  });
  try {
    const short = await fetchMissingPath(env.url, true);
    const long = await fetchMissingPath(env.url, false);
    assert.equal(short.status, 404);
    assert.equal(long.status, 404);
    assert.match(short.path, /^\/xsleak-missing-s-[0-9a-f]{8}$/);
    assert.match(long.path, /^\/xsleak-missing-l-[0-9a-f]{32}$/);
    assert.equal(long.bodyLength - short.bodyLength, long.path.length - short.path.length);
    assert.ok(Math.abs(long.bodyLength - short.bodyLength) >= 16);
  } finally {
    await stop(env.server);
  }
});
