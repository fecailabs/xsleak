import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { once } from "node:events";

export type FixtureKind = "naked" | "hardened" | "cors" | "clean";

export interface Fixture {
  server: Server;
  url: string;
}

const HARDENED_HEADERS: Record<string, string> = {
  "Content-Type": "text/html; charset=utf-8",
  "X-Frame-Options": "DENY",
  "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cache-Control": "no-store"
};

export const SAVED_HEADERS_TEXT = [
  "HTTP/1.1 200 OK",
  "Content-Type: text/html; charset=utf-8",
  "Set-Cookie: session=abc123; Path=/",
  "Set-Cookie: prefs=dark; Path=/; SameSite=Lax",
  "Access-Control-Allow-Origin: https://partner.example",
  "Access-Control-Allow-Credentials: true",
  "X-Request-Id: 7f3a",
  ""
].join("\n");

export const MALFORMED_HEADERS_TEXT = "this line has no colon\n";

function notFound(response: ServerResponse, url: string | undefined, echo: boolean): void {
  response.statusCode = 404;
  const body = echo ? `not found: ${url}` : "not found";
  response.setHeader("Content-Type", "text/plain");
  response.end(body);
}

function handler(kind: FixtureKind): (request: IncomingMessage, response: ServerResponse) => void {
  return (request, response) => {
    if (request.url !== "/" && request.url !== undefined) {
      notFound(response, request.url, kind === "naked");
      return;
    }
    if (kind === "cors") {
      const origin = request.headers.origin;
      if (typeof origin === "string") {
        response.setHeader("Access-Control-Allow-Origin", origin);
      }
      response.setHeader("Access-Control-Allow-Credentials", "true");
      response.setHeader("Content-Type", "text/html; charset=utf-8");
      response.end("principal content");
      return;
    }
    if (kind === "naked") {
      response.setHeader("Content-Type", "text/html; charset=utf-8");
      response.setHeader("Set-Cookie", ["sid=a1b2c3; Path=/", "prefs=dark; Path=/"]);
      response.end("principal content");
      return;
    }
    for (const [name, value] of Object.entries(HARDENED_HEADERS)) {
      response.setHeader(name, value);
    }
    if (kind === "hardened") {
      response.setHeader("Set-Cookie", "sid=h4rd3n3d; Path=/; HttpOnly; SameSite=Lax; Secure");
    }
    response.end("principal content");
  };
}

export async function startFixture(kind: FixtureKind): Promise<Fixture> {
  const server = createServer(handler(kind));
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  if (address === null || typeof address === "string") {
    throw new Error(`no local address for ${kind} fixture`);
  }
  return { server, url: `http://127.0.0.1:${address.port}` };
}

export async function stopFixture(fixture: Fixture): Promise<void> {
  fixture.server.close();
  fixture.server.closeAllConnections();
  await once(fixture.server, "close");
}
