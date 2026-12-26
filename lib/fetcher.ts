import { randomUUID } from "node:crypto";

export const ORIGIN_SENTINEL = "https://xsleak.invalid";
export const DEFAULT_TIMEOUT_SECONDS = 10;
const METHOD_FALLBACK_STATUSES = new Set([400, 405, 501]);

export class ProbeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ProbeError";
  }
}

export interface ProbeResponse {
  requestedUrl: string;
  finalUrl: string;
  status: number;
  statusText: string;
  method: string;
  headers: [string, string][];
  setCookie: string[];
}

export interface OriginEcho {
  status: number;
  allowOrigin: string | null;
  allowCredentials: string | null;
}

export interface MissingPathProbe {
  path: string;
  status: number;
  bodyLength: number;
}

interface TimeoutHandle {
  signal: AbortSignal;
  dispose(): void;
}

function timeoutHandle(seconds: number): TimeoutHandle {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), seconds * 1000);
  timer.unref();
  return { signal: controller.signal, dispose: () => clearTimeout(timer) };
}

function causeMessage(error: unknown): string {
  if (error instanceof Error && error.cause instanceof Error) {
    return error.cause.message;
  }
  return error instanceof Error ? error.message : String(error);
}

async function request(url: string, init: RequestInit, seconds: number): Promise<Response> {
  const handle = timeoutHandle(seconds);
  try {
    return await fetch(url, { ...init, signal: handle.signal, redirect: "follow" });
  } catch (error) {
    if (error instanceof Error && error.name === "AbortError") {
      throw new ProbeError(`request to ${url} timed out after ${seconds}s`);
    }
    throw new ProbeError(`request to ${url} failed: ${causeMessage(error)}`);
  } finally {
    handle.dispose();
  }
}

async function drain(response: Response): Promise<void> {
  if (response.body !== null) {
    try {
      await response.body.cancel();
    } catch {
      return;
    }
  }
}

function toProbeResponse(response: Response, requestedUrl: string, method: string): ProbeResponse {
  return {
    requestedUrl,
    finalUrl: response.url === "" ? requestedUrl : response.url,
    status: response.status,
    statusText: response.statusText,
    method,
    headers: [...response.headers.entries()],
    setCookie: response.headers.getSetCookie()
  };
}

export async function probeTarget(url: string, seconds = DEFAULT_TIMEOUT_SECONDS): Promise<ProbeResponse> {
  let head: Response;
  try {
    head = await request(url, { method: "HEAD" }, seconds);
  } catch {
    const get = await request(url, { method: "GET" }, seconds);
    try {
      return toProbeResponse(get, url, "GET");
    } finally {
      await drain(get);
    }
  }
  if (METHOD_FALLBACK_STATUSES.has(head.status)) {
    await drain(head);
    const get = await request(url, { method: "GET" }, seconds);
    try {
      return toProbeResponse(get, url, "GET");
    } finally {
      await drain(get);
    }
  }
  try {
    return toProbeResponse(head, url, "HEAD");
  } finally {
    await drain(head);
  }
}

export async function fetchWithOrigin(url: string, seconds = DEFAULT_TIMEOUT_SECONDS): Promise<OriginEcho> {
  const response = await request(url, { method: "GET", headers: { Origin: ORIGIN_SENTINEL } }, seconds);
  try {
    return {
      status: response.status,
      allowOrigin: response.headers.get("access-control-allow-origin"),
      allowCredentials: response.headers.get("access-control-allow-credentials")
    };
  } finally {
    await drain(response);
  }
}

export async function fetchMissingPath(
  targetUrl: string,
  short: boolean,
  seconds = DEFAULT_TIMEOUT_SECONDS
): Promise<MissingPathProbe> {
  const base = new URL(targetUrl);
  const token = randomUUID().replaceAll("-", "");
  const tokenLength = short ? 8 : 32;
  const path = `/xsleak-missing-${short ? "s" : "l"}-${token.slice(0, tokenLength)}`;
  const url = new URL(path, base).toString();
  const response = await request(url, { method: "GET" }, seconds);
  try {
    const body = await response.text();
    return { path, status: response.status, bodyLength: Buffer.byteLength(body, "utf8") };
  } finally {
    await drain(response);
  }
}
