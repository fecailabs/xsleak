import { cookieNames, isSecure, sameSiteOf, type ParsedCookie } from "./cookies.ts";
import { ORIGIN_SENTINEL } from "./fetcher.ts";
import type { HeaderBlock } from "./headers.ts";
import { getTechnique, severityRank, type Severity, type Technique } from "./techniques.ts";

export type { Severity } from "./techniques.ts";

export const ORACLE_DELTA_MIN_BYTES = 16;
const SAFE_REFERRER_POLICIES = [
  "no-referrer",
  "same-origin",
  "origin",
  "origin-when-cross-origin",
  "strict-origin",
  "strict-origin-when-cross-origin"
];
const KNOWN_REFERRER_POLICIES = [...SAFE_REFERRER_POLICIES, "unsafe-url"];
const SAFE_COOP_VALUES = ["same-origin", "same-origin-allow-popups", "restrict-properties"];

export interface Finding {
  check: string;
  severity: Severity;
  title: string;
  detail: string;
  evidence: string[];
}

export interface ProbeSnapshot {
  url: string;
  finalUrl: string;
  status: number;
  statusText: string;
  method: string;
  headers: HeaderBlock;
  cookies: ParsedCookie[];
  scheme: string;
}

export interface ProbeNetwork {
  fetchWithOrigin(): Promise<{ status: number; allowOrigin: string | null; allowCredentials: string | null }>;
  fetchMissingPath(short: boolean): Promise<{ path: string; status: number; bodyLength: number }>;
}

export interface CheckContext {
  target: ProbeSnapshot;
  net: ProbeNetwork | null;
  offline: boolean;
}

export interface SkippedCheck {
  id: string;
  reason: string;
}

export interface CheckRun {
  findings: Finding[];
  evaluated: string[];
  skipped: SkippedCheck[];
}

interface CheckSpec {
  id: string;
  requiresNet: boolean;
  description: string;
  run(context: CheckContext): Promise<Finding[]>;
}

function finding(check: string, severity: Severity, title: string, detail: string, evidence: string[]): Finding {
  return { check, severity, title, detail, evidence };
}

function evidenceHeader(block: HeaderBlock, name: string): string {
  const value = block.get(name);
  return value === null ? `${name}: <absent>` : `${name}: ${value}`;
}

function credentialsTrue(value: string | null): boolean {
  return value !== null && value.trim().toLowerCase() === "true";
}

function transportEvidence(context: CheckContext): string {
  return context.offline ? "transport: assumed http (offline header audit)" : `transport: ${context.target.scheme} (observed)`;
}

async function checkFraming(context: CheckContext): Promise<Finding[]> {
  const headers = context.target.headers;
  const xfo = headers.get("x-frame-options");
  const xfoNormalized = xfo === null ? "" : xfo.replace(/[^a-z]/gi, "").toLowerCase();
  const xfoSafe = xfoNormalized === "deny" || xfoNormalized === "sameorigin";
  const csp = headers.getAll("content-security-policy").join("; ");
  const ancestors = /frame-ancestors\s+([^;]+)/i.exec(csp);
  const ancestorsValue = ancestors === null ? null : ancestors[1].trim();
  const ancestorsSafe = ancestorsValue !== null && ancestorsValue.replace(/'/g, "").toLowerCase() !== "*";
  if (xfoSafe || ancestorsSafe) {
    return [];
  }
  const evidence = [evidenceHeader(headers, "x-frame-options")];
  if (csp === "") {
    evidence.push("content-security-policy: <absent>");
  } else if (ancestorsValue === null) {
    evidence.push(`content-security-policy: no frame-ancestors directive (${csp})`);
  } else {
    evidence.push(`content-security-policy: frame-ancestors ${ancestorsValue} permits all framing origins`);
  }
  if (xfo !== null && !xfoSafe) {
    evidence.push(`note: X-Frame-Options "${xfo}" is not DENY/SAMEORIGIN and is ignored by modern browsers`);
  }
  return [
    finding(
      "framing",
      "medium",
      "response can be framed by attacker pages",
      "missing or ineffective framing defences expose framed-response techniques such as timing, rendering-state and click-gated leaks",
      evidence
    )
  ];
}

async function checkCacheProbe(context: CheckContext): Promise<Finding[]> {
  if (context.target.status !== 200) {
    return [];
  }
  if (context.target.headers.has("cache-control")) {
    return [];
  }
  const statusNote = context.target.headers.statusAssumed ? "200 (assumed: no status line in saved headers)" : "200";
  return [
    finding(
      "cache-probe",
      "low",
      "cacheable 200 response without Cache-Control",
      "shared cache state enables cache probing that reveals which protected paths a victim has requested (informational)",
      [`status: ${statusNote}`, evidenceHeader(context.target.headers, "cache-control")]
    )
  ];
}

async function checkReferrerLeak(context: CheckContext): Promise<Finding[]> {
  const policy = context.target.headers.get("referrer-policy");
  if (policy === null) {
    return [
      finding(
        "referrer-leak",
        "medium",
        "full-URL referrer leakage under the browser default policy",
        "without Referrer-Policy browsers apply no-referrer-when-downgrade style defaults that leak full URLs to cross-site destinations",
        [evidenceHeader(context.target.headers, "referrer-policy")]
      )
    ];
  }
  const directives = policy.split(",").map((token) => token.trim().toLowerCase()).filter((token) => token !== "");
  const effective = [...directives].reverse().find((token) => KNOWN_REFERRER_POLICIES.includes(token));
  if (effective !== undefined && SAFE_REFERRER_POLICIES.includes(effective)) {
    return [];
  }
  return [
    finding(
      "referrer-leak",
      "medium",
      effective === "unsafe-url" ? "Referrer-Policy unsafe-url leaks full URLs everywhere" : "weak or unrecognized Referrer-Policy",
      "the effective policy does not restrict the referrer to origin-level granularity, so full URLs with paths and query strings leak cross-site",
      [`referrer-policy: ${policy} (effective: ${effective ?? "no known directive"})`]
    )
  ];
}

async function checkCorsReflect(context: CheckContext): Promise<Finding[]> {
  const findings: Finding[] = [];
  const headers = context.target.headers;
  const allowOrigin = headers.get("access-control-allow-origin");
  const allowCredentials = headers.get("access-control-allow-credentials");
  if (allowOrigin !== null && allowOrigin !== "*" && credentialsTrue(allowCredentials)) {
    findings.push(
      finding(
        "cors-reflect",
        "high",
        "credentialled cross-origin reads allowed by a static origin allow-list",
        "a specific ACAO origin combined with Allow-Credentials true grants that origin authenticated reads of every response",
        [
          evidenceHeader(headers, "access-control-allow-origin"),
          evidenceHeader(headers, "access-control-allow-credentials")
        ]
      )
    );
  }
  if (context.net !== null) {
    const echo = await context.net.fetchWithOrigin();
    if (echo.allowOrigin !== null && echo.allowOrigin === ORIGIN_SENTINEL && credentialsTrue(echo.allowCredentials)) {
      findings.push(
        finding(
          "cors-reflect",
          "high",
          "response reflects the request Origin with credentials enabled",
          "any origin can read these responses with cookies attached, a direct credentialled cross-origin read primitive",
          [
            `sentinel request origin: ${ORIGIN_SENTINEL}`,
            `access-control-allow-origin: ${echo.allowOrigin} (reflected exactly)`,
            `access-control-allow-credentials: ${echo.allowCredentials ?? "<absent>"}`
          ]
        )
      );
    }
  }
  return findings;
}

async function checkCookiesSameSite(context: CheckContext): Promise<Finding[]> {
  const offenders = context.target.cookies.filter((cookie) => sameSiteOf(cookie) === null);
  if (offenders.length === 0) {
    return [];
  }
  return [
    finding(
      "cookies-samesite",
      "medium",
      `Set-Cookie without SameSite: ${cookieNames(offenders).join(", ")}`,
      "cookies that attach to cross-site requests sustain CSRF and session-state XS-Leaks such as cross-site search oracles",
      offenders.map((cookie) => `set-cookie: ${cookie.raw}`)
    )
  ];
}

async function checkCookiesSecureHttp(context: CheckContext): Promise<Finding[]> {
  if (context.target.scheme !== "http") {
    return [];
  }
  const cookies = context.target.cookies;
  if (cookies.length === 0) {
    return [];
  }
  const findings: Finding[] = [];
  const missing = cookies.filter((cookie) => !isSecure(cookie));
  if (missing.length > 0) {
    findings.push(
      finding(
        "cookies-secure-http",
        "low",
        `cookie without Secure over cleartext http: ${cookieNames(missing).join(", ")}`,
        "these cookies travel unencrypted and can be captured or rewritten by a network attacker",
        [transportEvidence(context), ...missing.map((cookie) => `set-cookie: ${cookie.raw}`)]
      )
    );
  }
  const ineffective = cookies.filter((cookie) => isSecure(cookie));
  if (ineffective.length > 0) {
    findings.push(
      finding(
        "cookies-secure-http",
        "low",
        `Secure attribute not honoured over http delivery: ${cookieNames(ineffective).join(", ")}`,
        "browsers discard Secure cookies served over http on non-trustworthy origins, so the flagged protection is absent in practice",
        [transportEvidence(context), ...ineffective.map((cookie) => `set-cookie: ${cookie.raw}`)]
      )
    );
  }
  return findings;
}

async function checkCoopMissing(context: CheckContext): Promise<Finding[]> {
  const headers = context.target.headers;
  const coop = headers.get("cross-origin-opener-policy");
  if (coop !== null && SAFE_COOP_VALUES.includes(coop.trim().toLowerCase())) {
    return [];
  }
  return [
    finding(
      "coop-missing",
      "medium",
      coop === null ? "document lacks Cross-Origin-Opener-Policy" : `weak Cross-Origin-Opener-Policy value "${coop}"`,
      "attacker pages keep a live opener reference and can run window-name, property-probing and postMessage style leaks (low-medium depending on state)",
      [evidenceHeader(headers, "cross-origin-opener-policy")]
    )
  ];
}

async function checkErrorPageOracle(context: CheckContext): Promise<Finding[]> {
  if (context.net === null) {
    return [];
  }
  const short = await context.net.fetchMissingPath(true);
  const long = await context.net.fetchMissingPath(false);
  const isMissing = (status: number): boolean => status >= 400 && status < 500;
  if (!isMissing(short.status) || !isMissing(long.status)) {
    return [];
  }
  const delta = Math.abs(short.bodyLength - long.bodyLength);
  if (delta < ORACLE_DELTA_MIN_BYTES) {
    return [];
  }
  return [
    finding(
      "error-page-oracle",
      "info",
      "error page length varies with the request path (oracle-prone)",
      "size differences between not-found responses enable error-page oracles that probe arbitrary values or session state",
      [
        `GET ${short.path} -> ${short.status}, ${short.bodyLength} bytes`,
        `GET ${long.path} -> ${long.status}, ${long.bodyLength} bytes`,
        `length delta: ${delta} bytes (threshold ${ORACLE_DELTA_MIN_BYTES})`
      ]
    )
  ];
}

const CHECKS: CheckSpec[] = [
  { id: "framing", requiresNet: false, description: "flags responses frameable because X-Frame-Options and CSP frame-ancestors are absent or ineffective", run: checkFraming },
  { id: "cache-probe", requiresNet: false, description: "flags 200 responses without any Cache-Control header as cache-probing surface", run: checkCacheProbe },
  { id: "referrer-leak", requiresNet: false, description: "flags missing or weak Referrer-Policy values that leak full URLs cross-site", run: checkReferrerLeak },
  { id: "cors-reflect", requiresNet: false, description: "flags reflected or static Access-Control-Allow-Origin combined with Allow-Credentials true", run: checkCorsReflect },
  { id: "cookies-samesite", requiresNet: false, description: "flags Set-Cookie values that omit the SameSite attribute", run: checkCookiesSameSite },
  { id: "cookies-secure-http", requiresNet: false, description: "flags Set-Cookie values delivered over http without an effective Secure guarantee", run: checkCookiesSecureHttp },
  { id: "coop-missing", requiresNet: false, description: "flags documents missing a recognised Cross-Origin-Opener-Policy value", run: checkCoopMissing },
  { id: "error-page-oracle", requiresNet: true, description: "probes two random missing paths and flags large body-length deltas as oracle-prone error pages", run: checkErrorPageOracle }
];

export function listCheckIds(): string[] {
  return CHECKS.map((check) => check.id);
}

export function checkDescription(id: string): string {
  const spec = CHECKS.find((check) => check.id === id);
  if (spec === undefined) {
    const known = listCheckIds().join(", ");
    throw new Error(`unknown check "${id}", known checks: ${known}`);
  }
  return spec.description;
}

export function techniqueForCheck(id: string): Technique {
  return getTechnique(id);
}

export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort(
    (first, second) => severityRank(first.severity) - severityRank(second.severity) || (first.check < second.check ? -1 : first.check > second.check ? 1 : 0)
  );
}

export function summarizeFindings(findings: Finding[]): Record<Severity, number> {
  const summary: Record<Severity, number> = { high: 0, medium: 0, low: 0, info: 0 };
  for (const item of findings) {
    summary[item.severity] += 1;
  }
  return summary;
}

export function verdictExitCode(findings: Finding[]): number {
  return findings.some((item) => item.severity === "high") ? 1 : 0;
}

export async function runChecks(context: CheckContext, ids: string[]): Promise<CheckRun> {
  const run: CheckRun = { findings: [], evaluated: [], skipped: [] };
  for (const id of ids) {
    const spec = CHECKS.find((check) => check.id === id);
    if (spec === undefined) {
      const known = listCheckIds().join(", ");
      throw new Error(`unknown check "${id}", known checks: ${known}`);
    }
    if (spec.requiresNet && context.net === null) {
      run.skipped.push({ id, reason: "offline header audit: this check needs live requests" });
      continue;
    }
    run.evaluated.push(id);
    try {
      run.findings.push(...(await spec.run(context)));
    } catch (error) {
      run.skipped.push({ id, reason: `check failed: ${error instanceof Error ? error.message : String(error)}` });
    }
  }
  run.findings = sortFindings(run.findings);
  return run;
}
