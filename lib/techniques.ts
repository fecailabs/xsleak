export const SEVERITY_ORDER = ["high", "medium", "low", "info"] as const;

export type Severity = (typeof SEVERITY_ORDER)[number];

export function severityRank(severity: Severity): number {
  return SEVERITY_ORDER.indexOf(severity);
}

export function isSeverity(value: string): value is Severity {
  return (SEVERITY_ORDER as readonly string[]).includes(value);
}

export class TechniqueNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TechniqueNotFoundError";
  }
}

export interface Technique {
  id: string;
  title: string;
  severity: Severity;
  headers: string[];
  description: string;
  references: string[];
}

const MDN_XFO = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options";
const MDN_CACHE = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cache-Control";
const MDN_REFERRER = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy";
const MDN_CORS = "https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS";
const MDN_COOKIE = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie";
const MDN_COOP = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Opener-Policy";
const XSLEAKS = "https://xsleaks.dev/docs/attacks/";

export const TECHNIQUES: Technique[] = [
  {
    id: "framing",
    title: "Framing attacks on embeddable pages",
    severity: "medium",
    headers: ["X-Frame-Options", "Content-Security-Policy: frame-ancestors"],
    description:
      "Embeddable responses let an attacker page render authenticated content and run timing, rendering-state and click-gated XS-Leaks against the victim.",
    references: [`${XSLEAKS}framing/`, MDN_XFO]
  },
  {
    id: "cache-probing",
    title: "Cache state probing",
    severity: "low",
    headers: ["Cache-Control"],
    description:
      "Cached responses without cache directives expose timing and size differentials that reveal which paths a victim has previously requested.",
    references: [`${XSLEAKS}cache-probing/`, MDN_CACHE]
  },
  {
    id: "referrer-leak",
    title: "Referrer URL leakage",
    severity: "medium",
    headers: ["Referrer-Policy"],
    description:
      "A missing or weak referrer policy ships full URLs, including paths and query strings holding tokens or state, to every cross-site destination.",
    references: [XSLEAKS, MDN_REFERRER]
  },
  {
    id: "cors-reflect",
    title: "Reflected-origin credentialled CORS",
    severity: "high",
    headers: ["Access-Control-Allow-Origin", "Access-Control-Allow-Credentials"],
    description:
      "Mirroring the request Origin header while allowing credentials hands any attacker origin an authenticated cross-origin read of the response.",
    references: [XSLEAKS, MDN_CORS]
  },
  {
    id: "cookies-samesite",
    title: "Missing SameSite cookie isolation",
    severity: "medium",
    headers: ["Set-Cookie: SameSite"],
    description:
      "Cookies that ride along on cross-site requests enable CSRF and state-dependent XS-Leaks such as cross-site search and timing oracles.",
    references: [XSLEAKS, MDN_COOKIE]
  },
  {
    id: "cookies-secure-http",
    title: "Secure flag gaps on http delivery",
    severity: "low",
    headers: ["Set-Cookie: Secure"],
    description:
      "Cookies delivered over cleartext http lose the Secure guarantee: either the flag is absent or browsers discard it on non-trustworthy origins.",
    references: [MDN_COOKIE]
  },
  {
    id: "coop-missing",
    title: "Cross-window opener leakage",
    severity: "medium",
    headers: ["Cross-Origin-Opener-Policy"],
    description:
      "Without COOP an attacker page keeps a live window reference, enabling window-name, property-access and postMessage style leaks; impact ranges low to medium with application state.",
    references: [`${XSLEAKS}#window-references`, MDN_COOP]
  },
  {
    id: "error-page-oracle",
    title: "Error page oracles",
    severity: "info",
    headers: ["HTTP status", "Response body length"],
    description:
      "Variable length or status differences on missing paths turn error responses into a boolean oracle for probing arbitrary values and session state.",
    references: [`${XSLEAKS}error-page/`]
  }
];

export function listTechniques(): Technique[] {
  return TECHNIQUES.map((technique) => ({ ...technique, headers: [...technique.headers], references: [...technique.references] }));
}

export function getTechnique(id: string): Technique {
  const hit = TECHNIQUES.find((technique) => technique.id === id);
  if (hit === undefined) {
    const known = TECHNIQUES.map((technique) => technique.id).join(", ");
    throw new TechniqueNotFoundError(`unknown technique "${id}", known techniques: ${known}`);
  }
  return { ...hit, headers: [...hit.headers], references: [...hit.references] };
}
