import { listTechniques, SEVERITY_ORDER, type Severity, type Technique } from "./techniques.ts";
import type { Finding } from "./verdict.ts";

export interface ReportPayload {
  tool: string;
  version: string;
  mode: string;
  target: string;
  method?: string;
  status?: number;
  statusText?: string;
  statusAssumed?: boolean;
  source?: string;
  evaluatedChecks?: string[];
  skipped?: { id: string; reason: string }[];
  findings: Finding[];
  summary: Record<Severity, number>;
  exitCode: number;
}

const COLORS: Record<Severity, string> = { high: "\x1b[1;31m", medium: "\x1b[1;33m", low: "\x1b[1;36m", info: "\x1b[2m" };
const RESET = "\x1b[0m";

function paint(text: string, severity: Severity, color: boolean): string {
  return color ? `${COLORS[severity]}${text}${RESET}` : text;
}

function summaryParts(summary: Record<Severity, number>): string[] {
  return SEVERITY_ORDER.filter((severity) => summary[severity] > 0).map((severity) => `${summary[severity]} ${severity}`);
}

export function verdictLine(payload: ReportPayload): string {
  const parts = summaryParts(payload.summary);
  if (payload.summary.high > 0) {
    return `verdict: HIGH severity findings present - ${parts.join(", ")}`;
  }
  if (parts.length === 0) {
    return "verdict: clean - no XS-Leak surface findings";
  }
  return `verdict: no HIGH findings - ${parts.join(", ")}`;
}

export function formatReport(payload: ReportPayload, color = false): string {
  const out: string[] = [];
  out.push(`xsleak ${payload.version} ${payload.mode} report`);
  if (payload.source !== undefined) {
    out.push(`source: ${payload.source}`);
  } else {
    out.push(`target: ${payload.target}`);
  }
  if (payload.mode === "probe") {
    out.push(`request: ${payload.method} -> ${payload.status} ${payload.statusText}`);
  }
  const skipped = payload.skipped ?? [];
  const evaluated = payload.evaluatedChecks?.length ?? 0;
  out.push(`checks: ${evaluated} evaluated, ${payload.findings.length} finding(s)` + (skipped.length > 0 ? `, ${skipped.length} skipped` : ""));
  for (const entry of skipped) {
    out.push(`skipped: ${entry.id} (${entry.reason})`);
  }
  out.push("");
  for (const item of payload.findings) {
    out.push(paint(`[${item.severity}] ${item.check} - ${item.title}`, item.severity, color));
    out.push(`    ${item.detail}`);
    for (const line of item.evidence) {
      out.push(`    evidence: ${line}`);
    }
    const technique = techniqueSummary(item.check);
    if (technique !== null) {
      out.push(`    technique: ${technique.id} - ${technique.title} (${technique.severity})`);
    }
    out.push("");
  }
  out.push(verdictLine(payload));
  return out.join("\n") + "\n";
}

function techniqueSummary(id: string): Technique | null {
  return listTechniques().find((technique) => technique.id === id) ?? null;
}

export function formatJson(payload: ReportPayload): string {
  return JSON.stringify(payload, null, 2) + "\n";
}

export function formatTechniques(version: string): string {
  const out: string[] = [];
  const techniques = listTechniques();
  out.push(`xsleak ${version} technique registry - ${techniques.length} entries`);
  out.push("");
  for (const technique of techniques) {
    out.push(`${technique.id} [${technique.severity}] requires: ${technique.headers.join(", ")}`);
    out.push(`    ${technique.title}`);
    out.push(`    ${technique.description}`);
    out.push(`    refs: ${technique.references.join("  ")}`);
    out.push("");
  }
  return out.join("\n").trimEnd() + "\n";
}

export function formatTechniquesJson(version: string): string {
  return JSON.stringify({ tool: "xsleak", version, mode: "techniques", techniques: listTechniques() }, null, 2) + "\n";
}
