import { readFileSync, writeFileSync } from "node:fs";
import { fetchWithOrigin, fetchMissingPath, probeTarget } from "../lib/fetcher.ts";
import { HeaderBlock, HeaderParseError } from "../lib/headers.ts";
import { parseAllSetCookie } from "../lib/cookies.ts";
import { summarizeFindings, runChecks, verdictExitCode, listCheckIds, type CheckContext, type CheckRun, type Finding } from "../lib/verdict.ts";
import { formatJson, formatReport, formatTechniques, formatTechniquesJson, verdictLine, type ReportPayload } from "../lib/report.ts";

export const VERSION = "0.1.0";
const DEFAULT_TIMEOUT_SECONDS = 10;

class UsageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UsageError";
  }
}

const USAGE = `xsleak ${VERSION} - XS-Leak surface auditor for authorized web testing

Usage:
  xsleak probe <url> [--checks <csv>] [-t <seconds>] [--json] [-o <file>] [-q] [-nc]
      Fetch the target (HEAD with GET fallback), run the surface checks and print a
      verdict report. Exits 1 when any HIGH severity finding is reported.
  xsleak techniques [--json]
      Print the XS-Leak technique registry.
  xsleak headers -f <saved-headers.txt> [--checks <csv>] [--json] [-o <file>] [-q] [-nc]
      Audit a saved header block (optional "HTTP/1.1 200 OK" status line plus
      "Name: value" lines). Network-only checks are skipped offline.
  xsleak -h | --help
      Show this help.
  xsleak -version | --version
      Print the version.

Flags:
  --checks <csv>   Comma separated check ids (default: all).
  -t <seconds>     Per-request timeout for probe mode (default: 10).
  -f <file>        Saved header block for headers mode.
  --json           Machine readable JSON output (ignores -q).
  -o <file>        Write the report to a file instead of stdout.
  -q               Quiet: print only the final verdict line.
  -nc              Disable colored output.

Checks:
  ${listCheckIds().join(", ")}

Exit codes:
  0  clean or only lower severity findings
  1  at least one HIGH severity finding, or a runtime failure
  2  usage error
`;

export interface CliRun {
  code: number;
  stdout: string;
  stderr: string;
}

interface ParsedArgs {
  mode: string | null;
  positionals: string[];
  checks: string | null;
  timeout: number | null;
  file: string | null;
  json: boolean;
  output: string | null;
  quiet: boolean;
  noColor: boolean;
  help: boolean;
  version: boolean;
}

const VALUE_FLAGS: Record<string, "checks" | "timeout" | "output" | "file"> = {
  "--checks": "checks",
  "-t": "timeout",
  "--timeout": "timeout",
  "-o": "output",
  "--output": "output",
  "-f": "file",
  "--file": "file"
};
const BOOLEAN_FLAGS = new Set(["--json", "-q", "--quiet", "-nc", "--no-color"]);

function parseArgs(argv: string[]): ParsedArgs {
  const parsed: ParsedArgs = {
    mode: null, positionals: [], checks: null, timeout: null, file: null,
    json: false, output: null, quiet: false, noColor: false, help: false, version: false
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help" || arg === "help") {
      parsed.help = true;
      continue;
    }
    if (arg === "-version" || arg === "--version") {
      parsed.version = true;
      continue;
    }
    const valueKey = VALUE_FLAGS[arg];
    if (valueKey !== undefined) {
      const value = argv[i + 1];
      if (value === undefined || value === "") {
        throw new UsageError(`flag ${arg} requires a value`);
      }
      i += 1;
      if (valueKey === "timeout") {
        parsed.timeout = Number(value);
        if (!Number.isFinite(parsed.timeout) || parsed.timeout <= 0) {
          throw new UsageError(`flag ${arg} needs a positive number of seconds, got "${value}"`);
        }
      } else {
        parsed[valueKey] = value;
      }
      continue;
    }
    if (BOOLEAN_FLAGS.has(arg)) {
      if (arg === "--json") parsed.json = true;
      if (arg === "-q" || arg === "--quiet") parsed.quiet = true;
      if (arg === "-nc" || arg === "--no-color") parsed.noColor = true;
      continue;
    }
    if (arg.startsWith("-") && arg !== "-") {
      throw new UsageError(`unknown flag "${arg}"`);
    }
    if (parsed.mode === null) {
      parsed.mode = arg;
    } else {
      parsed.positionals.push(arg);
    }
  }
  return parsed;
}

function selectedChecks(parsed: ParsedArgs): string[] {
  if (parsed.checks === null) {
    return listCheckIds();
  }
  const requested = [...new Set(parsed.checks.split(",").map((token) => token.trim().toLowerCase()).filter((token) => token !== ""))];
  const unknown = requested.filter((token) => !listCheckIds().includes(token));
  if (unknown.length > 0) {
    throw new UsageError(`unknown check "${unknown[0]}", known checks: ${listCheckIds().join(", ")}`);
  }
  if (requested.length === 0) {
    throw new UsageError(`--checks needs at least one check id, known checks: ${listCheckIds().join(", ")}`);
  }
  return requested;
}

function payloadFor(mode: string, target: string, run: CheckRun, context: CheckContext): ReportPayload {
  return {
    tool: "xsleak",
    version: VERSION,
    mode,
    target,
    method: context.target.method,
    status: context.target.status,
    statusText: context.target.statusText,
    statusAssumed: context.target.headers.statusAssumed,
    findings: run.findings,
    summary: summarizeFindings(run.findings),
    exitCode: verdictExitCode(run.findings),
    evaluatedChecks: run.evaluated,
    skipped: run.skipped
  };
}

function emit(payload: ReportPayload, parsed: ParsedArgs, out: string[], jsonExtra: Record<string, unknown> = {}): void {
  const text = parsed.json
    ? formatJson({ ...jsonExtra, ...payload })
    : parsed.quiet
      ? verdictLine(payload)
      : formatReport(payload, !parsed.noColor && process.stdout.isTTY === true);
  if (parsed.output !== null) {
    writeFileSync(parsed.output, text);
    if (!parsed.quiet) {
      out.push(`wrote ${parsed.output}`);
    }
    return;
  }
  out.push(text.trimEnd());
}

async function probeMode(parsed: ParsedArgs, out: string[]): Promise<number> {
  const target = parsed.positionals[0];
  if (target === undefined) {
    throw new UsageError("probe mode requires a target URL");
  }
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(target);
  } catch {
    throw new UsageError(`invalid target URL "${target}"`);
  }
  if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
    throw new UsageError(`target URL must be http or https, got "${parsedUrl.protocol}"`);
  }
  const timeout = parsed.timeout ?? DEFAULT_TIMEOUT_SECONDS;
  const checks = selectedChecks(parsed);
  const response = await probeTarget(target, timeout);
  const context: CheckContext = {
    target: {
      url: target,
      finalUrl: response.finalUrl,
      status: response.status,
      statusText: response.statusText,
      method: response.method,
      headers: new HeaderBlock(response.headers.map(([name, value]) => ({ name, value })), response.status, response.statusText, false),
      cookies: parseAllSetCookie(response.setCookie),
      scheme: parsedUrl.protocol.replace(":", "")
    },
    net: {
      fetchWithOrigin: () => fetchWithOrigin(target, timeout),
      fetchMissingPath: (short: boolean) => fetchMissingPath(target, short, timeout)
    },
    offline: false
  };
  const run = await runChecks(context, checks);
  const payload = payloadFor("probe", target, run, context);
  emit(payload, parsed, out);
  return payload.exitCode;
}

async function headersMode(parsed: ParsedArgs, out: string[]): Promise<number> {
  if (parsed.file === null) {
    throw new UsageError("headers mode requires -f <saved-headers.txt>");
  }
  let text: string;
  try {
    text = readFileSync(parsed.file, "utf8");
  } catch (error) {
    throw new Error(`cannot read ${parsed.file}: ${error instanceof Error ? error.message : String(error)}`);
  }
  const block = HeaderBlock.parse(text);
  const checks = selectedChecks(parsed);
  const context: CheckContext = {
    target: {
      url: parsed.file,
      finalUrl: parsed.file,
      status: block.status,
      statusText: block.statusText,
      method: "saved",
      headers: block,
      cookies: parseAllSetCookie(block.getAll("set-cookie")),
      scheme: "http"
    },
    net: null,
    offline: true
  };
  const run = await runChecks(context, checks);
  const payload = payloadFor("headers", parsed.file, run, context);
  payload.source = parsed.file;
  emit(payload, parsed, out, { headers: block.entries });
  return payload.exitCode;
}

function techniquesMode(parsed: ParsedArgs, out: string[]): number {
  out.push(parsed.json ? formatTechniquesJson(VERSION) : formatTechniques(VERSION));
  return 0;
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export async function runCli(argv: string[]): Promise<CliRun> {
  const out: string[] = [];
  const err: string[] = [];
  const finish = (code: number): CliRun => ({
    code,
    stdout: out.length > 0 ? out.join("\n") + "\n" : "",
    stderr: err.length > 0 ? err.join("\n") + "\n" : ""
  });
  try {
    const parsed = parseArgs(argv);
    if (parsed.help) {
      out.push(USAGE);
      return finish(0);
    }
    if (parsed.version) {
      out.push(VERSION);
      return finish(0);
    }
    if (parsed.mode === null) {
      err.push(USAGE);
      return finish(2);
    }
    if (parsed.mode === "probe") {
      return finish(await probeMode(parsed, out));
    }
    if (parsed.mode === "headers") {
      return finish(await headersMode(parsed, out));
    }
    if (parsed.mode === "techniques") {
      return finish(techniquesMode(parsed, out));
    }
    throw new UsageError(`unknown mode "${parsed.mode}", expected probe, techniques or headers`);
  } catch (error) {
    err.push(`error: ${messageOf(error)}`);
    const usage = error instanceof UsageError || error instanceof HeaderParseError;
    return finish(usage ? 2 : 1);
  }
}

const entry = process.argv[1] ?? "";
if (entry.endsWith("xsleak.ts")) {
  runCli(process.argv.slice(2)).then((run) => {
    if (run.stdout.length > 0) {
      process.stdout.write(run.stdout);
    }
    if (run.stderr.length > 0) {
      process.stderr.write(run.stderr);
    }
    process.exitCode = run.code;
  });
}
