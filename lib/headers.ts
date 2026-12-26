export class HeaderParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "HeaderParseError";
  }
}

export interface HeaderEntry {
  name: string;
  value: string;
}

const STATUS_LINE = /^HTTP\/(\S+)\s+(\d{3})(?:\s+(.*))?$/;
const TOKEN_FORBIDDEN = /\s/;

export class HeaderBlock {
  readonly entries: HeaderEntry[];
  readonly status: number;
  readonly statusText: string;
  readonly statusAssumed: boolean;

  constructor(entries: HeaderEntry[], status = 200, statusText = "", statusAssumed = true) {
    this.entries = entries;
    this.status = status;
    this.statusText = statusText;
    this.statusAssumed = statusAssumed;
  }

  static parse(text: string): HeaderBlock {
    const entries: HeaderEntry[] = [];
    let status = 200;
    let statusText = "";
    let statusAssumed = true;
    let sawEntry = false;
    for (const rawLine of text.split(/\r?\n/)) {
      if (rawLine.trim() === "") {
        continue;
      }
      const line = rawLine.trimEnd();
      const statusMatch = STATUS_LINE.exec(line);
      if (statusMatch !== null) {
        if (sawEntry) {
          throw new HeaderParseError(`status line must precede headers: "${line}"`);
        }
        status = Number(statusMatch[2]);
        statusText = (statusMatch[3] ?? "").trim();
        statusAssumed = false;
        continue;
      }
      if (line.startsWith(" ") || line.startsWith("\t")) {
        if (entries.length === 0) {
          throw new HeaderParseError(`continuation line without a preceding header: "${line}"`);
        }
        const last = entries[entries.length - 1];
        last.value = `${last.value} ${line.trim()}`;
        continue;
      }
      const colon = line.indexOf(":");
      if (colon <= 0) {
        throw new HeaderParseError(`malformed header line: "${line}"`);
      }
      const name = line.slice(0, colon).trim();
      if (name === "" || TOKEN_FORBIDDEN.test(name)) {
        throw new HeaderParseError(`malformed header name: "${name}"`);
      }
      entries.push({ name, value: line.slice(colon + 1).trim() });
      sawEntry = true;
    }
    return new HeaderBlock(entries, status, statusText, statusAssumed);
  }

  get(name: string): string | null {
    const lower = name.toLowerCase();
    const hit = this.entries.find((entry) => entry.name.toLowerCase() === lower);
    return hit === undefined ? null : hit.value;
  }

  getAll(name: string): string[] {
    const lower = name.toLowerCase();
    return this.entries.filter((entry) => entry.name.toLowerCase() === lower).map((entry) => entry.value);
  }

  has(name: string): boolean {
    return this.get(name) !== null;
  }
}
