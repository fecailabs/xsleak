export interface CookieAttribute {
  name: string;
  value: string | null;
}

export interface ParsedCookie {
  raw: string;
  name: string;
  value: string;
  attributes: CookieAttribute[];
}

export function splitSetCookie(raw: string): string[] {
  const parts: string[] = [];
  let current = "";
  let quoted = false;
  for (const char of raw) {
    if (char === '"') {
      quoted = !quoted;
    }
    if (char === ";" && !quoted) {
      parts.push(current);
      current = "";
      continue;
    }
    current += char;
  }
  parts.push(current);
  return parts;
}

export function parseSetCookie(raw: string): ParsedCookie {
  const parts = splitSetCookie(raw);
  const pair = parts[0] ?? "";
  const equals = pair.indexOf("=");
  const name = (equals === -1 ? pair : pair.slice(0, equals)).trim();
  const value = equals === -1 ? "" : pair.slice(equals + 1).trim();
  const attributes: CookieAttribute[] = [];
  for (const part of parts.slice(1)) {
    const text = part.trim();
    if (text === "") {
      continue;
    }
    const idx = text.indexOf("=");
    const attrName = (idx === -1 ? text : text.slice(0, idx)).trim().toLowerCase();
    const attrValue = idx === -1 ? null : text.slice(idx + 1).trim();
    attributes.push({ name: attrName, value: attrValue });
  }
  return { raw: raw.trim(), name, value, attributes };
}

export function parseAllSetCookie(values: string[]): ParsedCookie[] {
  return values.map((value) => parseSetCookie(value));
}

export function attributeOf(cookie: ParsedCookie, name: string): CookieAttribute | null {
  return cookie.attributes.find((attr) => attr.name === name) ?? null;
}

export function hasAttribute(cookie: ParsedCookie, name: string): boolean {
  return attributeOf(cookie, name) !== null;
}

export function sameSiteOf(cookie: ParsedCookie): string | null {
  const attr = attributeOf(cookie, "samesite");
  if (attr === null) {
    return null;
  }
  return (attr.value ?? "").toLowerCase();
}

export function isSecure(cookie: ParsedCookie): boolean {
  return hasAttribute(cookie, "secure");
}

export function cookieLabel(cookie: ParsedCookie): string {
  return `${cookie.name}=${cookie.value}`;
}

export function cookieNames(cookies: ParsedCookie[]): string[] {
  return cookies.map((cookie) => cookie.name);
}
