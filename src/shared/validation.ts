import { Effect, Option, SchemaGetter, type Schema } from "effect";
import {
  hasOwn,
  hasUnsafeDescriptors,
  isForbiddenObjectKey,
  isPlainArray,
  isPlainObject,
  isSafePlainObject,
} from "./type-guards.js";

export {
  hasOwn,
  hasUnsafeDescriptors,
  isForbiddenObjectKey,
  isPlainArray,
  isPlainObject,
  isSafePlainObject,
};

export const GEMINI_API_BASE_URL = "https://generativelanguage.googleapis.com/v1beta";

const hasAsciiControlChar = (value: string): boolean => {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      return true;
    }
  }
  return false;
};

const isPrivateIpv4Octets = (a: number, b: number, c: number): boolean => {
  if (a === 0 || a === 10 || a === 127 || a >= 224) {
    return true;
  }
  if (a === 100 && b >= 64 && b <= 127) {
    return true;
  }
  if (a === 169 && b === 254) {
    return true;
  }
  if (a === 172 && b >= 16 && b <= 31) {
    return true;
  }
  if (
    (a === 192 && b === 0 && (c === 0 || c === 2)) ||
    (a === 192 && b === 88 && c === 99) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113)
  ) {
    return true;
  }
  if (a === 192 && b === 168) {
    return true;
  }
  return a === 198 && (b === 18 || b === 19);
};

const isPrivateIpv4 = (host: string): boolean => {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (match === null) {
    return false;
  }
  const a = Number(match[1]);
  const b = Number(match[2]);
  const c = Number(match[3]);
  const d = Number(match[4]);
  if (a > 255 || b > 255 || c > 255 || d > 255) {
    return true;
  }
  return isPrivateIpv4Octets(a, b, c);
};

const expandEmbeddedIpv4Group = (groups: readonly string[]): readonly string[] | null => {
  const last = groups.at(-1);
  if (last === undefined || !last.includes(".")) {
    return groups;
  }
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(last);
  if (match === null) {
    return null;
  }
  const octets = [Number(match[1]), Number(match[2]), Number(match[3]), Number(match[4])];
  if (octets.some((o) => o > 255)) {
    return null;
  }
  const hi = (((octets[0] ?? 0) << 8) | (octets[1] ?? 0)).toString(16);
  const lo = (((octets[2] ?? 0) << 8) | (octets[3] ?? 0)).toString(16);
  return [...groups.slice(0, -1), hi, lo];
};

const parseIpv6Hextets = (inner: string): readonly number[] | null => {
  const halves = inner.split("::");
  if (halves.length > 2) {
    return null;
  }
  const rawLeft = halves[0] !== undefined && halves[0].length > 0 ? halves[0].split(":") : [];
  const rawRight = halves[1] !== undefined && halves[1].length > 0 ? halves[1].split(":") : [];
  if (rawLeft.some((g) => g.includes("."))) {
    return null;
  }
  const right = expandEmbeddedIpv4Group(rawRight);
  if (right === null) {
    return null;
  }
  const missing = 8 - (rawLeft.length + right.length);
  if ((halves.length === 1 && missing !== 0) || (halves.length === 2 && missing < 1)) {
    return null;
  }
  const groups = [...rawLeft, ...Array.from({ length: missing }, () => "0"), ...right];
  const out: number[] = [];
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) {
      return null;
    }
    out.push(Number.parseInt(g, 16));
  }
  return out.length === 8 ? out : null;
};

const isPrivateIpv6 = (rawHost: string): boolean => {
  if (!rawHost.startsWith("[") || !rawHost.endsWith("]")) {
    return false;
  }
  const h = parseIpv6Hextets(rawHost.slice(1, -1).toLowerCase());
  if (h === null) {
    return true;
  }
  const [h0, h1, h2, h3, h4, h5, h6, h7] = [
    h[0] ?? 0,
    h[1] ?? 0,
    h[2] ?? 0,
    h[3] ?? 0,
    h[4] ?? 0,
    h[5] ?? 0,
    h[6] ?? 0,
    h[7] ?? 0,
  ];
  const allZeroPrefix5 = h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0;
  if (allZeroPrefix5 && h5 === 0 && h6 === 0 && (h7 === 0 || h7 === 1)) {
    return true;
  }
  // Link-local fe80::/10, site-local fec0::/10, ULA fc00::/7, multicast ff00::/8
  if ((h0 & 0xffc0) === 0xfe80 || (h0 & 0xffc0) === 0xfec0 || (h0 & 0xfe00) === 0xfc00 || (h0 & 0xff00) === 0xff00) {
    return true;
  }
  // Local-use NAT64 (64:ff9b:1::/48), 6to4 (2002::/16), discard-only (100::/64), Teredo (2001::/32), doc (2001:db8::/32, 3fff::/20)
  if (
    (h0 === 0x0064 && h1 === 0xff9b && h2 === 0x0001) ||
    h0 === 0x2002 ||
    (h0 === 0x0100 && h1 === 0 && h2 === 0 && h3 === 0) ||
    (h0 === 0x2001 && (h1 === 0 || h1 === 0x0db8)) ||
    (h0 === 0x3fff && (h1 & 0xf000) === 0)
  ) {
    return true;
  }
  const embeddedIpv4Private = isPrivateIpv4Octets(h6 >> 8, h6 & 0xff, h7 >> 8);
  // IPv4-mapped (::ffff:0:0/96), IPv4-compatible (::/96), IPv4-translated (::ffff:0:0:0/96), NAT64 (64:ff9b::/96)
  const isMappedOrCompat = allZeroPrefix5 && (h5 === 0xffff || h5 === 0);
  const isTranslated = h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0xffff && h5 === 0;
  const isNat64 = h0 === 0x0064 && h1 === 0xff9b && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0;
  return (isMappedOrCompat || isTranslated || isNat64) && embeddedIpv4Private;
};

const isInternalHost = (hostname: string): boolean => {
  const normalized = hostname.toLowerCase().replace(/\.+$/, "");
  if (normalized.length === 0) {
    return true;
  }
  if (normalized.startsWith("[")) {
    return isPrivateIpv6(normalized);
  }
  if (isPrivateIpv4(normalized)) {
    return true;
  }
  if (
    !normalized.includes(".") ||
    normalized === "localhost" ||
    normalized === "localhost.localdomain" ||
    normalized === "home.arpa" ||
    normalized.endsWith(".localhost") ||
    normalized.endsWith(".localhost.localdomain") ||
    normalized.endsWith(".home.arpa") ||
    normalized.endsWith(".internal") ||
    normalized.endsWith(".local")
  ) {
    return true;
  }
  return false;
};

/**
 * Parse JSON into Effect's `MutableJson` without `any`.
 * Fails with a fixed string so untrusted input cannot leak into error text.
 */
export const parseStrictJson = (
  text: string,
  failureMessage: string,
): Effect.Effect<Schema.MutableJson, string> =>
  SchemaGetter.run(SchemaGetter.parseJson(), Option.some(text), {}).pipe(
    Effect.mapError(() => failureMessage),
    Effect.flatMap((parsed) =>
      Option.isNone(parsed) ? Effect.fail(failureMessage) : Effect.succeed(parsed.value),
    ),
  );

/**
 * Parse and validate an HTTPS URL with no ASCII control chars or embedded credentials.
 * Returns the normalized `URL` object.
 */
export const parseHttpsUrl = (raw: string, label: string): Effect.Effect<URL, string> => {
  if (hasAsciiControlChar(raw)) {
    return Effect.fail(`${label} must not contain control characters`);
  }
  return Effect.try({
    try: () => new URL(raw),
    catch: () => `${label} is not a valid URL`,
  }).pipe(
    Effect.flatMap((url) => {
      if (url.protocol !== "https:") {
        return Effect.fail(`${label} must use https`);
      }
      if (url.username.length > 0 || url.password.length > 0) {
        return Effect.fail(`${label} must not contain credentials`);
      }
      if (url.hostname.length === 0) {
        return Effect.fail(`${label} must include a host`);
      }
      return Effect.succeed(url);
    }),
  );
};

/** Returns true when `address` (bracketed or unbracketed IPv4/IPv6) is non-public. */
export const isNonPublicIpAddress = (rawAddress: string): boolean => {
  const trimmed = rawAddress.trim().toLowerCase();
  const unwrapped =
    trimmed.startsWith("[") && trimmed.endsWith("]") ? trimmed.slice(1, -1) : trimmed;
  if (unwrapped.length === 0 || unwrapped.includes("%")) {
    return true;
  }
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(unwrapped)) {
    return isPrivateIpv4(unwrapped);
  }
  return isPrivateIpv6(`[${unwrapped}]`);
};

/** Parse an HTTPS URL and reject loopback, private, link-local, doc, or internal hosts. */
export const parsePublicHttpsUrl = (raw: string, label: string): Effect.Effect<URL, string> =>
  parseHttpsUrl(raw, label).pipe(
    Effect.flatMap((url) =>
      isInternalHost(url.hostname)
        ? Effect.fail(`${label} must target a public host`)
        : Effect.succeed(url),
    ),
  );

export interface UntrustedRenderResult {
  readonly rendered: string;
  readonly hasStealthUnicode: boolean;
  readonly stealthCodePoints: readonly string[];
}

const STEALTH_UNICODE_RE =
  /[\p{Bidi_Control}\p{Cf}\p{Default_Ignorable_Code_Point}\p{Mn}\p{Me}]/u;

const LOOKALIKE_CODEPOINTS = new Set([
  0x180e, 0x2044, 0x2215, 0x2329, 0x232a, 0x27e8, 0x27e9, 0x3008, 0x3009, 0x2039, 0x203a,
  0x00ab, 0x00bb, 0xfe64, 0xfe65,
]);

const isStealthOrConfusable = (ch: string, cp: number): boolean => {
  if ((cp <= 0x1f && cp !== 0x09 && cp !== 0x0a && cp !== 0x0d) || (cp >= 0x7f && cp <= 0x9f)) {
    return true;
  }
  if (cp >= 0xd800 && cp <= 0xdfff) {
    return true;
  }
  if (LOOKALIKE_CODEPOINTS.has(cp)) {
    return true;
  }
  if ((cp >= 0xff01 && cp <= 0xff60) || (cp >= 0xffe0 && cp <= 0xffee)) {
    return true;
  }
  if (
    (cp >= 0x0370 && cp <= 0x03ff) ||
    (cp >= 0x0400 && cp <= 0x052f) ||
    (cp >= 0x0530 && cp <= 0x058f) ||
    (cp >= 0x13a0 && cp <= 0x13ff) ||
    (cp >= 0x1f00 && cp <= 0x1fff) ||
    (cp >= 0xab70 && cp <= 0xabbf) ||
    (cp >= 0x1d400 && cp <= 0x1d7ff)
  ) {
    return true;
  }
  return STEALTH_UNICODE_RE.test(ch);
};

const formatEscape = (cp: number): string =>
  `&#x${cp.toString(16).toUpperCase().padStart(4, "0")};`;

const formatCodePointLabel = (cp: number): string =>
  `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`;

const fillRandomValues: (array: Uint8Array<ArrayBuffer>) => Uint8Array<ArrayBuffer> =
  crypto.getRandomValues.bind(crypto);
Object.freeze(fillRandomValues);

/** Mint a 128-bit random hex nonce for per-run untrusted boundary tags. */
export const mintBoundaryNonce = (): string => {
  const bytes = new Uint8Array(16);
  fillRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
};

/**
 * Render untrusted text without destructive NFKC or invisible-char stripping:
 * escapes `&` first as `&amp;`, `<` / `>` as `&lt;` / `&gt;`, and replaces
 * stealth, bidi, combining, default-ignorable, control, or confusable
 * characters with unambiguous `&#xXXXX;` character references while preserving
 * normal code text verbatim.
 */
export const renderUntrustedDiffContent = (text: string): UntrustedRenderResult => {
  const out: string[] = [];
  const stealth: string[] = [];
  const seen = new Set<string>();
  for (const ch of text) {
    if (ch === "&") {
      out.push("&amp;");
      continue;
    }
    if (ch === "<") {
      out.push("&lt;");
      continue;
    }
    if (ch === ">") {
      out.push("&gt;");
      continue;
    }
    const cp = ch.codePointAt(0);
    if (cp !== undefined && isStealthOrConfusable(ch, cp)) {
      out.push(formatEscape(cp));
      const label = formatCodePointLabel(cp);
      if (!seen.has(label)) {
        seen.add(label);
        if (stealth.length < 8) {
          stealth.push(label);
        }
      }
      continue;
    }
    out.push(ch);
  }
  return {
    rendered: out.join(""),
    hasStealthUnicode: stealth.length > 0,
    stealthCodePoints: stealth,
  };
};

/** Escape untrusted `<`/`>` delimiters and stealth/confusable Unicode without NFKC rewriting. */
export const neutralizeUntrustedDelimiters = (text: string): string =>
  renderUntrustedDiffContent(text).rendered;
