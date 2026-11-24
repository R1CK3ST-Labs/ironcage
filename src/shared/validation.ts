import { Effect, Option, SchemaGetter, type Schema } from "effect";

export const GEMINI_API_BASE_URL = "https://generativelanguage.googleapis.com/v1beta";

const FORBIDDEN_OBJECT_KEYS = new Set(["__proto__", "constructor", "prototype"]);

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
  if (a === 192 && b === 0 && c === 0) {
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

const parseIpv6Hextets = (inner: string): readonly number[] | null => {
  const halves = inner.split("::");
  if (halves.length > 2) {
    return null;
  }
  const left = halves[0] !== undefined && halves[0].length > 0 ? halves[0].split(":") : [];
  const right = halves[1] !== undefined && halves[1].length > 0 ? halves[1].split(":") : [];
  const missing = 8 - (left.length + right.length);
  if ((halves.length === 1 && missing !== 0) || (halves.length === 2 && missing < 1)) {
    return null;
  }
  const groups = [...left, ...Array.from({ length: missing }, () => "0"), ...right];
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
  // Local-use NAT64 (64:ff9b:1::/48), 6to4 (2002::/16), discard-only (100::/64), Teredo (2001::/32), doc (2001:db8::/32)
  if (
    (h0 === 0x0064 && h1 === 0xff9b && h2 === 0x0001) ||
    h0 === 0x2002 ||
    (h0 === 0x0100 && h1 === 0 && h2 === 0 && h3 === 0) ||
    (h0 === 0x2001 && (h1 === 0 || h1 === 0x0db8))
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

/** Safe own-property check without trusting prototype chains. */
export const hasOwn = (obj: object, key: string): boolean =>
  Object.prototype.hasOwnProperty.call(obj, key);

/** Returns true for prototype-pollution hazard keys. */
export const isForbiddenObjectKey = (key: string): boolean =>
  FORBIDDEN_OBJECT_KEYS.has(key);

/** Returns true if `value` is a plain object (`Object.prototype` or `null` prototype). */
export const isPlainObject = (value: unknown): value is object => {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
};

/** Returns true if `value` is a standard `Array` with `Array.prototype`. */
export const isPlainArray = (value: unknown): value is readonly unknown[] =>
  Array.isArray(value) && Object.getPrototypeOf(value) === Array.prototype;

/** Rejects objects with own `toJSON` hooks or getter/setter descriptors. */
export const hasUnsafeDescriptors = (obj: object): boolean => {
  if (hasOwn(obj, "toJSON")) {
    return true;
  }
  for (const desc of Object.values(Object.getOwnPropertyDescriptors(obj))) {
    if (desc.get !== undefined || desc.set !== undefined) {
      return true;
    }
  }
  return false;
};

/** Plain object with no own `toJSON` hook or accessor descriptors. */
export const isSafePlainObject = (value: unknown): value is object =>
  isPlainObject(value) && !hasUnsafeDescriptors(value);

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

/**
 * Parse an HTTPS URL and reject loopback, private, link-local, single-label,
 * or internal metadata hosts to prevent SSRF on untrusted media URIs.
 */
export const parsePublicHttpsUrl = (raw: string, label: string): Effect.Effect<URL, string> =>
  parseHttpsUrl(raw, label).pipe(
    Effect.flatMap((url) =>
      isInternalHost(url.hostname)
        ? Effect.fail(`${label} must target a public host`)
        : Effect.succeed(url),
    ),
  );
