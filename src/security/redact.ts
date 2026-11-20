/** Substituted for a provider credential in errors, bodies, and logs. */
export const REDACTED_TOKEN = "[REDACTED_ClassifiedToken]";

/**
 * Derived forms shorter than this are too easy to collide with ordinary text.
 * Exact copies are still removed at any non-zero length.
 */
const MIN_DERIVED = 8;

/** Matches the credential length cap. Longer values stay on the exact-copy path. */
const MAX_EXPANDED = 512;

/** Both sides of an inserted break must be at least this long. */
const MIN_GAP_PART = 8;

/** Head or tail fragment. Shorter slices include well-known key prefixes. */
const MIN_PARTIAL = 16;

/** Partials start only once a fragment is a real subset of the secret. */
const MIN_PARTIAL_SECRET = 24;

/**
 * Distinct characters required in a fragment. `ironcage-review-` has 11 and
 * must survive; a 16-character slice of a mixed credential clears 13.
 */
const MIN_PARTIAL_DISTINCT = 13;

const BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/** Breaks a log line or a JSON string is likely to insert once. */
const GAP_SEPARATORS: readonly string[] = ["...", "\r\n", "\\n", "\n", "\t", " "];

interface DecodedText {
  readonly plain: string;
  readonly rawEnd: (plainIndex: number) => number;
}

const identityDecoded = (text: string): DecodedText => ({
  plain: text,
  rawEnd: (plainIndex: number) => plainIndex + 1,
});

const finishDecode = (
  text: string,
  plain: readonly string[],
  ends: readonly number[],
): DecodedText => ({
  plain: plain.join(""),
  rawEnd: (plainIndex: number) => ends[plainIndex] ?? text.length,
});

const hexDigit = (char: string): number | null => {
  if (char.length !== 1) {
    return null;
  }
  const code = char.charCodeAt(0);
  if (code >= 48 && code <= 57) {
    return code - 48;
  }
  if (code >= 65 && code <= 70) {
    return code - 55;
  }
  if (code >= 97 && code <= 102) {
    return code - 87;
  }
  return null;
};

const readHex = (text: string, start: number, digits: number): number | null => {
  let value = 0;
  for (let offset = 0; offset < digits; offset += 1) {
    const digit = hexDigit(text.charAt(start + offset));
    if (digit === null) {
      return null;
    }
    value = value * 16 + digit;
  }
  return value;
};

const shortUnescape = (char: string): string | null => {
  switch (char) {
    case "b":
      return "\b";
    case "f":
      return "\f";
    case "n":
      return "\n";
    case "r":
      return "\r";
    case "t":
      return "\t";
    case "\\":
      return "\\";
    case '"':
      return '"';
    case "/":
      return "/";
    default:
      return null;
  }
};

/** One JSON-string unescape pass. Incomplete escapes stay literal. */
const decodeJsonEscapes = (text: string): DecodedText => {
  if (!text.includes("\\")) {
    return identityDecoded(text);
  }
  const plain: string[] = [];
  const ends: number[] = [];
  for (let index = 0; index < text.length; index += 1) {
    const current = text.charAt(index);
    if (current !== "\\") {
      plain.push(current);
      ends.push(index + 1);
      continue;
    }
    const next = text.charAt(index + 1);
    const hex = next === "u" ? readHex(text, index + 2, 4) : null;
    if (hex !== null) {
      plain.push(String.fromCharCode(hex));
      ends.push(index + 6);
      index += 5;
      continue;
    }
    const short = shortUnescape(next);
    if (short !== null) {
      plain.push(short);
      ends.push(index + 2);
      index += 1;
      continue;
    }
    plain.push(current);
    ends.push(index + 1);
  }
  return finishDecode(text, plain, ends);
};

/** Decode ASCII `%HH`. Bytes at or above 128 stay so UTF-8 sequences are not split. */
const decodePercent = (text: string): DecodedText => {
  if (!text.includes("%")) {
    return identityDecoded(text);
  }
  const plain: string[] = [];
  const ends: number[] = [];
  for (let index = 0; index < text.length; index += 1) {
    const current = text.charAt(index);
    if (current === "%") {
      const byte = readHex(text, index + 1, 2);
      if (byte !== null && byte < 128) {
        plain.push(String.fromCharCode(byte));
        ends.push(index + 3);
        index += 2;
        continue;
      }
    }
    plain.push(current);
    ends.push(index + 1);
  }
  return finishDecode(text, plain, ends);
};

const isAsciiPrintable = (value: string): boolean => {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code < 0x21 || code > 0x7e) {
      return false;
    }
  }
  return true;
};

const distinctCount = (value: string): number => {
  const seen = new Set<string>();
  for (let index = 0; index < value.length; index += 1) {
    seen.add(value.charAt(index));
  }
  return seen.size;
};

const bySpecificity = (left: string, right: string): number => {
  if (left.length !== right.length) {
    return right.length - left.length;
  }
  if (left < right) {
    return -1;
  }
  if (left > right) {
    return 1;
  }
  return 0;
};

const replaceNeedles = (text: string, needles: readonly string[]): string => {
  const ordered = [...needles].sort(bySpecificity);
  let redacted = text;
  for (const needle of ordered) {
    if (needle.length === 0) {
      continue;
    }
    redacted = redacted.split(needle).join(REDACTED_TOKEN);
  }
  return redacted;
};

const addDerived = (seen: Set<string>, value: string): void => {
  // One repeated character, such as plus signs from form-encoding spaces, is too broad.
  if (value.length < MIN_DERIVED || distinctCount(value) < 2) {
    return;
  }
  if (REDACTED_TOKEN.includes(value)) {
    return;
  }
  seen.add(value);
};

const lowerPercent = (value: string): string =>
  value.replace(/%[0-9A-F]{2}/g, (hex) => hex.toLowerCase());

const encodeReserved = (encoded: string): string =>
  encoded
    .replaceAll("!", "%21")
    .replaceAll("'", "%27")
    .replaceAll("(", "%28")
    .replaceAll(")", "%29")
    .replaceAll("*", "%2A")
    .replaceAll("~", "%7E");

const jsonContent = (value: string): string => {
  const quoted = JSON.stringify(value);
  if (quoted.startsWith('"') && quoted.endsWith('"') && quoted.length >= 2) {
    return quoted.slice(1, -1);
  }
  return value;
};

const unicodeEscape = (value: string, upper: boolean): string => {
  let out = "";
  for (let index = 0; index < value.length; index += 1) {
    const hex = value.charCodeAt(index).toString(16).padStart(4, "0");
    out += `\\u${upper ? hex.toUpperCase() : hex}`;
  }
  return out;
};

const pushUtf8 = (bytes: number[], point: number): void => {
  if (point <= 0x7f) {
    bytes.push(point);
    return;
  }
  if (point <= 0x7ff) {
    bytes.push(0xc0 + Math.floor(point / 0x40), 0x80 + (point % 0x40));
    return;
  }
  if (point <= 0xffff) {
    bytes.push(
      0xe0 + Math.floor(point / 0x1000),
      0x80 + (Math.floor(point / 0x40) % 0x40),
      0x80 + (point % 0x40),
    );
    return;
  }
  bytes.push(
    0xf0 + Math.floor(point / 0x40000),
    0x80 + (Math.floor(point / 0x1000) % 0x40),
    0x80 + (Math.floor(point / 0x40) % 0x40),
    0x80 + (point % 0x40),
  );
};

const utf8Bytes = (value: string): number[] => {
  const bytes: number[] = [];
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        pushUtf8(bytes, 0x10000 + (code - 0xd800) * 0x400 + (next - 0xdc00));
        index += 1;
        continue;
      }
      pushUtf8(bytes, 0xfffd);
      continue;
    }
    if (code >= 0xdc00 && code <= 0xdfff) {
      pushUtf8(bytes, 0xfffd);
      continue;
    }
    pushUtf8(bytes, code);
  }
  return bytes;
};

const base64Encode = (value: string): string => {
  const bytes = utf8Bytes(value);
  let out = "";
  for (let index = 0; index < bytes.length; index += 3) {
    const first = bytes[index] ?? 0;
    const second = bytes[index + 1];
    const third = bytes[index + 2];
    const triple = first * 0x10000 + (second ?? 0) * 0x100 + (third ?? 0);
    out += BASE64_ALPHABET.charAt(Math.floor(triple / 0x40000) % 64);
    out += BASE64_ALPHABET.charAt(Math.floor(triple / 0x1000) % 64);
    out += second === undefined ? "=" : BASE64_ALPHABET.charAt(Math.floor(triple / 0x40) % 64);
    out += third === undefined ? "=" : BASE64_ALPHABET.charAt(triple % 64);
  }
  return out;
};

const base64Url = (encoded: string): string =>
  encoded.replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");

const addUrlForms = (seen: Set<string>, value: string): void => {
  const encoded = encodeURIComponent(value);
  const strict = encodeReserved(encoded);
  const form = encoded.replaceAll("%20", "+");
  const doubled = encodeURIComponent(encoded);
  for (const formValue of [encoded, strict, form, doubled]) {
    addDerived(seen, formValue);
    addDerived(seen, lowerPercent(formValue));
  }
};

const addJsonForms = (seen: Set<string>, value: string): void => {
  const json = jsonContent(value);
  addDerived(seen, json);
  addDerived(seen, json.replaceAll("/", "\\/"));
  addDerived(seen, unicodeEscape(value, false));
  addDerived(seen, unicodeEscape(value, true));
  addDerived(seen, encodeURIComponent(json));
};

const addBase64Forms = (seen: Set<string>, value: string): void => {
  const encoded = base64Encode(value);
  addDerived(seen, encoded);
  addDerived(seen, base64Url(encoded));
  addDerived(seen, encoded.replaceAll("=", ""));
  if (encoded.includes("+") || encoded.includes("/") || encoded.includes("=")) {
    const url = encodeURIComponent(encoded);
    addDerived(seen, url);
    addDerived(seen, lowerPercent(url));
  }
};

const fullNeedles = (value: string): readonly string[] => {
  const seen = new Set<string>([value]);
  if (value.length < MIN_DERIVED || value.length > MAX_EXPANDED) {
    return [value];
  }
  addUrlForms(seen, value);
  addJsonForms(seen, value);
  addBase64Forms(seen, value);
  return [...seen];
};

const matchSingleGap = (plain: string, start: number, value: string): number | null => {
  if (!plain.startsWith(value.slice(0, MIN_GAP_PART), start)) {
    return null;
  }
  const limit = value.length - MIN_GAP_PART;
  let matched = MIN_GAP_PART;
  while (matched <= limit) {
    const at = start + matched;
    const rest = value.slice(matched);
    for (const separator of GAP_SEPARATORS) {
      if (plain.startsWith(separator, at) && plain.startsWith(rest, at + separator.length)) {
        return at + separator.length + rest.length;
      }
    }
    if (matched === limit || !plain.startsWith(value.charAt(matched), at)) {
      return null;
    }
    matched += 1;
  }
  return null;
};

const isGapCandidate = (value: string): boolean =>
  value.length >= MIN_GAP_PART * 2 && isAsciiPrintable(value);

const redactPlainMatches = (text: string, decoded: DecodedText, needle: string): string => {
  if (needle.length === 0 || !decoded.plain.includes(needle)) {
    return text;
  }
  let plainCursor = 0;
  let rawCursor = 0;
  let out = "";
  while (plainCursor < decoded.plain.length) {
    const found = decoded.plain.indexOf(needle, plainCursor);
    if (found === -1) {
      break;
    }
    const start = found === 0 ? 0 : decoded.rawEnd(found - 1);
    const end = decoded.rawEnd(found + needle.length - 1);
    if (start < rawCursor || end < start) {
      plainCursor = found + 1;
      continue;
    }
    out += text.slice(rawCursor, start);
    out += REDACTED_TOKEN;
    rawCursor = end;
    plainCursor = found + needle.length;
  }
  return out + text.slice(rawCursor);
};

const redactPlainGaps = (text: string, decoded: DecodedText, value: string): string => {
  if (!isGapCandidate(value)) {
    return text;
  }
  const anchor = value.slice(0, MIN_GAP_PART);
  if (REDACTED_TOKEN.includes(anchor)) {
    return text;
  }
  let plainCursor = 0;
  let rawCursor = 0;
  let out = "";
  while (plainCursor < decoded.plain.length) {
    const found = decoded.plain.indexOf(anchor, plainCursor);
    if (found === -1) {
      break;
    }
    const plainEnd = matchSingleGap(decoded.plain, found, value);
    if (plainEnd === null) {
      plainCursor = found + 1;
      continue;
    }
    const start = found === 0 ? 0 : decoded.rawEnd(found - 1);
    const end = decoded.rawEnd(plainEnd - 1);
    if (start < rawCursor || end < start) {
      plainCursor = found + 1;
      continue;
    }
    out += text.slice(rawCursor, start);
    out += REDACTED_TOKEN;
    rawCursor = end;
    plainCursor = plainEnd;
  }
  return out + text.slice(rawCursor);
};

const extraGapTargets = (value: string): readonly string[] => {
  if (value.length < MIN_DERIVED || value.length > MAX_EXPANDED) {
    return [];
  }
  const encoded = base64Encode(value);
  const candidates = [encodeURIComponent(value), jsonContent(value), encoded, base64Url(encoded)];
  const targets: string[] = [];
  for (const candidate of candidates) {
    if (candidate === value || !isGapCandidate(candidate) || targets.includes(candidate)) {
      continue;
    }
    targets.push(candidate);
  }
  return targets;
};

const redactGaps = (text: string, value: string): string => {
  let redacted = text;
  if (isGapCandidate(value)) {
    redacted = redactPlainGaps(redacted, decodeJsonEscapes(redacted), value);
    redacted = redactPlainGaps(redacted, decodePercent(redacted), value);
  }
  for (const target of extraGapTargets(value)) {
    redacted = redactPlainGaps(redacted, decodeJsonEscapes(redacted), target);
  }
  return redacted;
};

const isUsefulFragment = (fragment: string): boolean =>
  fragment.length >= MIN_PARTIAL &&
  distinctCount(fragment) >= MIN_PARTIAL_DISTINCT &&
  !REDACTED_TOKEN.includes(fragment);

const partialFragments = (value: string): readonly string[] => {
  if (value.length < MIN_PARTIAL_SECRET || !isAsciiPrintable(value)) {
    return [];
  }
  const fragmentLength = Math.max(MIN_PARTIAL, Math.floor(value.length / 2));
  if (fragmentLength >= value.length) {
    return [];
  }
  const head = value.slice(0, fragmentLength);
  const tail = value.slice(value.length - fragmentLength);
  const fragments: string[] = [];
  if (isUsefulFragment(head)) {
    fragments.push(head);
  }
  if (tail !== head && isUsefulFragment(tail)) {
    fragments.push(tail);
  }
  return fragments;
};

const redactPartials = (text: string, value: string): string => {
  const fragments = partialFragments(value);
  let redacted = replaceNeedles(text, fragments);
  for (const fragment of fragments) {
    redacted = redactPlainMatches(redacted, decodeJsonEscapes(redacted), fragment);
    redacted = redactPlainMatches(redacted, decodePercent(redacted), fragment);
  }
  return redacted;
};

/**
 * Remove a credential from text that might be printed.
 *
 * Exact copies are always removed. An empty value is returned unchanged.
 * At 8 characters or more, URL encoding (including a second pass, form
 * `+` for spaces, and reserved characters), JSON escapes, and base64
 * (standard and url-safe) are removed too. A JSON or percent encoding that
 * escapes only some characters is decoded and matched. One inserted break
 * (newline, CRLF, tab, space, ellipsis, or a JSON newline) is removed when
 * both sides are at least 8 characters. A head or tail of at least 16
 * characters with at least 13 distinct characters is removed when the value
 * is at least 24 characters. Shorter or low-diversity slices are kept.
 */
export const redactSecret = (text: string, value: string): string => {
  if (value.length === 0 || text.length === 0) {
    return text;
  }
  const withNeedles = replaceNeedles(text, fullNeedles(value));
  if (value.length < MIN_DERIVED) {
    return withNeedles;
  }
  const withJson = redactPlainMatches(withNeedles, decodeJsonEscapes(withNeedles), value);
  const withUrl = redactPlainMatches(withJson, decodePercent(withJson), value);
  return redactPartials(redactGaps(withUrl, value), value);
};
