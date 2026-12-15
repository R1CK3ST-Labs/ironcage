/** Substituted for a provider credential in errors, bodies, and logs. */
export const REDACTED_TOKEN = "[REDACTED_ClassifiedToken]";

const encodeUriComponentPrimordial = encodeURIComponent;
const jsonStringifyPrimordial = JSON.stringify;

/**
 * Derived forms shorter than this are too easy to collide with ordinary text.
 * Exact copies are still removed at any non-zero length.
 */
const MIN_DERIVED = 8;

/**
 * Derived encodings are still built past the 512-character credential cap.
 * Above this, only the exact value is removed.
 */
const MAX_EXPANDED = 8192;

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

/** Breaks a log line or a JSON string is likely to insert. Longer breaks are tried first. */
const GAP_SEPARATORS: readonly string[] = ["...", "\r\n", "\\n", "\n", "\r", "\t", " "];

interface DecodedText {
  readonly plain: string;
  readonly rawStart: (plainIndex: number) => number;
  readonly rawEnd: (plainIndex: number) => number;
}

interface Span {
  readonly start: number;
  readonly end: number;
}

const identityDecoded = (text: string): DecodedText => ({
  plain: text,
  rawStart: (plainIndex: number) => plainIndex,
  rawEnd: (plainIndex: number) => plainIndex + 1,
});

const finishDecode = (
  text: string,
  plain: readonly string[],
  starts: readonly number[],
  ends: readonly number[],
): DecodedText => ({
  plain: plain.join(""),
  rawStart: (plainIndex: number) => (plainIndex < 0 ? 0 : (starts.at(plainIndex) ?? 0)),
  rawEnd: (plainIndex: number) => (plainIndex < 0 ? text.length : (ends.at(plainIndex) ?? text.length)),
});

const composeDecoded = (outer: DecodedText, inner: DecodedText): DecodedText => ({
  plain: inner.plain,
  rawStart: (plainIndex: number) => outer.rawStart(inner.rawStart(plainIndex)),
  rawEnd: (plainIndex: number) => {
    const innerEnd = inner.rawEnd(plainIndex);
    if (innerEnd <= 0) {
      return outer.rawStart(0);
    }
    return outer.rawEnd(innerEnd - 1);
  },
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
  const starts: number[] = [];
  const ends: number[] = [];
  for (let index = 0; index < text.length; index += 1) {
    const current = text.charAt(index);
    if (current !== "\\") {
      plain.push(current);
      starts.push(index);
      ends.push(index + 1);
      continue;
    }
    const next = text.charAt(index + 1);
    const hex = next === "u" ? readHex(text, index + 2, 4) : null;
    if (hex !== null) {
      plain.push(String.fromCharCode(hex));
      starts.push(index);
      ends.push(index + 6);
      index += 5;
      continue;
    }
    const short = shortUnescape(next);
    if (short !== null) {
      plain.push(short);
      starts.push(index);
      ends.push(index + 2);
      index += 1;
      continue;
    }
    plain.push(current);
    starts.push(index);
    ends.push(index + 1);
  }
  return finishDecode(text, plain, starts, ends);
};

/** Decode ASCII `%HH`. Bytes at or above 128 stay so UTF-8 sequences are not split. */
const decodePercent = (text: string): DecodedText => {
  if (!text.includes("%")) {
    return identityDecoded(text);
  }
  const plain: string[] = [];
  const starts: number[] = [];
  const ends: number[] = [];
  for (let index = 0; index < text.length; index += 1) {
    const current = text.charAt(index);
    if (current === "%") {
      const byte = readHex(text, index + 1, 2);
      if (byte !== null && byte < 128) {
        plain.push(String.fromCharCode(byte));
        starts.push(index);
        ends.push(index + 3);
        index += 2;
        continue;
      }
    }
    plain.push(current);
    starts.push(index);
    ends.push(index + 1);
  }
  return finishDecode(text, plain, starts, ends);
};

/**
 * Format, default-ignorable, control, and separator characters. A plain
 * U+0020 space and the line breaks stay out of this set so they keep the
 * separator path below.
 */
const IGNORABLE = /\p{Default_Ignorable_Code_Point}|\p{Cf}|\p{Cc}|\p{Z}/u;

const isLineBreakControl = (code: number): boolean =>
  code === 0x09 ||
  code === 0x0a ||
  code === 0x0b ||
  code === 0x0c ||
  code === 0x0d ||
  code === 0x85;

const isPropertyStrip = (char: string, code: number): boolean =>
  code !== 0x20 && !isLineBreakControl(code) && IGNORABLE.test(char);

const isStripWhitespace = (code: number): boolean => isLineBreakControl(code) || code === 0x20;

const isAsciiLetter = (code: number): boolean =>
  (code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a);

/**
 * Bytes of a lone ESC[ or U+009B sitting directly before a letter.
 * Those bytes are a CSI introducer whose final byte would otherwise be the
 * key's first letter. 0 when this is not that shape.
 */
const letterIntroducerLength = (text: string, index: number): number => {
  if (text.charCodeAt(index) === 0x1b && text.charAt(index + 1) === "[") {
    return isAsciiLetter(text.charCodeAt(index + 2)) ? 2 : 0;
  }
  if (text.charCodeAt(index) === 0x9b) {
    return isAsciiLetter(text.charCodeAt(index + 1)) ? 1 : 0;
  }
  return 0;
};

const isStringIntroducer = (code: number): boolean =>
  code === 0x5d || code === 0x50 || code === 0x5f || code === 0x58 || code === 0x5e;

const isC1StringIntroducer = (code: number): boolean =>
  code === 0x9d || code === 0x90 || code === 0x9f || code === 0x98 || code === 0x9e;

const isEndOfLine = (code: number): boolean =>
  code === 0x0a || code === 0x0d || code === 0x85 || code === 0x2028 || code === 0x2029;

const MAX_CONTROL_STRING = 4096;

interface ControlIndex {
  readonly terms: readonly number[];
  readonly breaks: readonly number[];
}

/**
 * Sorted positions of string terminators (`BEL`, `ST`) and line breaks.
 * Enables constant-time empty checks and O(log k) nearest-position lookup
 * without typed-array `.fill()` overhead on large inputs.
 */
const buildControlIndex = (text: string): ControlIndex => {
  const length = text.length;
  const terms: number[] = [];
  const breaks: number[] = [];
  for (let index = 0; index < length; index += 1) {
    const code = text.charCodeAt(index);
    if (isEndOfLine(code)) {
      breaks.push(index);
    }
    if (
      code === 0x07 ||
      code === 0x9c ||
      (code === 0x1b && index + 1 < length && text.charAt(index + 1) === "\\")
    ) {
      terms.push(index);
    }
  }
  return { terms, breaks };
};

const indexedAt = (positions: readonly number[], minIndex: number, fallback: number): number => {
  if (positions.length === 0 || minIndex < 0) {
    return fallback;
  }
  let lo = 0;
  let hi = positions.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    const candidate = positions.at(mid);
    if (candidate !== undefined && candidate < minIndex) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  return positions.at(lo) ?? fallback;
};

/**
 * OSC, DCS, APC, SOS, or PM. The whole string is removed only when ST
 * (`ESC \` or U+009C) or BEL closes it within 4 KB and no line break appears
 * first. Inner ESC and introducers do not end the string. Otherwise only
 * the introducer is dropped.
 */
const controlStringLength = (text: string, index: number, indexMap: ControlIndex): number => {
  const first = text.charCodeAt(index);
  let introducer = 0;
  if (first === 0x1b && isStringIntroducer(text.charCodeAt(index + 1))) {
    introducer = 2;
  } else if (isC1StringIntroducer(first)) {
    introducer = 1;
  } else {
    return 0;
  }
  const payload = index + introducer;
  const length = text.length;
  const term = indexedAt(indexMap.terms, payload, length);
  if (term >= length) {
    return introducer;
  }
  const termEnd = text.charCodeAt(term) === 0x1b ? term + 2 : term + 1;
  if (termEnd - index > MAX_CONTROL_STRING) {
    return introducer;
  }
  const lineBreak = indexedAt(indexMap.breaks, payload, length);
  if (lineBreak < termEnd) {
    return introducer;
  }
  return termEnd - index;
};

/**
 * ESC, one or more intermediate bytes 0x20–0x2F, then one final byte 0x30–0x7E.
 * Covers `ESC ( B` and the other character-set designations. 0 otherwise.
 */
const genericEscLength = (text: string, index: number): number => {
  if (text.charCodeAt(index) !== 0x1b) {
    return 0;
  }
  let cursor = index + 1;
  if (cursor >= text.length) {
    return 0;
  }
  const firstIntermediate = text.charCodeAt(cursor);
  if (firstIntermediate < 0x20 || firstIntermediate > 0x2f) {
    return 0;
  }
  cursor += 1;
  while (cursor < text.length) {
    const code = text.charCodeAt(cursor);
    if (code >= 0x20 && code <= 0x2f) {
      cursor += 1;
      continue;
    }
    if (code >= 0x30 && code <= 0x7e) {
      return cursor - index + 1;
    }
    return 0;
  }
  return 0;
};

/** Parameter and final bytes of a CSI sequence, starting at the first parameter. */
const csiTailLength = (text: string, start: number, limit: number): number => {
  const end = Math.min(text.length, limit);
  for (let cursor = start; cursor < end; cursor += 1) {
    const code = text.charCodeAt(cursor);
    if (code >= 0x40 && code <= 0x7e) {
      return cursor - start + 1;
    }
    if (code < 0x20 || code > 0x3f) {
      return 0;
    }
  }
  return 0;
};

/** ESC [ ... final. 0 when this is not a CSI sequence. */
const ansiLength = (text: string, index: number): number => {
  if (text.charCodeAt(index) !== 0x1b || text.charAt(index + 1) !== "[") {
    return 0;
  }
  const tail = csiTailLength(text, index + 2, index + 32);
  return tail === 0 ? 0 : tail + 2;
};

/** C1 CSI (U+009B) plus its parameter bytes. 0 when it is a lone control. */
const c1CsiLength = (text: string, index: number): number => {
  if (text.charCodeAt(index) !== 0x9b) {
    return 0;
  }
  const tail = csiTailLength(text, index + 1, index + 32);
  return tail === 0 ? 0 : tail + 1;
};

/**
 * Copy used only for matching. Default-ignorable, format, non-line-break
 * control, and non-U+0020 separator characters are removed, along with
 * ordinary spaces, ANSI CSI, C1 CSI, and OSC/DCS/APC/SOS/PM strings closed
 * by ST or BEL within 4 KB. A lone ESC is removed when it does not
 * start one of those sequences. `peelLetterIntroducer` drops only ESC[ or
 * U+009B directly before a letter. `genericEsc` also drops `ESC` plus
 * intermediate bytes and one final byte. The map points back at the original
 * span, including the characters skipped between the first and last kept
 * character.
 */
const normalizeForMatch = (
  text: string,
  peelLetterIntroducer = false,
  genericEsc = false,
): DecodedText => {
  const plain: string[] = [];
  const starts: number[] = [];
  const ends: number[] = [];
  const controlIndex = buildControlIndex(text);
  for (let index = 0; index < text.length; index += 1) {
    if (peelLetterIntroducer) {
      const peeled = letterIntroducerLength(text, index);
      if (peeled > 0) {
        index += peeled - 1;
        continue;
      }
    }
    if (genericEsc) {
      const generic = genericEscLength(text, index);
      if (generic > 0) {
        index += generic - 1;
        continue;
      }
    }
    const ansi = ansiLength(text, index);
    if (ansi > 0) {
      index += ansi - 1;
      continue;
    }
    const controlString = controlStringLength(text, index, controlIndex);
    if (controlString > 0) {
      index += controlString - 1;
      continue;
    }
    const c1 = c1CsiLength(text, index);
    if (c1 > 0) {
      index += c1 - 1;
      continue;
    }
    const point = text.codePointAt(index);
    if (point === undefined) {
      continue;
    }
    const width = point > 0xffff ? 2 : 1;
    if (isStripWhitespace(point) || isPropertyStrip(text.slice(index, index + width), point)) {
      index += width - 1;
      continue;
    }
    for (let unit = 0; unit < width; unit += 1) {
      plain.push(text.charAt(index + unit));
      starts.push(index + unit);
      ends.push(index + unit + 1);
    }
    if (width === 2) {
      index += 1;
    }
  }
  return finishDecode(text, plain, starts, ends);
};

interface HtmlEntity {
  readonly char: string;
  readonly end: number;
}

/**
 * Names that are a single character, including the base64 symbols `+`, `/`,
 * and `=`. A longer unknown name is not trimmed back to a prefix, so
 * `&ample` stays text.
 */
const NAMED_ENTITIES: ReadonlyMap<string, string> = new Map([
  ["amp", "&"],
  ["AMP", "&"],
  ["lt", "<"],
  ["LT", "<"],
  ["gt", ">"],
  ["GT", ">"],
  ["quot", '"'],
  ["QUOT", '"'],
  ["apos", "'"],
  ["nbsp", "\u00a0"],
  ["plus", "+"],
  ["sol", "/"],
  ["equals", "="],
  ["colon", ":"],
  ["semi", ";"],
  ["num", "#"],
  ["percnt", "%"],
  ["comma", ","],
  ["period", "."],
  ["ast", "*"],
  ["midast", "*"],
  ["lowbar", "_"],
  ["bsol", "\\"],
  ["vert", "|"],
  ["verbar", "|"],
  ["lpar", "("],
  ["rpar", ")"],
  ["lsqb", "["],
  ["rsqb", "]"],
  ["lcub", "{"],
  ["rcub", "}"],
  ["excl", "!"],
  ["quest", "?"],
  ["commat", "@"],
  ["dollar", "$"],
  ["grave", "`"],
  ["tilde", "~"],
  ["hat", "^"],
]);

const isEntityNameChar = (code: number): boolean =>
  (code >= 65 && code <= 90) || (code >= 97 && code <= 122);

const finishEntity = (char: string, cursor: number, text: string): HtmlEntity =>
  text.charAt(cursor) === ";"
    ? { char, end: cursor + 1 }
    : { char, end: cursor };

const readNumericEntity = (text: string, index: number): HtmlEntity | null => {
  let cursor = index + 2;
  let hex = false;
  const marker = text.charAt(cursor);
  if (marker === "x" || marker === "X") {
    hex = true;
    cursor += 1;
  }
  const digitsStart = cursor;
  const maxDigits = hex ? 6 : 7;
  while (cursor < text.length && cursor - digitsStart < maxDigits) {
    const digit = hex ? hexDigit(text.charAt(cursor)) : null;
    const decimal = text.charCodeAt(cursor);
    const isDecimal = decimal >= 48 && decimal <= 57;
    if (hex ? digit === null : !isDecimal) {
      break;
    }
    cursor += 1;
  }
  if (cursor === digitsStart) {
    return null;
  }
  const digits = text.slice(digitsStart, cursor);
  const code = hex ? readHex(digits, 0, digits.length) : Number(digits);
  if (code === null || !Number.isInteger(code) || code < 0 || code > 0xffff) {
    return null;
  }
  return finishEntity(String.fromCharCode(code), cursor, text);
};

const readNamedEntity = (text: string, index: number): HtmlEntity | null => {
  let cursor = index + 1;
  const nameStart = cursor;
  while (cursor < text.length && cursor - nameStart < 32 && isEntityNameChar(text.charCodeAt(cursor))) {
    cursor += 1;
  }
  if (cursor === nameStart) {
    return null;
  }
  const name = text.slice(nameStart, cursor);
  const mapped = NAMED_ENTITIES.get(name);
  if (mapped === undefined) {
    return null;
  }
  return finishEntity(mapped, cursor, text);
};

const readHtmlEntity = (text: string, index: number): HtmlEntity | null => {
  if (text.charAt(index) !== "&") {
    return null;
  }
  if (text.charAt(index + 1) === "#") {
    return readNumericEntity(text, index);
  }
  return readNamedEntity(text, index);
};

/** Decode numeric and named entities, with or without a trailing semicolon. */
const decodeHtmlEntities = (text: string): DecodedText => {
  if (!text.includes("&")) {
    return identityDecoded(text);
  }
  const plain: string[] = [];
  const starts: number[] = [];
  const ends: number[] = [];
  for (let index = 0; index < text.length; index += 1) {
    const entity = text.charAt(index) === "&" ? readHtmlEntity(text, index) : null;
    if (entity !== null) {
      plain.push(entity.char);
      starts.push(index);
      ends.push(entity.end);
      index = entity.end - 1;
      continue;
    }
    plain.push(text.charAt(index));
    starts.push(index);
    ends.push(index + 1);
  }
  return finishDecode(text, plain, starts, ends);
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
  const quoted = jsonStringifyPrimordial(value);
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
    const first = bytes.at(index) ?? 0;
    const second = bytes.at(index + 1);
    const third = bytes.at(index + 2);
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
  const encoded = encodeUriComponentPrimordial(value);
  const strict = encodeReserved(encoded);
  const form = encoded.replaceAll("%20", "+");
  const doubled = encodeUriComponentPrimordial(encoded);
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
  addDerived(seen, encodeUriComponentPrimordial(json));
};

const addBase64Value = (seen: Set<string>, text: string): void => {
  const encoded = base64Encode(text);
  addDerived(seen, encoded);
  addDerived(seen, base64Url(encoded));
  addDerived(seen, encoded.replaceAll("=", ""));
  if (encoded.includes("+") || encoded.includes("/") || encoded.includes("=")) {
    const url = encodeUriComponentPrimordial(encoded);
    addDerived(seen, url);
    addDerived(seen, lowerPercent(url));
  }
};

const addBase64Forms = (seen: Set<string>, value: string): void => {
  addBase64Value(seen, value);
  addBase64Value(seen, `:${value}`);
  addBase64Value(seen, `user:${value}`);
};

const stableBase64 = (value: string, offset: number): string => {
  const prefix = offset === 1 ? "\u0000" : offset === 2 ? "\u0000\u0000" : "";
  const encoded = base64Encode(`${prefix}${value}`).replace(/=+$/, "");
  const dropHead = offset === 1 ? 2 : offset === 2 ? 3 : 0;
  const total = utf8Bytes(prefix).length + utf8Bytes(value).length;
  const dropTail = total % 3 === 0 ? 0 : 1;
  const body = encoded.slice(dropHead);
  if (dropTail === 0) {
    return body;
  }
  return body.slice(0, Math.max(0, body.length - dropTail));
};

const addAlignmentForms = (seen: Set<string>, value: string): void => {
  addDerived(seen, stableBase64(value, 0));
  addDerived(seen, stableBase64(value, 1));
  addDerived(seen, stableBase64(value, 2));
};

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

const base32Encode = (value: string): string => {
  const bytes = utf8Bytes(value);
  let out = "";
  let acc = 0;
  let bits = 0;
  for (const byte of bytes) {
    acc = acc * 256 + byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      const shift = 2 ** bits;
      out += BASE32_ALPHABET.charAt(Math.floor(acc / shift) % 32);
      acc %= shift;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET.charAt((acc * 2 ** (5 - bits)) % 32);
  }
  while (out.length % 8 !== 0) {
    out += "=";
  }
  return out;
};

const addBase32Forms = (seen: Set<string>, value: string): void => {
  const encoded = base32Encode(value);
  addDerived(seen, encoded);
  addDerived(seen, encoded.toLowerCase());
  addDerived(seen, encoded.replaceAll("=", ""));
};

const addOctalForms = (seen: Set<string>, value: string): void => {
  const bytes = utf8Bytes(value);
  let out = "";
  for (const byte of bytes) {
    out += `\\${byte.toString(8).padStart(3, "0")}`;
  }
  addDerived(seen, out);
};

const addBracedUnicode = (seen: Set<string>, value: string): void => {
  let lower = "";
  let upper = "";
  for (let index = 0; index < value.length; index += 1) {
    const hex = value.charCodeAt(index).toString(16);
    lower += `\\u{${hex}}`;
    upper += `\\u{${hex.toUpperCase()}}`;
  }
  addDerived(seen, lower);
  addDerived(seen, upper);
};

const addHexForms = (seen: Set<string>, value: string): void => {
  const bytes = utf8Bytes(value);
  let lower = "";
  let upper = "";
  let slashLower = "";
  let slashUpper = "";
  for (const byte of bytes) {
    const hex = byte.toString(16).padStart(2, "0");
    const upperHex = hex.toUpperCase();
    lower += hex;
    upper += upperHex;
    slashLower += `\\x${hex}`;
    slashUpper += `\\x${upperHex}`;
  }
  addDerived(seen, lower);
  addDerived(seen, upper);
  addDerived(seen, slashLower);
  addDerived(seen, slashUpper);
};

const addHtmlForms = (seen: Set<string>, value: string): void => {
  let decimal = "";
  let hexLower = "";
  let hexUpper = "";
  let hexLowerMark = "";
  let hexUpperMark = "";
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    const lower = code.toString(16);
    const upper = lower.toUpperCase();
    decimal += `&#${String(code)};`;
    hexLower += `&#x${lower};`;
    hexUpper += `&#x${upper};`;
    hexLowerMark += `&#X${lower};`;
    hexUpperMark += `&#X${upper};`;
  }
  addDerived(seen, decimal);
  addDerived(seen, hexLower);
  addDerived(seen, hexUpper);
  addDerived(seen, hexLowerMark);
  addDerived(seen, hexUpperMark);
};

const addDoubleJson = (seen: Set<string>, value: string): void => {
  addDerived(seen, jsonContent(jsonContent(value)));
};

const fullNeedles = (value: string): readonly string[] => {
  const seen = new Set<string>([value]);
  if (value.length < MIN_DERIVED || value.length > MAX_EXPANDED) {
    return [value];
  }
  addUrlForms(seen, value);
  addJsonForms(seen, value);
  addDoubleJson(seen, value);
  addBase64Forms(seen, value);
  addAlignmentForms(seen, value);
  addHexForms(seen, value);
  addOctalForms(seen, value);
  addBracedUnicode(seen, value);
  addBase32Forms(seen, value);
  addHtmlForms(seen, value);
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
    const start = decoded.rawStart(found);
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
    const start = decoded.rawStart(found);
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
  const candidates = [
    encodeUriComponentPrimordial(value),
    jsonContent(value),
    encoded,
    base64Url(encoded),
  ];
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
  const lengths = [MIN_PARTIAL];
  const half = Math.floor(value.length / 2);
  if (half > MIN_PARTIAL && half < value.length) {
    lengths.push(half);
  }
  const seen = new Set<string>();
  const fragments: string[] = [];
  for (const fragmentLength of lengths) {
    if (fragmentLength >= value.length) {
      continue;
    }
    const head = value.slice(0, fragmentLength);
    const tail = value.slice(value.length - fragmentLength);
    if (isUsefulFragment(head) && !seen.has(head)) {
      seen.add(head);
      fragments.push(head);
    }
    if (tail !== head && isUsefulFragment(tail) && !seen.has(tail)) {
      seen.add(tail);
      fragments.push(tail);
    }
  }
  return fragments;
};

const MAX_SEPARATOR_RUN = 4;

const isSeparatorChar = (char: string): boolean =>
  char === "," ||
  char === "|" ||
  char === "-" ||
  char === "." ||
  char === "'" ||
  char === '"' ||
  char === "+";

/** A short run of punctuation, including `"ab"+"cd"` and `'ab''cd'` after spaces are gone. */
const isSeparatorRun = (run: string): boolean => {
  if (run.length === 0 || run.length > MAX_SEPARATOR_RUN) {
    return false;
  }
  for (let index = 0; index < run.length; index += 1) {
    if (!isSeparatorChar(run.charAt(index))) {
      return false;
    }
  }
  if (run.includes("+") && !run.includes("'") && !run.includes('"')) {
    return false;
  }
  return true;
};

/**
 * Find `needle` in `plain`, allowing a bounded punctuation run between characters.
 * The walk is linear in the text: each start advances, and each gap tries at most
 * `MAX_SEPARATOR_RUN` lengths.
 */
const separatorMatchEnd = (plain: string, start: number, needle: string): number | null => {
  let cursor = start;
  for (let index = 0; index < needle.length; index += 1) {
    const expected = needle.charAt(index);
    if (cursor < plain.length && plain.charAt(cursor) === expected) {
      cursor += 1;
      continue;
    }
    if (index === 0) {
      return null;
    }
    let found = false;
    const runStart = cursor;
    for (let length = 1; length <= MAX_SEPARATOR_RUN && runStart + length < plain.length; length += 1) {
      if (!isSeparatorChar(plain.charAt(runStart + length - 1))) {
        break;
      }
      if (!isSeparatorRun(plain.slice(runStart, runStart + length))) {
        continue;
      }
      if (plain.charAt(runStart + length) === expected) {
        cursor = runStart + length;
        found = true;
        break;
      }
    }
    if (!found || plain.charAt(cursor) !== expected) {
      return null;
    }
    cursor += 1;
  }
  return cursor;
};

const pushSeparatorSpans = (spans: Span[], view: DecodedText, needle: string): void => {
  if (needle.length === 0 || REDACTED_TOKEN.includes(needle)) {
    return;
  }
  let cursor = 0;
  while (cursor < view.plain.length) {
    const found = view.plain.indexOf(needle.charAt(0), cursor);
    if (found < 0) {
      return;
    }
    const end = separatorMatchEnd(view.plain, found, needle);
    if (end === null) {
      cursor = found + 1;
      continue;
    }
    const start = view.rawStart(found);
    const rawEnd = view.rawEnd(end - 1);
    if (rawEnd > start) {
      spans.push({ start, end: rawEnd });
    }
    cursor = end;
  }
};

const pushNeedleSpans = (spans: Span[], view: DecodedText, needle: string): void => {
  if (needle.length === 0 || REDACTED_TOKEN.includes(needle)) {
    return;
  }
  let cursor = 0;
  while (cursor < view.plain.length) {
    const found = view.plain.indexOf(needle, cursor);
    if (found < 0) {
      return;
    }
    const start = view.rawStart(found);
    const end = view.rawEnd(found + needle.length - 1);
    if (end > start) {
      spans.push({ start, end });
    }
    cursor = found + Math.max(1, needle.length);
  }
};

const applySpans = (text: string, spans: readonly Span[]): string => {
  if (spans.length === 0) {
    return text;
  }
  const ordered = [...spans].sort((left, right) => left.start - right.start || right.end - left.end);
  let out = "";
  let cursor = 0;
  for (const span of ordered) {
    if (span.end <= cursor) {
      continue;
    }
    if (span.start < cursor) {
      cursor = Math.max(cursor, span.end);
      continue;
    }
    out += text.slice(cursor, span.start);
    out += REDACTED_TOKEN;
    cursor = span.end;
  }
  return out + text.slice(cursor);
};

const decodeAndNormalize = (
  outer: DecodedText,
  decode: (input: string) => DecodedText,
): DecodedText => {
  const decoded = composeDecoded(outer, decode(outer.plain));
  return composeDecoded(decoded, normalizeForMatch(decoded.plain));
};

const matchViews = (normalized: DecodedText): readonly DecodedText[] => {
  const jsonOnce = decodeAndNormalize(normalized, decodeJsonEscapes);
  const jsonTwice = decodeAndNormalize(jsonOnce, decodeJsonEscapes);
  const html = decodeAndNormalize(normalized, decodeHtmlEntities);
  const percent = decodeAndNormalize(normalized, decodePercent);
  return [normalized, jsonOnce, jsonTwice, html, percent];
};

/**
 * Match encodings on a normalized copy, then redact that span in `text`.
 * Whitespace, zero-width characters, and ANSI codes inside the match are
 * included in the replacement.
 */
const redactNormalized = (text: string, value: string): string => {
  const normalized = normalizeForMatch(text);
  const peeled = normalizeForMatch(text, true);
  const generic = normalizeForMatch(text, false, true);
  const needles = [...fullNeedles(value), ...partialFragments(value)];
  const spans: Span[] = [];
  const views = matchViews(normalized);
  for (const needle of needles) {
    pushSeparatorSpans(spans, normalized, needle);
    pushSeparatorSpans(spans, peeled, needle);
    pushSeparatorSpans(spans, generic, needle);
    for (const view of views) {
      if (view === normalized) {
        continue;
      }
      pushNeedleSpans(spans, view, needle);
    }
  }
  return applySpans(text, spans);
};

/**
 * Remove a credential from text that might be printed.
 *
 * Exact copies are always removed. An empty value is returned unchanged.
 * At 8 characters or more, URL encoding, JSON escapes (including a second
 * escape pass), HTML numeric and named entities, hex, `\xNN`, octal, `\u{}`,
 * base32, and base64 are removed. Base64 covers the standard alphabet,
 * url-safe form, the three 3-byte alignments, and the Basic-auth prefixes
 * `:` and `user:`. Matching ignores default-ignorable, format, and
 * non-line-break control characters, whitespace, ANSI CSI, C1 CSI, a lone
 * ESC, generic ESC sequences, and OSC/DCS/APC/SOS/PM strings closed by ST
 * or BEL within 4 KB, so a PEM or MIME wrap is removed as one
 * span of the original text. Up to four punctuation characters may sit
 * between kept characters. A head or tail of 16 characters, and of half the
 * value when that is longer, is removed when the value is at least 24
 * characters and the fragment has at least 13 distinct characters. Shorter
 * or low-diversity slices are kept.
 */
export const redactSecret = (text: string, value: string): string => {
  if (value.length === 0 || text.length === 0) {
    return text;
  }
  const withNeedles = replaceNeedles(text, fullNeedles(value));
  if (value.length < MIN_DERIVED) {
    return withNeedles;
  }
  const withNormalized = redactNormalized(withNeedles, value);
  const withJson = redactPlainMatches(withNormalized, decodeJsonEscapes(withNormalized), value);
  const withUrl = redactPlainMatches(withJson, decodePercent(withJson), value);
  return replaceNeedles(redactGaps(withUrl, value), partialFragments(value));
};
