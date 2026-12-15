const fnToString = Function.prototype.toString;
const setHas = Function.prototype.call.bind(Set.prototype.has);
const mapGet = Function.prototype.call.bind(Map.prototype.get);
const NATIVE_CODE_RE = /\{\s*\[native code\]\s*\}\s*$/;

export const ALLOWED_SRC_EFFECT_IMPORTS = Object.freeze([
  "Cause",
  "Context",
  "Data",
  "Effect",
  "Layer",
  "Option",
  "Schema",
  "SchemaGetter",
]);

export const VALUE_FREEZE_EXEMPT_GLOBALS = Object.freeze([
  "process",
  "console",
  "globalThis",
  "global",
]);

const VALUE_FREEZE_EXEMPT_SET = new Set(VALUE_FREEZE_EXEMPT_GLOBALS);

export const OBJECT_PROTOTYPE_LEGACY_ACCESSORS = Object.freeze([
  "__defineGetter__",
  "__defineSetter__",
  "__lookupGetter__",
  "__lookupSetter__",
]);

export const REGEXP_LEGACY_STATICS = Object.freeze([
  "input",
  "$_",
  "lastMatch",
  "$&",
  "lastParen",
  "$+",
  "leftContext",
  "$`",
  "rightContext",
  "$'",
  "$1",
  "$2",
  "$3",
  "$4",
  "$5",
  "$6",
  "$7",
  "$8",
  "$9",
]);

export const EXPLICIT_INTRINSIC_NAMES = Object.freeze([
  "AggregateError",
  "Array",
  "ArrayBuffer",
  "Atomics",
  "BigInt",
  "BigInt64Array",
  "BigUint64Array",
  "Boolean",
  "Buffer",
  "DataView",
  "Date",
  "Error",
  "EvalError",
  "FinalizationRegistry",
  "Float32Array",
  "Float64Array",
  "Function",
  "Int16Array",
  "Int32Array",
  "Int8Array",
  "Intl",
  "Iterator",
  "JSON",
  "Map",
  "Math",
  "Number",
  "Object",
  "Promise",
  "Proxy",
  "RangeError",
  "ReferenceError",
  "Reflect",
  "RegExp",
  "Set",
  "SharedArrayBuffer",
  "String",
  "Symbol",
  "SyntaxError",
  "TypeError",
  "URIError",
  "URL",
  "URLSearchParams",
  "Uint16Array",
  "Uint32Array",
  "Uint8Array",
  "Uint8ClampedArray",
  "WeakMap",
  "WeakRef",
  "WeakSet",
  "WebAssembly",
]);

export const UNLOCKED_GLOBAL_BINDING_ALLOWLIST = Object.freeze(["process"]);

export const KNOWN_WEB_AND_NODE_GLOBAL_INTRINSICS = Object.freeze([
  "AbortController",
  "AbortSignal",
  "Blob",
  "BroadcastChannel",
  "ByteLengthQueuingStrategy",
  "CompressionStream",
  "CountQueuingStrategy",
  "Crypto",
  "CryptoKey",
  "CustomEvent",
  "DOMException",
  "DecompressionStream",
  "Event",
  "EventTarget",
  "File",
  "FormData",
  "Headers",
  "MessageChannel",
  "MessageEvent",
  "MessagePort",
  "Navigator",
  "Performance",
  "PerformanceEntry",
  "PerformanceMark",
  "PerformanceMeasure",
  "PerformanceObserver",
  "PerformanceObserverEntryList",
  "PerformanceResourceTiming",
  "ReadableByteStreamController",
  "ReadableStream",
  "ReadableStreamBYOBReader",
  "ReadableStreamBYOBRequest",
  "ReadableStreamDefaultController",
  "ReadableStreamDefaultReader",
  "Request",
  "Response",
  "SubtleCrypto",
  "TextDecoder",
  "TextDecoderStream",
  "TextEncoder",
  "TextEncoderStream",
  "TransformStream",
  "TransformStreamDefaultController",
  "WebSocket",
  "WritableStream",
  "WritableStreamDefaultController",
  "WritableStreamDefaultWriter",
]);

export const UNLOCK_ELIGIBLE_HOST_GLOBALS = Object.freeze([
  "fetch",
  "setTimeout",
  "clearTimeout",
  "setInterval",
  "clearInterval",
]);

export const LOCKED_GLOBAL_CROWN_JEWELS = Object.freeze([
  "eval",
  "globalThis",
  "global",
  "process",
  "crypto",
  "encodeURIComponent",
  "decodeURIComponent",
  "encodeURI",
  "decodeURI",
  "escape",
  "unescape",
  "parseInt",
  "parseFloat",
  "isNaN",
  "isFinite",
  "structuredClone",
  "__zod_globalConfig",
  "__zod_globalRegistry",
]);

export const LOCKED_HOST_GLOBAL_NAMES = Object.freeze([
  "crypto",
  "performance",
  "navigator",
  "setTimeout",
  "clearTimeout",
  "setInterval",
  "clearInterval",
  "setImmediate",
  "clearImmediate",
  "queueMicrotask",
  "encodeURIComponent",
  "decodeURIComponent",
  "encodeURI",
  "decodeURI",
  "escape",
  "unescape",
  "parseInt",
  "parseFloat",
  "isNaN",
  "isFinite",
  "structuredClone",
  "atob",
  "btoa",
  "fetch",
  "console",
  "eval",
  "globalThis",
  "global",
  "__zod_globalConfig",
  "__zod_globalRegistry",
]);

export const isNativeFunction = (value) => {
  if (typeof value !== "function") {
    return false;
  }
  try {
    return NATIVE_CODE_RE.test(fnToString.call(value));
  } catch {
    return false;
  }
};

export const isNativePlatformObject = (value) => {
  if (value === null || typeof value !== "object" || value === globalThis) {
    return false;
  }
  try {
    const ctor = value.constructor;
    if (typeof ctor === "function" && ctor !== Object && isNativeFunction(ctor)) {
      return true;
    }
    const tag = value[Symbol.toStringTag];
    if (typeof tag === "string" && tag.length > 0 && tag !== "Module") {
      return true;
    }
  } catch {
    return false;
  }
  return false;
};

export const isWebIdlConstructor = (value) => {
  if (typeof value !== "function") {
    return false;
  }
  try {
    if (
      !("prototype" in value) ||
      value.prototype === null ||
      (typeof value.prototype !== "object" && typeof value.prototype !== "function")
    ) {
      return false;
    }
    return Object.getOwnPropertyDescriptor(value.prototype, Symbol.toStringTag) !== undefined;
  } catch {
    return false;
  }
};

const globalKeyLabel = (key) => (typeof key === "symbol" ? String(key) : key);

export const collectProvenanceNativeGlobals = () => {
  const entries = [];
  for (const key of Reflect.ownKeys(globalThis)) {
    if (typeof key === "string" && VALUE_FREEZE_EXEMPT_SET.has(key)) {
      continue;
    }
    const desc = Object.getOwnPropertyDescriptor(globalThis, key);
    if (desc === undefined || !("value" in desc)) {
      continue;
    }
    const value = desc.value;
    if (isNativeFunction(value)) {
      entries.push({ key, label: globalKeyLabel(key), value, kind: "native-fn" });
    } else if (isWebIdlConstructor(value)) {
      entries.push({ key, label: globalKeyLabel(key), value, kind: "webidl-ctor" });
    } else if (isNativePlatformObject(value)) {
      entries.push({ key, label: globalKeyLabel(key), value, kind: "native-obj" });
    }
  }
  return entries;
};

export const LOCKED_GLOBAL_DENYLIST = Object.freeze(
  [
    ...new Set([
      ...EXPLICIT_INTRINSIC_NAMES,
      ...KNOWN_WEB_AND_NODE_GLOBAL_INTRINSICS,
      ...LOCKED_GLOBAL_CROWN_JEWELS,
      ...LOCKED_HOST_GLOBAL_NAMES.filter(
        (name) => !UNLOCK_ELIGIBLE_HOST_GLOBALS.includes(name),
      ),
      ...collectProvenanceNativeGlobals()
        .filter(
          (entry) =>
            typeof entry.key === "string" &&
            !UNLOCK_ELIGIBLE_HOST_GLOBALS.includes(entry.key),
        )
        .map((entry) => entry.key),
    ]),
  ].sort((left, right) => (left < right ? -1 : left > right ? 1 : 0)),
);

export const EAGER_KNOWN_GLOBAL_ACCESSORS = Object.freeze([
  "Buffer",
  "crypto",
  "performance",
  "navigator",
]);

const EAGER_KNOWN_GLOBAL_ACCESSOR_SET = new Set(EAGER_KNOWN_GLOBAL_ACCESSORS);
const SNAPSHOT_KNOWN_GLOBAL_ACCESSOR_SET = new Set([
  ...EAGER_KNOWN_GLOBAL_ACCESSORS,
  "process",
  "console",
]);

const SAFE_PROCESS_ACCESSOR_KEYS = new Set(["stdin", "stdout", "stderr", "report"]);

const isObjectOrFunction = (val) =>
  val !== null && val !== undefined && (typeof val === "object" || typeof val === "function");

const addPrototypeChainMembers = (values, obj) => {
  const seenProtos = new Set();
  let proto;
  try {
    proto = Object.getPrototypeOf(obj);
  } catch {
    return;
  }
  while (
    proto !== null &&
    proto !== Object.prototype &&
    proto !== Function.prototype &&
    !seenProtos.has(proto)
  ) {
    seenProtos.add(proto);
    values.add(proto);
    let protoKeys;
    try {
      protoKeys = Reflect.ownKeys(proto);
    } catch {
      protoKeys = [];
    }
    for (const protoKey of protoKeys) {
      let protoDesc;
      try {
        protoDesc = Object.getOwnPropertyDescriptor(proto, protoKey);
      } catch {
        continue;
      }
      if (protoDesc === undefined || !("value" in protoDesc)) {
        continue;
      }
      if (isObjectOrFunction(protoDesc.value)) {
        values.add(protoDesc.value);
      }
    }
    try {
      proto = Object.getPrototypeOf(proto);
    } catch {
      break;
    }
  }
};

const collectInitialGlobalValueSnapshot = () => {
  const values = new Set();
  const rootKeys = new Set([
    ...LOCKED_GLOBAL_DENYLIST,
    ...UNLOCK_ELIGIBLE_HOST_GLOBALS,
    ...Object.getOwnPropertySymbols(globalThis),
  ]);
  for (const key of rootKeys) {
    const desc = Object.getOwnPropertyDescriptor(globalThis, key);
    if (desc === undefined) {
      continue;
    }
    let v0;
    if ("value" in desc) {
      v0 = desc.value;
    } else if (typeof key === "string" && SNAPSHOT_KNOWN_GLOBAL_ACCESSOR_SET.has(key)) {
      try {
        v0 = globalThis[key];
      } catch {
        continue;
      }
    } else {
      continue;
    }
    if (!isObjectOrFunction(v0)) {
      continue;
    }
    values.add(v0);
    if (v0 === globalThis || v0 === globalThis.global) {
      continue;
    }
    addPrototypeChainMembers(values, v0);
    let d1Keys;
    try {
      d1Keys = Reflect.ownKeys(v0);
    } catch {
      continue;
    }
    const isProcessRoot = v0 === globalThis.process;
    const candidateD1Keys = isProcessRoot
      ? new Set([...d1Keys, ...SAFE_PROCESS_ACCESSOR_KEYS])
      : d1Keys;
    for (const d1Key of candidateD1Keys) {
      let d1Desc;
      try {
        d1Desc = Object.getOwnPropertyDescriptor(v0, d1Key);
      } catch {
        continue;
      }
      let v1;
      if (d1Desc !== undefined && "value" in d1Desc) {
        v1 = d1Desc.value;
      } else if (
        isProcessRoot &&
        typeof d1Key === "string" &&
        SAFE_PROCESS_ACCESSOR_KEYS.has(d1Key)
      ) {
        try {
          v1 = v0[d1Key];
        } catch {
          continue;
        }
      } else {
        continue;
      }
      if (!isObjectOrFunction(v1) || v1 === globalThis || v1 === globalThis.global) {
        continue;
      }
      values.add(v1);
      addPrototypeChainMembers(values, v1);
      let d2Keys;
      try {
        d2Keys = Reflect.ownKeys(v1);
      } catch {
        continue;
      }
      for (const d2Key of d2Keys) {
        let d2Desc;
        try {
          d2Desc = Object.getOwnPropertyDescriptor(v1, d2Key);
        } catch {
          continue;
        }
        if (d2Desc === undefined || !("value" in d2Desc)) {
          continue;
        }
        const v2 = d2Desc.value;
        if (!isObjectOrFunction(v2)) {
          continue;
        }
        values.add(v2);
        if (v2 !== globalThis && v2 !== globalThis.global) {
          addPrototypeChainMembers(values, v2);
        }
      }
    }
  }
  return values;
};

const collectInitialEligibleHostGlobalValues = () => {
  const entries = new Map();
  for (const name of UNLOCK_ELIGIBLE_HOST_GLOBALS) {
    const desc = Object.getOwnPropertyDescriptor(globalThis, name);
    if (desc === undefined) {
      continue;
    }
    if ("value" in desc) {
      entries.set(name, desc.value);
    } else if (EAGER_KNOWN_GLOBAL_ACCESSOR_SET.has(name)) {
      try {
        entries.set(name, globalThis[name]);
      } catch {
        // ignore getter failure
      }
    }
  }
  return entries;
};

const initialGlobalValueSnapshot = collectInitialGlobalValueSnapshot();
const initialEligibleHostGlobalValues = collectInitialEligibleHostGlobalValues();

export const isInitialGlobalSnapshotValue = Object.freeze((value) =>
  setHas(initialGlobalValueSnapshot, value),
);

export const getInitialEligibleHostGlobalValue = Object.freeze((name) =>
  typeof name === "string" ? mapGet(initialEligibleHostGlobalValues, name) : undefined,
);
