import {
  Cause,
  Context,
  Data,
  Effect,
  Exit,
  Layer,
  Option,
  Redacted,
  Schema,
  SchemaGetter,
} from "effect";
import { z } from "zod";
import { isEvalBlockedByBehavior } from "./bootstrap-codegen.mjs";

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

// Error.prototype and native Error subclass prototypes are override-mistake tamed
// (name, message, toString, constructor converted to receiver-assigning accessors) and frozen
// so Data.TaggedError and subclass assignments work while direct writes to the prototypes throw TypeError.
export const SKIPPED_PROTOTYPES = Object.freeze([]);

const ERROR_PROTOTYPE_TAMED_KEYS = ["name", "message", "toString", "constructor"];

const NATIVE_ERROR_PROTOTYPES = [
  ["Error.prototype", Error.prototype],
  ["TypeError.prototype", TypeError.prototype],
  ["RangeError.prototype", RangeError.prototype],
  ["SyntaxError.prototype", SyntaxError.prototype],
  ["EvalError.prototype", EvalError.prototype],
  ["ReferenceError.prototype", ReferenceError.prototype],
  ["URIError.prototype", URIError.prototype],
  ["AggregateError.prototype", AggregateError.prototype],
];

const tameErrorPrototype = (
  proto,
  label,
  keys = proto !== null && proto !== undefined ? Object.getOwnPropertyNames(proto) : [],
  failed = null,
) => {
  if (proto === null || proto === undefined || (typeof proto !== "object" && typeof proto !== "function")) {
    return;
  }
  for (const key of keys) {
    const desc = Object.getOwnPropertyDescriptor(proto, key);
    if (desc === undefined) {
      continue;
    }
    if ("get" in desc && typeof desc.set === "function") {
      continue;
    }
    if ("value" in desc && desc.configurable === false) {
      if (Array.isArray(failed)) {
        failed.push({
          label: `${label}.${String(key)}`,
          error: `Cannot tame non-configurable data property '${String(key)}' on ${label} (already frozen without override-mistake taming)`,
        });
      }
      continue;
    }
    if (!("value" in desc)) {
      continue;
    }
    const initialValue = desc.value;
    const instanceEnumerable = !ERROR_PROTOTYPE_TAMED_KEYS.includes(key);
    Object.defineProperty(proto, key, {
      enumerable: desc.enumerable,
      configurable: true,
      get() {
        return initialValue;
      },
      set(value) {
        if (this === proto) {
          throw new TypeError(`Cannot assign to read only property '${key}' of ${label}`);
        }
        if (this === null || (typeof this !== "object" && typeof this !== "function")) {
          throw new TypeError(`Cannot create property '${key}' on ${typeof this}`);
        }
        Object.defineProperty(this, key, {
          value,
          writable: true,
          enumerable: instanceEnumerable,
          configurable: true,
        });
      },
    });
  }
};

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

const collectGlobalIntrinsicNames = () => {
  const discovered = new Set();
  for (const name of [...EXPLICIT_INTRINSIC_NAMES, ...KNOWN_WEB_AND_NODE_GLOBAL_INTRINSICS]) {
    if (!Object.hasOwn(globalThis, name)) {
      continue;
    }
    const value = globalThis[name];
    if (typeof value === "function" || (typeof value === "object" && value !== null)) {
      discovered.add(name);
    }
  }
  return [...discovered].sort((left, right) => (left < right ? -1 : left > right ? 1 : 0));
};

export const INTRINSIC_NAMES = Object.freeze(collectGlobalIntrinsicNames());

const freezeIfPresent = (label, target, frozen, failed) => {
  if (
    target === null ||
    target === undefined ||
    (typeof target !== "object" && typeof target !== "function")
  ) {
    return;
  }
  try {
    Object.freeze(target);
    frozen.push(label);
  } catch (error) {
    failed.push({
      label,
      error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
    });
  }
};

const INTL_CONSTRUCTOR_NAMES = [
  "Collator",
  "DateTimeFormat",
  "DisplayNames",
  "DurationFormat",
  "ListFormat",
  "Locale",
  "NumberFormat",
  "PluralRules",
  "RelativeTimeFormat",
  "Segmenter",
];

const collectHiddenIntrinsics = () => {
  function* sampleGenerator() {}
  async function sampleAsync() {}
  async function* sampleAsyncGenerator() {}

  const typedArrayCtor = Object.getPrototypeOf(Uint8Array);
  const typedArrayProto = Object.getPrototypeOf(Uint8Array.prototype);
  const arrayIterProto = Object.getPrototypeOf([][Symbol.iterator]());
  const iteratorProto = Object.getPrototypeOf(arrayIterProto);
  const stringIterProto = Object.getPrototypeOf(""[Symbol.iterator]());
  const mapIterProto = Object.getPrototypeOf(new Map()[Symbol.iterator]());
  const setIterProto = Object.getPrototypeOf(new Set()[Symbol.iterator]());
  const regExpStringIterProto = Object.getPrototypeOf("a".matchAll(/a/g));
  const generatorFnProto = Object.getPrototypeOf(sampleGenerator);
  const generatorFnCtor = generatorFnProto.constructor;
  const generatorProto = generatorFnProto.prototype;
  const asyncFnProto = Object.getPrototypeOf(sampleAsync);
  const asyncFnCtor = asyncFnProto.constructor;
  const asyncGeneratorFnProto = Object.getPrototypeOf(sampleAsyncGenerator);
  const asyncGeneratorFnCtor = asyncGeneratorFnProto.constructor;
  const asyncGeneratorProto = asyncGeneratorFnProto.prototype;
  const asyncIteratorProto = Object.getPrototypeOf(asyncGeneratorProto);

  const hidden = [
    ["Object.prototype", Object.prototype],
    ["Function.prototype", Function.prototype],
    ["%TypedArray%", typedArrayCtor],
    ["%TypedArray%.prototype", typedArrayProto],
    ["%IteratorPrototype%", iteratorProto],
    ["%ArrayIteratorPrototype%", arrayIterProto],
    ["%StringIteratorPrototype%", stringIterProto],
    ["%MapIteratorPrototype%", mapIterProto],
    ["%SetIteratorPrototype%", setIterProto],
    ["%RegExpStringIteratorPrototype%", regExpStringIterProto],
    ["%GeneratorFunction%", generatorFnCtor],
    ["%GeneratorFunction%.prototype", generatorFnProto],
    ["%GeneratorPrototype%", generatorProto],
    ["%AsyncFunction%", asyncFnCtor],
    ["%AsyncFunction%.prototype", asyncFnProto],
    ["%AsyncGeneratorFunction%", asyncGeneratorFnCtor],
    ["%AsyncGeneratorFunction%.prototype", asyncGeneratorFnProto],
    ["%AsyncGeneratorPrototype%", asyncGeneratorProto],
    ["%AsyncIteratorPrototype%", asyncIteratorProto],
  ];

  if (typeof Intl === "object" && Intl !== null) {
    hidden.push(["Intl", Intl]);
    const intlKeys = new Set([
      ...INTL_CONSTRUCTOR_NAMES,
      ...Object.getOwnPropertyNames(Intl),
    ]);
    for (const key of [...intlKeys].sort((left, right) => (left < right ? -1 : left > right ? 1 : 0))) {
      const value = Intl[key];
      if (typeof value === "function") {
        hidden.push([`Intl.${key}`, value]);
        if ("prototype" in value && value.prototype !== undefined) {
          hidden.push([`Intl.${key}.prototype`, value.prototype]);
        }
      }
    }
    if (typeof Intl.Segmenter === "function") {
      const sampleSegments = new Intl.Segmenter().segment("a");
      hidden.push(["%IntlSegmentsPrototype%", Object.getPrototypeOf(sampleSegments)]);
      hidden.push([
        "%IntlSegmentIteratorPrototype%",
        Object.getPrototypeOf(sampleSegments[Symbol.iterator]()),
      ]);
    }
  }

  if (typeof Iterator === "function") {
    hidden.push(["Iterator", Iterator]);
    if ("prototype" in Iterator && Iterator.prototype !== undefined) {
      hidden.push(["Iterator.prototype", Iterator.prototype]);
    }
    const sampleValues = [].values();
    if (typeof sampleValues.map === "function") {
      hidden.push([
        "%IteratorHelperPrototype%",
        Object.getPrototypeOf(sampleValues.map((x) => x)),
      ]);
    }
    if (typeof Iterator.from === "function") {
      const wrapped = Iterator.from({ next: () => ({ done: true, value: undefined }) });
      hidden.push(["%WrapForValidIteratorPrototype%", Object.getPrototypeOf(wrapped)]);
    }
  }

  if (typeof globalThis.crypto === "object" && globalThis.crypto !== null) {
    hidden.push(["crypto", globalThis.crypto]);
    const cryptoProto = Object.getPrototypeOf(globalThis.crypto);
    if (cryptoProto !== null) {
      hidden.push(["%CryptoPrototype%", cryptoProto]);
    }
    if (typeof globalThis.crypto.subtle === "object" && globalThis.crypto.subtle !== null) {
      hidden.push(["crypto.subtle", globalThis.crypto.subtle]);
      const subtleProto = Object.getPrototypeOf(globalThis.crypto.subtle);
      if (subtleProto !== null) {
        hidden.push(["%SubtleCryptoPrototype%", subtleProto]);
      }
    }
  }

  if (typeof globalThis.performance === "object" && globalThis.performance !== null) {
    hidden.push(["performance", globalThis.performance]);
    const perfProto = Object.getPrototypeOf(globalThis.performance);
    if (perfProto !== null) {
      hidden.push(["%PerformancePrototype%", perfProto]);
    }
  }

  if (typeof globalThis.navigator === "object" && globalThis.navigator !== null) {
    hidden.push(["navigator", globalThis.navigator]);
    const navProto = Object.getPrototypeOf(globalThis.navigator);
    if (navProto !== null) {
      hidden.push(["%NavigatorPrototype%", navProto]);
    }
  }

  for (const fnName of [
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
    "eval",
  ]) {
    if (typeof globalThis[fnName] === "function") {
      hidden.push([fnName, globalThis[fnName]]);
    }
  }

  return hidden;
};

const lockGlobalThisBindings = (frozen, failed) => {
  const alreadyRecorded = new Set(frozen);
  for (const name of Object.getOwnPropertyNames(globalThis)) {
    if (UNLOCKED_GLOBAL_BINDING_ALLOWLIST.includes(name)) {
      continue;
    }
    const desc = Object.getOwnPropertyDescriptor(globalThis, name);
    if (desc === undefined) {
      continue;
    }
    let value;
    try {
      value = globalThis[name];
    } catch (error) {
      failed.push({
        label: `globalThis.${name}`,
        error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
      });
      continue;
    }
    if (
      value === null ||
      value === undefined ||
      (typeof value !== "function" && typeof value !== "object")
    ) {
      continue;
    }
    if ("value" in desc && desc.writable === false && desc.configurable === false) {
      const label = `globalThis.${name}`;
      if (!alreadyRecorded.has(label)) {
        frozen.push(label);
        alreadyRecorded.add(label);
      }
      continue;
    }
    try {
      Object.defineProperty(globalThis, name, {
        value,
        writable: false,
        configurable: false,
        enumerable: desc.enumerable ?? false,
      });
      const after = Object.getOwnPropertyDescriptor(globalThis, name);
      if (
        after !== undefined &&
        "value" in after &&
        after.writable === false &&
        after.configurable === false
      ) {
        const label = `globalThis.${name}`;
        if (!alreadyRecorded.has(label)) {
          frozen.push(label);
          alreadyRecorded.add(label);
        }
      } else {
        failed.push({
          label: `globalThis.${name}`,
          error: "Failed to lock globalThis descriptor as non-writable and non-configurable",
        });
      }
    } catch (error) {
      failed.push({
        label: `globalThis.${name}`,
        error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
      });
    }
  }
};

const formatHardenFailureError = (first) =>
  first.label === "process.codegenFlag"
    ? new Error(`ironcage/harden check failed (${first.label}): ${first.error}`)
    : new Error(`ironcage/harden failed to freeze ${first.label}: ${first.error}`);

export const hardenIntrinsics = (options = {}) => {
  const throwOnFailure = options?.throwOnFailure ?? true;
  const lockPrepareStackTrace = options?.lockPrepareStackTrace ?? true;
  const requireCodegenFlag = options?.requireCodegenFlag === true;
  const extraTargets = Array.isArray(options?.extraTargets) ? options.extraTargets : [];
  const frozen = [];
  const failed = [];

  if (requireCodegenFlag && !isEvalBlockedByBehavior()) {
    const codegenFailure = {
      label: "process.codegenFlag",
      error: "--disallow-code-generation-from-strings is not active (EvalError guard inactive)",
    };
    if (throwOnFailure) {
      throw formatHardenFailureError(codegenFailure);
    }
    failed.push(codegenFailure);
  }

  if (lockPrepareStackTrace) {
    try {
      Object.defineProperty(Error, "prepareStackTrace", {
        value: Error.prepareStackTrace,
        writable: false,
        configurable: false,
      });
    } catch (error) {
      failed.push({
        label: "Error.prepareStackTrace",
        error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
      });
    }
  } else {
    try {
      const existingDesc = Object.getOwnPropertyDescriptor(Error, "prepareStackTrace");
      if (existingDesc === undefined || existingDesc.configurable === true) {
        let currentPrepareStackTrace = Error.prepareStackTrace;
        Object.defineProperty(Error, "prepareStackTrace", {
          enumerable: false,
          configurable: true,
          get() {
            return currentPrepareStackTrace;
          },
          set(value) {
            currentPrepareStackTrace = value;
          },
        });
      } else if (typeof existingDesc.set !== "function") {
        failed.push({
          label: "Error.prepareStackTrace",
          error: "TypeError: Error.prepareStackTrace is already locked non-configurable",
        });
      }
    } catch (error) {
      failed.push({
        label: "Error.prepareStackTrace",
        error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
      });
    }
  }

  for (const [label, proto] of NATIVE_ERROR_PROTOTYPES) {
    try {
      tameErrorPrototype(proto, label, ERROR_PROTOTYPE_TAMED_KEYS, failed);
    } catch (error) {
      failed.push({
        label,
        error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
      });
    }
  }

  for (const [label, target] of collectHiddenIntrinsics()) {
    freezeIfPresent(label, target, frozen, failed);
  }

  for (const prop of REGEXP_LEGACY_STATICS) {
    try {
      delete RegExp[prop];
      if (prop in RegExp || Object.hasOwn(RegExp, prop)) {
        failed.push({
          label: `RegExp.${prop}`,
          error: `Failed to delete RegExp legacy static '${prop}'`,
        });
      }
    } catch (error) {
      failed.push({
        label: `RegExp.${prop}`,
        error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
      });
    }
  }

  try {
    delete RegExp.prototype.compile;
    if ("compile" in RegExp.prototype || Object.hasOwn(RegExp.prototype, "compile")) {
      failed.push({
        label: "RegExp.prototype.compile",
        error: "Failed to delete RegExp.prototype.compile",
      });
    }
  } catch (error) {
    failed.push({
      label: "RegExp.prototype.compile",
      error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
    });
  }

  for (const name of collectGlobalIntrinsicNames()) {
    const value = globalThis[name];
    if (
      value === null ||
      value === undefined ||
      (typeof value !== "function" && typeof value !== "object")
    ) {
      continue;
    }
    freezeIfPresent(name, value, frozen, failed);
    if (typeof value === "function" && "prototype" in value) {
      freezeIfPresent(`${name}.prototype`, value.prototype, frozen, failed);
    }
  }

  lockGlobalThisBindings(frozen, failed);

  for (const entry of extraTargets) {
    if (Array.isArray(entry) && entry.length >= 2) {
      freezeIfPresent(String(entry[0]), entry[1], frozen, failed);
    }
  }

  if (throwOnFailure && failed.length > 0) {
    throw formatHardenFailureError(failed[0]);
  }

  return { frozen, skipped: [...SKIPPED_PROTOTYPES], sealedRegexes: [], failed };
};

export const inspectIntrinsicFreezeStatus = () => {
  const frozenStatus = {};
  for (const [label, target] of collectHiddenIntrinsics()) {
    frozenStatus[label] = Object.isFrozen(target);
  }
  for (const name of EXPLICIT_INTRINSIC_NAMES) {
    const value = globalThis[name];
    if (
      value === null ||
      value === undefined ||
      (typeof value !== "function" && typeof value !== "object")
    ) {
      continue;
    }
    frozenStatus[name] = Object.isFrozen(value);
    if (typeof value === "function" && "prototype" in value) {
      const protoLabel = `${name}.prototype`;
      if (!SKIPPED_PROTOTYPES.includes(protoLabel)) {
        frozenStatus[protoLabel] = Object.isFrozen(value.prototype);
      }
    }
  }
  let globalBindingsLocked = true;
  const inspectedGlobalNames = new Set();
  for (const name of Object.getOwnPropertyNames(globalThis)) {
    if (UNLOCKED_GLOBAL_BINDING_ALLOWLIST.includes(name)) {
      continue;
    }
    const desc = Object.getOwnPropertyDescriptor(globalThis, name);
    if (desc === undefined) {
      continue;
    }
    let value;
    try {
      value = globalThis[name];
    } catch {
      frozenStatus[`globalThis.${name}`] = false;
      globalBindingsLocked = false;
      inspectedGlobalNames.add(name);
      continue;
    }
    if (
      value === null ||
      value === undefined ||
      (typeof value !== "function" && typeof value !== "object")
    ) {
      continue;
    }
    const locked = "value" in desc && desc.writable === false && desc.configurable === false;
    frozenStatus[`globalThis.${name}`] = locked;
    inspectedGlobalNames.add(name);
    if (!locked) {
      globalBindingsLocked = false;
    }
  }
  for (const name of new Set([...EXPLICIT_INTRINSIC_NAMES, ...LOCKED_HOST_GLOBAL_NAMES])) {
    if (inspectedGlobalNames.has(name) || UNLOCKED_GLOBAL_BINDING_ALLOWLIST.includes(name)) {
      continue;
    }
    const desc = Object.getOwnPropertyDescriptor(globalThis, name);
    if (desc === undefined) {
      continue;
    }
    const locked = "value" in desc && desc.writable === false && desc.configurable === false;
    frozenStatus[`globalThis.${name}`] = locked;
    if (!locked) {
      globalBindingsLocked = false;
    }
  }
  const regexpLegacyStaticsRemoved = REGEXP_LEGACY_STATICS.every(
    (prop) => !(prop in RegExp) && !Object.hasOwn(RegExp, prop),
  );
  frozenStatus["RegExp.legacyStaticsRemoved"] = regexpLegacyStaticsRemoved;
  const regexpCompileRemoved =
    !("compile" in RegExp.prototype) && !Object.hasOwn(RegExp.prototype, "compile");
  frozenStatus["RegExp.prototype.compileRemoved"] = regexpCompileRemoved;
  const stackDesc = Object.getOwnPropertyDescriptor(Error, "prepareStackTrace");
  return {
    weakMapProtoFrozen: Object.isFrozen(WeakMap.prototype),
    prepareStackTraceWritable: stackDesc?.writable ?? true,
    prepareStackTraceConfigurable: stackDesc?.configurable ?? true,
    regexpLegacyStaticsRemoved,
    regexpCompileRemoved,
    globalBindingsLocked,
    frozenStatus,
  };
};

const NEUTERED_REGISTRY_MUTATORS = Object.freeze({
  add: Object.freeze(function disabledGlobalRegistryAdd() {
    throw new TypeError("z.globalRegistry.add() is disabled after runtime hardening");
  }),
  remove: Object.freeze(function disabledGlobalRegistryRemove() {
    throw new TypeError("z.globalRegistry.remove() is disabled after runtime hardening");
  }),
  clear: Object.freeze(function disabledGlobalRegistryClear() {
    throw new TypeError("z.globalRegistry.clear() is disabled after runtime hardening");
  }),
});

const warmAndCollectZodPrototypes = () => {
  const samples = [
    z.string(),
    z.number(),
    z.boolean(),
    z.bigint(),
    z.symbol(),
    z.undefined(),
    z.null(),
    z.any(),
    z.unknown(),
    z.never(),
    z.void(),
    z.date(),
    z.nan(),
    z.literal("x"),
    z.enum(["a"]),
    z.array(z.string()),
    z.object({ _: z.string() }),
    z.union([z.string(), z.number()]),
    z.discriminatedUnion("k", [z.object({ k: z.literal("a") })]),
    z.intersection(z.object({}), z.object({})),
    z.tuple([z.string()]),
    z.record(z.string(), z.string()),
    z.map(z.string(), z.string()),
    z.set(z.string()),
    z.lazy(() => z.string()),
    z.promise(z.string()),
    z.string().optional(),
    z.string().exactOptional(),
    z.string().nullable(),
    z.string().optional().nonoptional(),
    z.string().default("x"),
    z.string().prefault("x"),
    z.string().catch("x"),
    z.string().readonly(),
    z.string().refine(() => true),
    z.string().transform((x) => x),
    z.string().pipe(z.string()),
    z.email(),
    z.url(),
    z.uuid(),
    z.guid(),
    z.emoji(),
    z.nanoid(),
    z.cuid(),
    z.cuid2(),
    z.ulid(),
    z.xid(),
    z.ksuid(),
    z.ipv4(),
    z.ipv6(),
    z.cidrv4(),
    z.cidrv6(),
    z.base64(),
    z.base64url(),
    z.e164(),
    z.jwt(),
    z.iso.date(),
    z.iso.time(),
    z.iso.datetime(),
    z.iso.duration(),
    new z.ZodError([]),
  ];
  const seen = new Set();
  const protos = [];
  for (const sample of samples) {
    let cur = Object.getPrototypeOf(sample);
    while (
      cur !== null &&
      cur !== Object.prototype &&
      cur !== Error.prototype &&
      cur !== Function.prototype
    ) {
      if (!seen.has(cur)) {
        seen.add(cur);
        const ctorName =
          typeof cur.constructor === "function" && cur.constructor.name
            ? cur.constructor.name
            : `ZodProto#${String(protos.length)}`;
        protos.push([`zod.${ctorName}.prototype`, cur]);
      }
      cur = Object.getPrototypeOf(cur);
    }
  }
  return protos;
};

export const hardenZodGlobals = () => {
  const frozen = [];
  const sealedRegexes = [];
  const failed = [];
  try {
    z.object({ _: z.string() }).safeParse({});
  } catch (error) {
    failed.push({
      label: "zod.warmup",
      error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
    });
  }
  try {
    for (const [label, proto] of warmAndCollectZodPrototypes()) {
      freezeIfPresent(label, proto, frozen, failed);
    }
  } catch (error) {
    failed.push({
      label: "zod.prototypes",
      error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
    });
  }
  try {
    const cfg = z.config();
    freezeIfPresent("zod.config", cfg, frozen, failed);
  } catch (error) {
    failed.push({
      label: "zod.config",
      error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
    });
  }
  if ("__zod_globalConfig" in globalThis) {
    try {
      Object.defineProperty(globalThis, "__zod_globalConfig", {
        value: globalThis.__zod_globalConfig,
        writable: false,
        configurable: false,
      });
      frozen.push("globalThis.__zod_globalConfig");
    } catch (error) {
      failed.push({
        label: "globalThis.__zod_globalConfig",
        error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
      });
    }
  }
  if (z.globalRegistry !== null && z.globalRegistry !== undefined && typeof z.globalRegistry === "object") {
    for (const method of ["add", "remove", "clear"]) {
      try {
        Object.defineProperty(z.globalRegistry, method, {
          value: NEUTERED_REGISTRY_MUTATORS[method],
          writable: false,
          configurable: false,
          enumerable: false,
        });
      } catch (error) {
        failed.push({
          label: `zod.globalRegistry.${method}`,
          error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
        });
      }
    }
    freezeIfPresent("zod.globalRegistry", z.globalRegistry, frozen, failed);
    const regProto = Object.getPrototypeOf(z.globalRegistry);
    if (regProto !== null && regProto !== Object.prototype) {
      freezeIfPresent("zod.globalRegistry.prototype", regProto, frozen, failed);
    }
  }
  if (z.regexes !== null && z.regexes !== undefined && typeof z.regexes === "object") {
    if (z.regexes[Symbol.toStringTag] === "Module") {
      // ES Module Namespace objects are non-extensible and reject all property writes with
      // TypeError, but Object.freeze throws because module bindings report writable: true.
      if (!Object.isExtensible(z.regexes)) {
        frozen.push("zod.regexes");
      } else {
        failed.push({
          label: "zod.regexes",
          error: "Expected module namespace zod.regexes to be non-extensible",
        });
      }
    } else {
      freezeIfPresent("zod.regexes", z.regexes, frozen, failed);
    }
    for (const [key, value] of Object.entries(z.regexes)) {
      if (typeof value === "function") {
        freezeIfPresent(`zod.regexes.${key}`, value, frozen, failed);
      } else if (value instanceof RegExp) {
        // Zod 4 (node_modules/zod/v4/core/checks.js:344,363) unconditionally writes
        // `def.pattern.lastIndex = 0` in strict mode before `.test()`, so freezing
        // `z.regexes.*` RegExp instances crashes `z.email().safeParse(...)`.
        // `Object.preventExtensions(value)` plus deleting `RegExp.prototype.compile`
        // and freezing `RegExp.prototype` keeps pattern/flags immutable without
        // breaking Zod's `lastIndex = 0` reset.
        try {
          Object.preventExtensions(value);
          sealedRegexes.push(`zod.regexes.${key}`);
        } catch (error) {
          failed.push({
            label: `zod.regexes.${key}`,
            error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
          });
        }
      } else if (value !== null && typeof value === "object") {
        freezeIfPresent(`zod.regexes.${key}`, value, frozen, failed);
      }
    }
  }
  lockGlobalThisBindings(frozen, failed);
  return { frozen, sealedRegexes, failed };
};

class __HardenTaggedErrorProbe extends Data.TaggedError("__HardenTaggedErrorProbe") {}
const taggedErrorAnonBase = Object.getPrototypeOf(__HardenTaggedErrorProbe);
const dataErrorCtor = Object.getPrototypeOf(taggedErrorAnonBase);
const yieldableErrorCtor = Object.getPrototypeOf(dataErrorCtor);

const effectSucceedProto = Object.getPrototypeOf(Effect.succeed(0));
const effectFailProto = Object.getPrototypeOf(Effect.fail("e"));
const effectSyncProto = Object.getPrototypeOf(Effect.sync(() => 0));
const exitSucceedProto = Object.getPrototypeOf(Exit.succeed(0));
const exitFailProto = Object.getPrototypeOf(Exit.fail("e"));
const optionSomeProto = Object.getPrototypeOf(Option.some(0));
const optionNoneProto = Object.getPrototypeOf(Option.none());
const optionBaseProto = Object.getPrototypeOf(optionSomeProto);
const sampleCauseFail = Cause.fail("e");
const causeProto = Object.getPrototypeOf(sampleCauseFail);
const causeFailProto = Object.getPrototypeOf(sampleCauseFail.reasons[0]);
const causeDieProto = Object.getPrototypeOf(Cause.die("e").reasons[0]);
const causeInterruptProto = Object.getPrototypeOf(Cause.interrupt(1).reasons[0]);
const layerProto = Object.getPrototypeOf(Layer.empty);
const contextProto = Object.getPrototypeOf(Context.empty());
const dataClassProto = Data.Class.prototype;
const dataClassBaseProto = Object.getPrototypeOf(dataClassProto);
const redactedProto = Object.getPrototypeOf(Redacted.make(""));
const schemaProto = Object.getPrototypeOf(Schema.String);
const schemaAstProto = Object.getPrototypeOf(Schema.String.ast);
const schemaAstBaseProto = Object.getPrototypeOf(schemaAstProto);
const schemaGetterProto = Object.getPrototypeOf(SchemaGetter.passthrough());

const EFFECT_TAMED_PROTOTYPES = [
  ["Data.Error.prototype", dataErrorCtor?.prototype],
  ["YieldableError.prototype", yieldableErrorCtor?.prototype],
  ["Effect.succeed.prototype", effectSucceedProto],
  ["Effect.fail.prototype", effectFailProto],
  ["Effect.sync.prototype", effectSyncProto],
  ["Exit.succeed.prototype", exitSucceedProto],
  ["Exit.fail.prototype", exitFailProto],
  ["Option.some.prototype", optionSomeProto],
  ["Option.none.prototype", optionNoneProto],
  ["Option.base.prototype", optionBaseProto],
  ["Cause.prototype", causeProto],
  ["Cause.Fail.prototype", causeFailProto],
  ["Cause.Die.prototype", causeDieProto],
  ["Cause.Interrupt.prototype", causeInterruptProto],
  ["Layer.prototype", layerProto],
  ["Context.prototype", contextProto],
  ["Data.Class.prototype", dataClassProto],
  ...(dataClassBaseProto !== null && dataClassBaseProto !== Object.prototype
    ? [["Data.Class.base.prototype", dataClassBaseProto]]
    : []),
  ["Redacted.prototype", redactedProto],
  ["Schema.prototype", schemaProto],
  ["Schema.AST.prototype", schemaAstProto],
  ...(schemaAstBaseProto !== null && schemaAstBaseProto !== Object.prototype
    ? [["Schema.AST.base.prototype", schemaAstBaseProto]]
    : []),
  ["SchemaGetter.prototype", schemaGetterProto],
];

const EFFECT_PRIMITIVE_TARGETS = [
  [
    "ServiceProto",
    Object.getPrototypeOf(Context.Service("ironcage/__BootstrapServiceProtoProbe")),
  ],
  ["Data.Error", dataErrorCtor],
  ["YieldableError", yieldableErrorCtor],
  ...EFFECT_TAMED_PROTOTYPES,
  ["Layer.empty", Layer.empty],
  ["Effect.void", Effect.void],
  ["Effect.undefined", Effect.undefined],
  ["Effect.succeedNone", Effect.succeedNone],
  ["Effect.yieldNow", Effect.yieldNow],
  ["Effect.never", Effect.never],
  ["Effect.interrupt", Effect.interrupt],
  ["Effect.Do", Effect.Do],
  ["Effect.abortSignal", Effect.abortSignal],
  ["Effect.currentParentSpan", Effect.currentParentSpan],
  ["Effect.currentSpan", Effect.currentSpan],
  ["Effect.fiber", Effect.fiber],
  ["Effect.fiberId", Effect.fiberId],
  ["Effect.tracer", Effect.tracer],
  ["Effect.txRetry", Effect.txRetry],
];

export const hardenEffectPrimitives = () => {
  const frozen = [];
  const failed = [];
  for (const [label, proto] of EFFECT_TAMED_PROTOTYPES) {
    try {
      tameErrorPrototype(proto, label, Object.getOwnPropertyNames(proto), failed);
    } catch (error) {
      failed.push({
        label,
        error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
      });
    }
  }
  for (const [label, target] of EFFECT_PRIMITIVE_TARGETS) {
    freezeIfPresent(label, target, frozen, failed);
  }
  return { frozen, failed };
};

const EFFECT_TAMED_PROTOTYPE_LABELS = new Set(EFFECT_TAMED_PROTOTYPES.map(([label]) => label));
const EFFECT_ERROR_BASE_PROTOTYPE_LABELS = new Set([
  "Data.Error.prototype",
  "YieldableError.prototype",
]);

const isEffectPrototypeTamedAndFrozen = (label, target) => {
  if (
    target === null ||
    target === undefined ||
    (typeof target !== "object" && typeof target !== "function") ||
    !Object.isFrozen(target)
  ) {
    return false;
  }
  const requireSetterOnAll = EFFECT_ERROR_BASE_PROTOTYPE_LABELS.has(label);
  for (const key of Object.getOwnPropertyNames(target)) {
    const desc = Object.getOwnPropertyDescriptor(target, key);
    if (desc === undefined || "value" in desc) {
      return false;
    }
    if (requireSetterOnAll) {
      if (!("get" in desc && typeof desc.set === "function")) {
        return false;
      }
    } else if (typeof desc.get !== "function") {
      return false;
    }
  }
  return true;
};

export const inspectEffectFreezeStatus = () => {
  const frozenStatus = {};
  for (const [label, target] of EFFECT_PRIMITIVE_TARGETS) {
    frozenStatus[label] = EFFECT_TAMED_PROTOTYPE_LABELS.has(label)
      ? isEffectPrototypeTamedAndFrozen(label, target)
      : Object.isFrozen(target);
  }
  return frozenStatus;
};

export const inspectZodFreezeStatus = () => {
  const frozenStatus = {};
  try {
    frozenStatus["zod.config"] = Object.isFrozen(z.config());
  } catch {
    frozenStatus["zod.config"] = false;
  }
  const cfgDesc = Object.getOwnPropertyDescriptor(globalThis, "__zod_globalConfig");
  frozenStatus["globalThis.__zod_globalConfig"] =
    cfgDesc !== undefined && cfgDesc.writable === false && cfgDesc.configurable === false;
  const regProto =
    z.globalRegistry !== null && z.globalRegistry !== undefined
      ? Object.getPrototypeOf(z.globalRegistry)
      : null;
  frozenStatus["zod.globalRegistry.shallowFrozen"] =
    Object.isFrozen(z.globalRegistry) &&
    (regProto === null || regProto === Object.prototype || Object.isFrozen(regProto));
  frozenStatus["zod.globalRegistry.mutatorsNeutered"] = ["add", "remove", "clear"].every(
    (method) => {
      const desc = Object.getOwnPropertyDescriptor(z.globalRegistry, method);
      return (
        desc !== undefined &&
        desc.value === NEUTERED_REGISTRY_MUTATORS[method] &&
        desc.writable === false &&
        desc.configurable === false
      );
    },
  );
  if (z.regexes !== null && z.regexes !== undefined && typeof z.regexes === "object") {
    frozenStatus["zod.regexes"] =
      z.regexes[Symbol.toStringTag] === "Module"
        ? !Object.isExtensible(z.regexes)
        : Object.isFrozen(z.regexes);
    const compileRemoved = !("compile" in RegExp.prototype);
    for (const [key, value] of Object.entries(z.regexes)) {
      if (typeof value === "function") {
        frozenStatus[`zod.regexes.${key}`] = Object.isFrozen(value);
      } else if (value instanceof RegExp) {
        frozenStatus[`zod.regexes.${key}.nonExtensible`] =
          !Object.isExtensible(value) && compileRemoved;
      } else if (value !== null && typeof value === "object") {
        frozenStatus[`zod.regexes.${key}`] = Object.isFrozen(value);
      }
    }
  }
  frozenStatus["zod.ZodString.prototype"] = Object.isFrozen(z.ZodString.prototype);
  frozenStatus["zod.ZodObject.prototype"] = Object.isFrozen(z.ZodObject.prototype);
  frozenStatus["zod.ZodError.prototype"] = Object.isFrozen(z.ZodError.prototype);
  return frozenStatus;
};

export const hardenRuntime = (options = {}) => {
  const throwOnFailure = options?.throwOnFailure ?? true;
  const requireCodegenFlag = options?.requireCodegenFlag ?? true;
  if (throwOnFailure && requireCodegenFlag && !isEvalBlockedByBehavior()) {
    throw formatHardenFailureError({
      label: "process.codegenFlag",
      error: "--disallow-code-generation-from-strings is not active (EvalError guard inactive)",
    });
  }
  const intrinsicReport = hardenIntrinsics({
    ...options,
    throwOnFailure: false,
    requireCodegenFlag,
  });
  const effectReport = hardenEffectPrimitives();
  const zodReport = hardenZodGlobals();
  const frozen = [...intrinsicReport.frozen, ...effectReport.frozen, ...zodReport.frozen];
  const failed = [...intrinsicReport.failed, ...effectReport.failed, ...zodReport.failed];
  if (throwOnFailure && failed.length > 0) {
    throw formatHardenFailureError(failed[0]);
  }
  return {
    frozen,
    skipped: [...intrinsicReport.skipped],
    sealedRegexes: [...zodReport.sealedRegexes],
    failed,
  };
};
