# Ironcage

> Deterministic TypeScript and Effect-TS harness for autonomous AI coding agents.

[![TypeScript](https://img.shields.io/badge/TypeScript-6.0-blue.svg?logo=typescript)](https://www.typescriptlang.org/)
[![Effect-TS](https://img.shields.io/badge/Effect--TS-4.0-black.svg?logo=effect)](https://effect.website/)
[![ESLint](https://img.shields.io/badge/AST%20Guard-ESLint%2010-4B32C3.svg?logo=eslint)](https://eslint.org/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-green.svg)](LICENSE)
[![Zero-Escape AST](https://img.shields.io/badge/Type%20Escapes-0%20Allowed-red.svg)](#guarantees)

Ironcage is a quality gate for AI-written TypeScript. The fence is ESLint plus a strict compiler. Host I/O is an Effect capability. Personal data is a `ClassifiedBox` that does not stringify, inspect, or log as plaintext. `ironcage review` sends a diff to a model that is not the author, using a key you supply. `ironcage doctor` checks that key and the provider, and it prints `set` or `missing`.

Start with [docs/walkthrough.md](docs/walkthrough.md). The license is [Apache-2.0](LICENSE). Publishing to npm and changing repository visibility are maintainer steps in [docs/launch-checklist.md](docs/launch-checklist.md). Report security issues through [SECURITY.md](SECURITY.md).

## Agent guidance

Ironcage is AI-first and ships guidance for coding agents on purpose. These files are part of the repository, not leftover editor settings.

- [`AGENTS.md`](AGENTS.md) is the source of truth for the fence, classified data, and the verification commands.
- [`CLAUDE.md`](CLAUDE.md), [`.cursorrules`](.cursorrules), and [`.github/copilot-instructions.md`](.github/copilot-instructions.md) are short pointers so Claude Code, Cursor, and GitHub Copilot load that same guidance.
- [`.agent/skills/ironcage/SKILL.md`](.agent/skills/ironcage/SKILL.md) is the skill entry for agents that read the skill format.

Change the rules in `AGENTS.md`. The pointer files stay thin so a second copy cannot drift. To scaffold `checklist/`, `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, and `.github/copilot-instructions.md` into another repository without overwriting existing files unless `--force` is passed:

```bash
node scripts/ironcage.mjs init [--dir <target>] [--force]
```

## Guarantees

1. **Logging cannot call `console`.** `console`, `process`, `globalThis`, `fetch`, `Function`, `Reflect`, `window`, and `eval` are banned globals. `src/capabilities/logger.ts` is the only file allowed to call `console`. Everything else logs through the `Logger` capability.
2. **Host modules stay in `src/capabilities/`.** Imports of `fs`, `child_process`, `net`, `http`, `https`, `os`, `vm`, `worker_threads`, `process`, and the other roots in `scripts/fence-policy.mjs` are errors in both the `name` and `node:name` forms, including subpaths such as `fs/promises`. Dynamic `import()` and `require()` are syntax errors. `globalThis.process` and computed `globalThis["process"]` are syntax errors.
3. **The fence is locked.** Inline `eslint-disable` comments are ignored (`noInlineConfig`). CI checks a SHA-256 lock of the config, the policy, the verifier, CODEOWNERS, and the workflow, and it re-reads the loaded rule set. See [docs/fence-lock.md](docs/fence-lock.md).
4. **Declassification is audited.** `declassify` records who (`actor`), why (`purpose`), and when (`Clock.nowIso`). The entry has no value field, and the call is refused if a recorded field would contain the value. `toJSON`, `toString`, `valueOf`, and Node inspect all return `[REDACTED_<Tag>]`.
5. **Dropped logs are visible.** `safeLog` accepts only a `string` at compile time. `safeLogRuntime` increments `readDroppedLogCount()` and writes a `Logger` warning that does not include the refused value.

The fence is lint and CI. It is not a runtime sandbox: executing a file with Node does not run ESLint. Because ESM static `import` statements hoist and evaluate before top-level module code, library consumers importing `dist/` directly must start Node with `--disallow-code-generation-from-strings` and invoke `hardenRuntime()` **before** importing `dist/` — either via a `--import` preload module or via a bootstrap entry module that calls `import { hardenRuntime } from "ironcage/harden"; hardenRuntime();` and then dynamically `await import(...)`s `dist/` and application modules. Importing `dist/` alone freezes only Ironcage's own exported facades, service tags (`freezeServiceTag`), and `Data.TaggedError` classes plus their per-class anonymous bases (`freezeErrorClass`), leaving Effect shared/operation prototypes (`Data.Error.prototype`, `YieldableError.prototype`, `Effect`/`Option`/`Exit`/`Cause`/`Redacted` prototypes), Zod schema prototypes, and built-in/host globals unfrozen until `hardenRuntime()` runs.

`hardenRuntime()` combines two distinct Effect/Zod hardening and verification mechanisms:
- **Seeded + module-export hardening inventories:** `collectEffectHardeningTargets()` and `collectZodHardeningTargets()` build unique-labeled seeded + module-export hardening inventories — covering non-Exit Effect combinators such as `Effect.exit` and `Effect.withFiberSucceed`, `Config`, `Metric`, `DateTime`, `Semaphore`, `Latch`, `Effectable`, `PubSub`, `Optic`, `Match`, `Layer` MemoMap, Effect error/module constructors (plus constructor superclasses and generator/empty ES class prototypes), every exported function and non-Module Effect singleton value (such as `Schema.String`, own data-property `.ast`/value graphs, and `Cause.empty.reasons`), every dynamically enumerated zero-argument singleton factory output (`Option.none()`, `Context.empty()` with pre-warmed `_fiberCache`/`_flat` and frozen read-only collection facades on `base`/`_flat`, `Chunk.empty()`, `HashMap.empty()._root`, etc.), deep-frozen CLI containment exports (`CLI_CONTAINMENT_LAYER`, `CONTAINED_CONFIG_PROVIDER`, `CONTAINED_LOGGER_LAYER`, `silentConsole`), and Zod schema prototypes/constructors/config/constants plus sealed `z.core.util` `Set`s — verified by `inspectEffectFreezeStatus()` and `inspectZodFreezeStatus()` (whose key counts match the unique target counts). Every `Context.Reference` export (29 in `effect@4.1.4`) (`Context.isReference(x) === true`, such as `Logger.CurrentLoggers`, `Console.Console`, `ConfigProvider.ConfigProvider`, `References.*`, `Clock.Clock`, `Scheduler.Scheduler`, and `Tracer.Tracer`) is pre-warmed, descriptor-locked with strict locked data descriptors on `key`, `~effect/Context/Reference`, and `defaultValue` (accepting a getter-only accessor ONLY on `~effect/Context/defaultValue` for the 3 allowlisted CLI refs — `Logger.CurrentLoggers`, `Console.Console`, `ConfigProvider.ConfigProvider` — when authenticated by `isRegisteredCliContainmentGetter()` backed by the internalized `scripts/effect-containment.mjs` private `WeakMap` containment registry, unexported from `package.json` `"exports"`, with zero caller-supplied predicates or fallbacks, no exported `setActiveCliContainmentOverrides`, a one-shot capability token `{ setOverrides }` returned by `installCliRootContainmentHook()`, and `upgradeCliContainmentDefault` locked once hardening completes), and frozen (`Object.isFrozen === true`), alongside its override-mistake-tamed and frozen shared `ServiceProto`; in the CLI, `scripts/bootstrap-harden.mjs` installs the CLI root containment hook (`installCliRootContainmentHook()`, declared in `scripts/cli-runtime.d.mts`, which throws `ironcage: CLI containment hook must be installed before hardenRuntime()` if called after hardening, while contained async runners fail loud asynchronously if run after hardening without the hook) before `hardenRuntime()`, so **0** `Context.Reference` instances stay writable for `cli-runtime`.
- **Inventory-independent completeness walk:** `hardenRuntime()` additionally executes an inventory-independent post-hardening discovery-completeness walk: `collectEffectHardeningTargets()` builds the 8,509-target Effect hardening inventory (`228` `tamed-proto`, `8,252` `value`, `29` `context-ref` in `effect@4.1.4`, walking own data-property graphs via `Reflect.ownKeys` data descriptors across exported singletons and `Schema` `.ast` value graphs plus deep-frozen `CLI_CONTAINMENT_LAYER` / `CONTAINED_CONFIG_PROVIDER` / `CONTAINED_LOGGER_LAYER` / `silentConsole`) and `collectZodHardeningTargets()` builds the 1,792-target Zod hardening inventory (`185` `ctor`, `187` `proto`, `1,420` `value`, including deep-frozen `z.config()` `memoizer`/`alloc`/`guard`/`attach`/`localeError`, `z.core.util.allowsEval`, `BIGINT_FORMAT_RANGES`, `NUMBER_FORMAT_RANGES`, `z.TimePrecision`, `z.ZodFirstPartyTypeKind`, `z.ZodIssueCode`, `z.core.version`, and sealed `z.core.util.primitiveTypes` & `z.core.util.propertyKeyTypes` via guarded `Set.prototype.{add,delete,clear}` backed by `SEALED_RAW_SETS` with exact membership contents verified by `inspectZodFreezeStatus()`), while `findUnhardenedReachableEffectPrototypes()` walks own data-property graphs (`Reflect.ownKeys` data descriptors) across all `EffectPkg` module exports (`DISCOVERY_EFFECT_NAMESPACE_NAMES`, derived from canonical `ALLOWED_SRC_EFFECT_IMPORTS` plus every remaining `EffectPkg` `Module` namespace, skipping native built-in stop prototypes and ephemeral probe objects) — including every exported function and non-Module object singleton value (such as `Schema.String` and own data-property `.ast`/value graphs) and every dynamically enumerated zero-argument singleton factory result — plus the public `Effect.*` combinator surface (with non-Exit probes, excluding `run*`/`fork*` runners and unexported private factories), the seeded synchronous collection/factory samples (`HashMap` HAMT internal node prototypes `Node`/`EmptyNode`/`LeafNode`/`IndexedNode`/`CollisionNode`/`ArrayNode`, `HashSet`, `Trie`, `MutableHashMap`), and every `Context.Reference` export (29 in `effect@4.1.4`) together with its cached default value (12 frozen object/array/class defaults including `Clock.Clock`/`ClockImpl.prototype` and `References.Scheduler`/`MixedScheduler.prototype`), replacing `Context.empty()` `base`/`_flat`, `z.globalRegistry` `_map`/`_idmap`, `Logger.CurrentLoggers`, and `ErrorReporter.CurrentErrorReporters` with frozen read-only collection facades (plain frozen objects with no `Map`/`Set`/`WeakMap`/`WeakSet` internal slots so borrowed `.call` mutators throw `TypeError`, verified by the post-hardening raw-collection internal-slot check and `Context.empty().mapUnsafe.size === 0`), failing closed (`ironcage/harden check failed (...)`) if any walked own data-property prototype, exported function or singleton value, zero-argument factory singleton value, `Context.Reference` descriptor lock, cached default, or `~effect/Effect/evaluate` carrier across that walked and sampled surface remains extensible, writable, or configurable; explicit accepted residuals are `Metric.MetricRegistry` default `Map` (mutated in place by `Metric` updates; wrapper is non-extensible only and its `Map` entries remain mutable), `Console.Console` (`globalThis.console`, in `VALUE_FREEZE_EXEMPT_GLOBALS`), host intrinsics in `VALUE_FREEZE_EXEMPT_GLOBALS` / `UNLOCKED_GLOBAL_BINDING_ALLOWLIST`, `Context.Reference` `.prototype` objects, prototype member functions on `"tamed-proto"` targets, accessor-reached lazy graphs (such as `Terminal.QuitError` static fields and `.ast`), `Error.stackTraceLimit`, `z.regexes.*` `lastIndex`, `globalThis["~effect/Fiber/currentFiber"]`, unseeded data-dependent private classes outside the sampled factory surface, recursive walk depth versus V8 call-stack limit and breadth cost on pathologically deep/wide chains, cross-realm (`node:vm`) or pre-import-captured `Set.prototype` mutators (noting `inspectZodFreezeStatus()` verifies exact `z.core.util.primitiveTypes` and `z.core.util.propertyKeyTypes` membership contents post-hardening), and cross-module / arbitrary higher-order parameter indirection on borrowed `Array` mutators in static lint (backed at runtime by `hardenRuntime()` deep-freezing Effect/Zod arrays). Note that `HardenOptions.extraEffectTargets` and `extraZodTargets` are verification-only post-hardening checks (no taming or freezing is attempted on them, unlike `extraTargets`), formatting failures as `ironcage/harden check failed (...)`.
- **`effect` peer dependency, consumer resolution & duplicate-instance checks (`>=4.1.4 <4.1.7`):** `package.json` declares `effect` in `peerDependencies` as `">=4.1.4 <4.1.7"` (kept identical to `SUPPORTED_EFFECT_RANGE` and enforced by `tests/fence/invariants.test.ts`, with `"effect": "4.1.4"` in `devDependencies` for this repository and no `peerDependenciesMeta` entry). Because `peerDependencies.effect` is `">=4.1.4 <4.1.7"`, a fresh install resolves `effect` to `4.1.6` (`hardenRuntime()` returns `failed: []`); installing `ironcage` into a project whose `dependencies.effect` is a caret range such as `"^4.1.4"` silently narrows/downgrades that project's `effect` to `4.1.6` (for example from `4.2.1` to `4.1.6`); and a project pinned to `effect` `4.1.7` or `4.2.x` is refused by `npm install` with `ERESOLVE` (or, if forced with `--legacy-peer-deps`, fails closed at startup with `effect.unsupportedVersion`). Consumers are recommended to pin `effect` explicitly to a supported version (for example `"4.1.6"`). `hardenRuntime()` fails closed on `effect.unsupportedVersion` (outside `>=4.1.4 <4.1.7`, emitted before/without `Context.Reference` errors), `effect.duplicateInstance` (loaded-only detection of a second resolved `effect` copy via V8 `node:inspector` `Debugger.scriptParsed`, CJS `require.cache`, and `module.registerHooks` `load` guard — identifying both `package.json` `name === "effect"` and enclosing `effect` directories including missing, nameless, or renamed `package.json` copies, with no `cwd`/`argv[1]` disk probing and showing the dedupe hint only when both realpaths share the same outermost `node_modules` parent or a common npm workspace root), or `effect.duplicateCheckUnavailable` (with zero opt-out flag, option, or environment variable) whenever `node:inspector` or any duplicate-check leg is unavailable or denied — including `node --permission` without `--allow-inspector` (empirically, Node 22.x `--permission` has no `--allow-inspector` flag, whereas Node 24+ supports `--allow-inspector`) and custom `--without-inspector` Node builds; the only remaining blind spots are (i) `node:worker_threads` workers (which run in separate isolates and do not inherit synchronous `module.registerHooks` unless each worker imports and runs `ironcage/harden` itself), and (ii) single-file pre-bundled/inlined copies executed from a non-`effect` path with no `effect` directory or `effect` `package.json` metadata on disk. Dependabot `effect` bumps outside the supported range (`>= 4.1.7`) fail closed by design and are ignored in `.github/dependabot.yml` (which also suppresses Dependabot security update PRs for `effect >= 4.1.7`, so GitHub security alerts and `npm audit` must be watched manually) until the upgrade runbook is completed, and CI runs a separate `effect newest in-range` job against the newest in-range `effect` release; see [docs/threat-model.md#upgrading-effect](docs/threat-model.md#upgrading-effect).
- **Process-wide side effects & measured runtime cost:**
  1. **`Set.prototype.{add,delete,clear}` wrappers (`SEALED_RAW_SETS`):** `hardenIntrinsics()` replaces `Set.prototype.add`, `Set.prototype.delete`, and `Set.prototype.clear` process-wide with guarded wrappers (`Set.prototype.add.toString()` no longer shows `[native code]`). Same-machine Windows x64 medians (5 fresh runs after 1 warmup) for `2,000,000` `Set.prototype.add` calls: `20 x 100,000` fresh-`Set` unique-key adds — Node `v22.15.0` `246.9 ms` native vs `352.3 ms` hardened (`+42.7%`), `v22.24.0` `199.9 ms` vs `244.7 ms` (`+22.4%`), `v24.24.0` `188.1 ms` vs `183.8 ms` (within hash-table allocation noise; panel Linux Node 24: ~160 ms native vs ~235–307 ms hardened); pure wrapper-overhead hot loop (`2,000,000` `s.add(i & 1023)` on a warmed 1,024-entry `Set`) — `v22.15.0` `42.1 ms` vs `49.3 ms` (`+17.1%`), `v22.24.0` `44.4 ms` vs `54.0 ms` (`+21.6%`), `v24.24.0` `28.4 ms` vs `44.1 ms` (`+55.3%`). The wrapper seal does not block `Set` methods obtained from another `node:vm` realm or captured before `hardenIntrinsics()`, while `inspectZodFreezeStatus()` verifies both wrapper identity and exact `z.core.util.primitiveTypes` / `z.core.util.propertyKeyTypes` membership contents (via bound `Set.prototype.size`/`has`).
  2. **Permanent import-time `module.registerHooks` `load` hook:** Importing `ironcage/harden` installs a permanent process-wide `module.registerHooks` `load` hook at import time (before `hardenRuntime()`, failing closed if `registerHooks` is unavailable on Node `<22.15.0`), and the hook remains active for the life of the process. After `hardenRuntime()`, any later `file://` load from a second `effect` copy throws `effect.duplicateInstance` at import time.
  3. **Transient in-process `node:inspector` `Session`:** `hardenRuntime()` opens a transient in-process `node:inspector` `Session` and runs `Debugger.enable` (`{ maxScriptsCacheSize: 0 }`) / `Debugger.disable` to collect already-evaluated `file://` script URLs via `Debugger.scriptParsed`. Runtime hardening (`scripts/harden-intrinsics.mjs`) uses `node:inspector` intentionally, while ESLint fence rules still ban `src/` consumer code from importing `inspector`/`node:inspector`.
  4. **Startup & recurring cost:** Hardening incurs both startup and recurring runtime costs: alongside startup freezing (`8,509` Effect targets + `1,792` Zod targets) and duplicate-`effect` inspection, callers pay the recurring per-`Set.{add,delete,clear}` wrapper check and per-`file://`-module-load hook check above. Same-machine Windows x64 medians (5 fresh runs after 1 warmup), `abd73585` vs Round 16 HEAD:

     | Node version | `hardenRuntime()` call (`abd73585` -> HEAD) | `hardenRuntime()` fresh-process wall (`abd73585` -> HEAD) | `node scripts/ironcage.mjs --help` (`abd73585` -> HEAD) |
     | --- | --- | --- | --- |
     | `v22.15.0` | `2,897.9 ms` -> `4,953.5 ms` | `5,163.0 ms` -> `7,008.2 ms` | `4,559.1 ms` -> `7,706.7 ms` |
     | `v22.24.0` | `2,781.0 ms` -> `3,901.7 ms` | `4,639.8 ms` -> `5,514.1 ms` | `4,455.5 ms` -> `5,165.7 ms` |
     | `v24.24.0` | `752.3 ms` -> `1,445.7 ms` | `2,113.4 ms` -> `2,679.2 ms` | `2,226.6 ms` -> `3,852.3 ms` |

     Node 22 (`v22.24.0` / `v22.15.0`) is ~2.1x–3.4x slower than Node 24 (`v24.24.0`) during hardening (consistent with the ~2.2x Linux panel factor) because V8 12.4 in Node 22 handles thousands of `Object.freeze` / descriptor-lock hidden-class transitions more slowly than V8 13.6 in Node 24. CI does not enforce a wall-clock startup-budget test because shared runner CPU jitter makes wall-clock assertions flaky; regressions are caught deterministically via target-inventory and freeze-invariant tests.
- **`ironcage/harden` export surface (`scripts/harden-intrinsics.d.mts`):** Enforced 1-to-1 with `scripts/harden-intrinsics.d.mts` by `tests/fence/invariants.test.ts`, comprising **12 public runtime exports** (`hardenRuntime`, `hardenIntrinsics`, `hardenEffectPrimitives`, `hardenZodGlobals`, `inspectIntrinsicFreezeStatus`, `inspectEffectFreezeStatus`, `inspectZodFreezeStatus`, `collectEffectHardeningTargets`, `collectZodHardeningTargets`, `findUnhardenedReachableEffectPrototypes`, `UNLOCK_ELIGIBLE_HOST_GLOBALS`, `LOCKED_GLOBAL_DENYLIST`, plus TypeScript option/report types) and **19 `@internal` exports** used by fence invariants and tests (`ALLOWED_SRC_EFFECT_IMPORTS`, `SUPPORTED_EFFECT_RANGE`, `isSupportedEffectVersion`, `installEffectDuplicateLoadHook`, `checkEffectDuplicateInstancesForTest`, `DISCOVERY_EFFECT_NAMESPACE_NAMES`, `VALUE_FREEZE_EXEMPT_GLOBALS`, `OBJECT_PROTOTYPE_LEGACY_ACCESSORS`, `REGEXP_LEGACY_STATICS`, `EXPLICIT_INTRINSIC_NAMES`, `KNOWN_WEB_AND_NODE_GLOBAL_INTRINSICS`, `LOCKED_GLOBAL_CROWN_JEWELS`, `UNLOCKED_GLOBAL_BINDING_ALLOWLIST`, `LOCKED_HOST_GLOBAL_NAMES`, `SKIPPED_PROTOTYPES`, `INTRINSIC_NAMES`, `allocateUniqueInventoryLabel`, `enumerateEffectZeroAritySingletons`, `hasRawCollectionInternalSlot`).

**Override-mistake taming compatibility:** `hardenRuntime()` and `hardenIntrinsics()` override-mistake-tame own data methods/properties on `Object.prototype` (`constructor`, `hasOwnProperty`, `isPrototypeOf`, `propertyIsEnumerable`, `toString`, `valueOf`, `toLocaleString`), `Function.prototype` (`constructor`, `apply`, `bind`, `call`, `toString`), `Error.prototype` and native `Error` subclass prototypes (`name`, `message`, `toString`, `constructor`), and tamed Effect prototypes before freezing, converting them into `{ get, set, enumerable, configurable: false }` **accessor descriptors** (`Object.getOwnPropertyDescriptor(proto, key).value === undefined`). Callers must read methods via normal property access (`Function.prototype.call`, `Object.prototype.toString`) rather than `Object.getOwnPropertyDescriptor(...).value`. Known affected patterns are `get-intrinsic`-style descriptor `.value` readers, polyfill/feature-detection probes testing `typeof desc.value === "function"`, and strict descriptor-comparing deep-equal or serializer utilities.

`hardenRuntime()` defaults to `requireCodegenFlag: true` and `throwOnFailure: true`, failing fast before freezing or mutating any prototype or global when `requireCodegenFlag` is active and `throwOnFailure` is `true` (with `{ throwOnFailure: false }`, hardening still runs and returns `process.codegenFlag` in `failed`; pass `{ requireCodegenFlag: false }` only to opt out of the codegen guard check, while `hardenIntrinsics()` remains available for intrinsics-only opt-in); if a later target freeze fails (for example in `extraTargets`), prior freezes are not rolled back, so treat any `hardenRuntime()` throw as fatal. `hardenRuntime()` locks every non-allowlisted string- and symbol-keyed own function/object binding on `globalThis` via `Reflect.ownKeys(globalThis)` (including `Symbol(undici.globalDispatcher.*)`, except `UNLOCKED_GLOBAL_BINDING_ALLOWLIST = ["process"]`, and pre-defining Effect 4's active-fiber register slot `globalThis["~effect/Fiber/currentFiber"]` as `{ writable: true, enumerable: false, configurable: false }`) non-writable/non-configurable — locking lazy builtin `globalThis` accessors non-configurable read-only without invoking getters so `hardenRuntime()` stays getter-safe under `node -e` and `--throw-deprecation` — while scoping value-freezing strictly to known JavaScript/Web/Node intrinsics (`EXPLICIT_INTRINSIC_NAMES` + `KNOWN_WEB_AND_NODE_GLOBAL_INTRINSICS`), provenance-discovered native intrinsics, and host functions, leaving consumer globals' own object state mutable. Do **not** call `hardenRuntime()` inside shared test-runner workers (locking `setTimeout`/`setInterval` crashes Vitest runs and breaks `vi.useFakeTimers()` / `vi.stubGlobal()`) or before post-startup global-patching APM/instrumentation (`globalThis.fetch = wrap(fetch)` throws `TypeError` in strict mode and is silently ignored in sloppy mode). The `globalThis` lock is permanent and is a call-time snapshot: globals added after `hardenRuntime()` stay writable and flip `inspectIntrinsicFreezeStatus().globalBindingsLocked` to `false`. Run `hardenRuntime()` only in the production entrypoint, via an `--import` preload, or inside dedicated subprocesses; if a non-critical global must stay patchable (for example `fetch`), pass `{ unlockedGlobals: ["fetch"] }` — validated fail-fast before freezing using identity-based rejection against the closure-private Depth-0/1/2 + prototype-chain + safe `process` accessor platform/runtime value snapshot (`isInitialGlobalSnapshotValue` in `scripts/fence-constants.mjs` — replacing the former raw `Set`/`Map` exports so no raw collection leaves the module — excluding descent into `globalThis`/`global`, plus `ZOD_IMPORT_GLOBAL_VALUES` and `node:*` builtin/require sets, refusing aliases of platform/runtime globals, Depth-1/Depth-2 own data members, safe `process` accessors `process.stdin`/`process.stdout`/`process.stderr`/`process.report`, prototype-chain methods such as `process.stdout.write`/`Buffer.prototype.write`/`Buffer.prototype.writeUInt8`/`Buffer.prototype.copy`, `process.report.getReport`, `process.chdir`, `createRequire(...)` results, CJS `process.getBuiltinModule(...)` / ESM `import * as ns from "node:*"` built-in module namespaces or members including `node:fs`/`node:child_process`/`node:net`/`node:http`/`node:https`/`node:dns`/`node:inspector`, `process.getBuiltinModule`, `process.binding`, `Buffer`, `Buffer.allocUnsafe`, `Buffer.from`, `console.Console`, `structuredClone`, `queueMicrotask`, `atob`, `btoa`, `setImmediate`, `globalThis`, `global`, `z`/`z.core` members including `__zod_globalConfig`/`__zod_globalRegistry`, and aliases of `fetch` with cause-matched `TypeError` messages), against `LOCKED_GLOBAL_DENYLIST` (derived as a strict superset of `EXPLICIT_INTRINSIC_NAMES`, `KNOWN_WEB_AND_NODE_GLOBAL_INTRINSICS`, `LOCKED_GLOBAL_CROWN_JEWELS`, non-eligible `LOCKED_HOST_GLOBAL_NAMES`, and provenance-discovered native functions, native platform objects, and WebIDL constructors carrying `prototype[Symbol.toStringTag]`), and rejecting unknown names that are not own properties of `globalThis` as well as already non-writable/non-configurable globals (`undefined`, `NaN`, `Infinity`), accepting only the exact 5 `UNLOCK_ELIGIBLE_HOST_GLOBALS` names (`fetch`, `setTimeout`, `clearTimeout`, `setInterval`, `clearInterval`) holding their original import-time identity (`getInitialEligibleHostGlobalValue`) and consumer-defined non-native, non-WebIDL own globals (whether defined before or after importing `ironcage/harden`, provided their value is not in the closure-private platform/runtime native snapshot) so unlocked globals genuinely stay unfrozen. **Host footgun:** unlocking an eligible global (such as `fetch` or `setTimeout`) leaves **both** its `globalThis` binding **and** its underlying function/object value and prototype unfrozen, losing runtime tamper protection for that global. On `Error`, `Error.prepareStackTrace` is locked by default (`{ lockPrepareStackTrace: false }` keeps it assignable via a non-configurable accessor), while `Error.stackTraceLimit` stays `{ writable: true, configurable: false }` under `Object.preventExtensions(Error)` (with all other `Error` own properties locked `{ writable: false, configurable: false }`) so Effect 4 (`Cause.pretty`, `Schema.decodeUnknownExit`) and Zod 4 work without permitting getter/setter spies or extensions on `Error`. After `hardenRuntime()`, Zod schema metadata helpers `.describe()` and `.meta()` (which call `z.globalRegistry.add()`) throw `TypeError` and mutating `z.config()` fails because `z.globalRegistry` `_map`/`_idmap` use frozen read-only collection facades (with disabled `add`/`remove`/`clear` mutators) and `z.config()` is frozen; register schema metadata and configure Zod before calling `hardenRuntime()`.

## Checks

Requires Node.js 22.15.0 or newer.

```bash
npm ci
npm run lint          # eslint . --max-warnings 0
npm run check         # tsc --noEmit
npm test              # vitest
npm run verify-fence  # checksum plus loaded-config invariants
npm run ci            # lint, typecheck, test, and the fence lock
npm audit             # CI fails on any advisory at low or above
npm run build
npm run review -- --diff change.diff
```

`npm run check`, `npm run lint`, and `npm test` must finish with 0 errors and 0 warnings before a change is done. CI runs those steps on pull requests and on pushes to `main`, and it also runs gitleaks and Semgrep. `npm audit` stays in the verify job and fails on any advisory at low or above.

## Layout

```
ironcage/
├── checklist/                    # versioned review rules, one YAML file each
├── src/
│   ├── capabilities/             # logger, llm-http, secret-exec, reachability
│   ├── decision/                 # zero-SDK Gemini Decision 1 engine & fail-closed gates
│   ├── review/                   # checklist, doctor, identity, findings, llm-provider
│   ├── security/                 # ClassifiedBox, audit, redaction
│   ├── shared/                   # shared strict JSON, HTTPS/SSRF, and plain-object validators
│   └── example.ts                # reference workflow
├── scripts/ironcage.mjs          # review, gate, doctor, author, init; the only process.env reader
├── tests/                        # fence, ClassifiedBox, decision, reviewer, doctor
├── docs/                         # walkthrough, decision-gate, threat model, launch checklist
└── .github/workflows/            # ci.yml and review.yml, Actions pinned to SHAs
```

`src/capabilities/` may import host modules. It may not read `process` or `globalThis`. New host I/O belongs in a new capability file there, not in agent code. Only `logger.ts` may call `console`. `scripts/ironcage.mjs` is the audited env boundary because the fence forbids `process` inside `src/`. The keychain and the credential helper run through `SecretExec` with `shell: false`.

## Writing confined code

Services use Effect 4 `Context.Service`. `declassify` is an Effect and needs an actor.

```typescript
import { z } from "zod";
import { Data, Effect } from "effect";
import { Logger } from "./capabilities/logger.js";
import { AuditLog, Clock, type AuditError } from "./security/audit.js";
import { ClassifiedEmail, declassify, safeLog } from "./security/pii.js";

export const UserPayloadSchema = z.object({
  id: z.string().min(1),
  email: ClassifiedEmail,
});

export class ValidationError extends Data.TaggedError("ValidationError")<{
  readonly message: string;
}> {}

export const processUser = (rawInput: unknown) =>
  Effect.gen(function* () {
    const parsed = UserPayloadSchema.safeParse(rawInput);
    if (!parsed.success) {
      return yield* Effect.fail(
        new ValidationError({ message: parsed.error.message }),
      );
    }

    const user = parsed.data;
    const emailStr = yield* declassify(user.email, {
      purpose: "audit-log",
      actor: "workflow.processUser",
    });
    yield* safeLog(
      `Processed user ${user.id}; email characters=${String(emailStr.length)}`,
    );
    return user;
  });
```

`safeLog(user.email)` is a compile error. `` `${user.email}` `` is a type error and a lint error. `user.email.__classifiedValue` is a lint error in every file, including `src/security/pii.ts`. `JSON.stringify(user)` redacts the email.

## Dependencies

Runtime dependencies are `zod` 4 in `dependencies` and `effect` (`>=4.1.4 <4.1.7` in `peerDependencies`, with `"effect": "4.1.4"` in `devDependencies` for this repository; see [docs/threat-model.md#upgrading-effect](docs/threat-model.md#upgrading-effect)). `@effect/schema` was removed; its API now lives in `effect`, and the old package cannot resolve against Effect 4. TypeScript is 6.0.3 because `typescript-eslint` 8.72 accepts TypeScript below 6.1. The toolchain does not use TypeScript 7. `npm audit` reports 0 vulnerabilities. Regenerate `package-lock.json` with `npm install` when dependency ranges change, and commit the lockfile.

## Independent review

`ironcage review` sends a unified diff and `checklist/` to a provider that is not the authoring session. The module behind it is `runReview`. Tests supply a mock `ReviewProvider` and never open a socket.

```bash
npm run build
node scripts/ironcage.mjs doctor
node scripts/ironcage.mjs author --model example-author-model --session 22222222-2222-4222-8222-222222222222
git diff > /tmp/change.diff
IRONCAGE_REVIEW_MODEL=reviewer-model node scripts/ironcage.mjs review --diff /tmp/change.diff
```

The credential is loaded from the OS keychain, then `IRONCAGE_CREDENTIAL_HELPER`, then `IRONCAGE_API_KEY`. It is sealed with `ClassifiedToken`, passed through `completeReview` in `src/review/llm-provider.ts`, and declassified only inside `executeAuthorizedHttp` in `src/capabilities/llm-http.ts` with purpose `auth-handshake`. It is not accepted as an argument, not written to the JSON report, and redacted from provider errors. `doctor` reports presence as `set` or `missing` and probes `{base}/models` without sending the key.

The CLI mints a new UUID v4 session on every run. Author identity comes from `ironcage.author.json`, then `Ironcage-Author-Model` / `Ironcage-Author-Session` lines, then the author environment variables. The run refuses when the reviewer model or the new session matches that record. The default provider is OpenAI-compatible HTTPS; `IRONCAGE_REVIEW_PROVIDER=anthropic` selects Anthropic, and `IRONCAGE_REVIEW_PROVIDER=gemini` selects Gemini. Cleartext URLs and credentials embedded in the base URL are refused.

A finding is `severity`, `file`, `line`, `rule`, and `explanation`. Severity `error` fails the review (exit 1). Warnings and notes are reported and the verdict stays pass. Exit 2 means the diff, checklist, identity, or key was not usable. See [docs/reviewer.md](docs/reviewer.md) and [docs/threat-model.md](docs/threat-model.md).

The `Independent reviewer` workflow runs this on pull requests only when the `IRONCAGE_API_KEY` secret is set. Without that secret the job logs a skip and exits 0. Set the repository variable `IRONCAGE_REVIEW_MODEL` before enabling the secret. Commit `ironcage.author.json` or add the author lines to the pull request body so independence does not depend on an author-model variable.

## Checklist

`checklist/version.yaml` is the checklist version. Every other `checklist/<id>.yaml` file is one rule with `id`, `description`, `example`, and `enforcement` (`lint`, `test`, or `reviewer`). The seeded rules cover hallucinated imports, missing error handling, silent catches, dead code, unbounded loops, missing tests, hardcoded secrets, console logging, untyped `any`, giant files and functions, duplicated logic, and unvalidated input. Lint-owned rules are the ones the fence already rejects. The rest are for the independent reviewer. Adding a rule from a real bug is described in [docs/checklist.md](docs/checklist.md). [docs/incidents/silent-catch.md](docs/incidents/silent-catch.md) is the worked example.

## Security scans

Pull requests and pushes to `main` run three scanners in `.github/workflows/ci.yml`:

- `npm audit --audit-level=low` in the verify job
- gitleaks 8.30.1. `.gitleaks.toml` allows the ClassifiedBox fixture in `src/example.ts` and the older commit that contained documentation samples. A new secret still fails the scan.
- Semgrep 1.182.1 with the `p/typescript` ruleset (`semgrep scan`, no Semgrep Cloud token)

Actions are pinned to full commit SHAs. Dependabot opens updates for npm and for those Actions. CodeQL is not enabled yet. On a private repository, CodeQL code scanning requires GitHub Code Security. Semgrep's OSS CLI and the gitleaks CLI run without that license. Enable CodeQL after the repository is public. All three jobs must pass.

## Launch

`package.json` is publish-ready (`bin`, `files`, `engines`, `repository`) and this tree does not publish itself. The public name is Ironcage. Branch protection, the npm account, CodeQL, and repository visibility are listed in [docs/launch-checklist.md](docs/launch-checklist.md). [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) are the contribution and conduct documents.

## Fence follow-ups

- Turn on branch protection on `main` requiring a pull request, the CI checks, and a review from code owners so `.github/CODEOWNERS` blocks a merge (`.gitleaks.toml` is read from the pull request checkout in CI, so code-owner review is what protects it). Until then, `CODEOWNERS` does not block a push. The owner is `@THE-R1CK3ST-RICK`.
- Restrict merges into `main` to **squash-merge only**: a squash commit carries only the final tree onto `main`, so intermediate commits (such as commit-pinned `.gitleaks.toml` allowlist entries like `4798f92`) never enter `main` history and remain inert on `main`, keeping `gitleaks` on `main` green; reverting the single squash commit is safe because `.gitleaks.toml` and the final tree revert together (whereas a plain merge commit followed by `git revert -m 1` would revert `.gitleaks.toml` while leaving the intermediate commit in `main` history, turning `gitleaks` red).
- Treat the checksum as review-gated, not as a signature.
- Add FileSystem and Config capabilities. Do not widen the logger exemption. Review HTTPS, the reachability probe, and credential commands are the host capabilities for this phase.
- Persist the audit log. The current log and the `safeLog` drop counter are process-local memory.
- Decide a stronger seal than a `WeakMap` / private field. A debugger can still read the value in heap memory; runtime hardening (`scripts/harden-intrinsics.mjs`) uses `node:inspector` intentionally for pre-import duplicate-`effect` inspection while ESLint fence rules still ban `src/` consumer code from importing `inspector`/`node:inspector`.
- Values shorter than 4 characters are compared by equality so they do not collide with an actor name. Substring matching starts at 4 characters. Timestamps are compared by exact equality.
