# Fence lock

The Ironcage fence is the ESLint configuration in `eslint.config.mjs`, fed by the shared policy in `scripts/fence-policy.mjs`. Agent code cannot turn a rule off from inside a source file, and CI refuses a config that no longer matches the checked-in checksum.

## What is locked

`scripts/verify-fence.mjs` does two checks:

1. **Checksum.** SHA-256 of these files must match `fence.lock.json`:
   - `.github/CODEOWNERS`
   - `.github/workflows/ci.yml`
   - `.github/workflows/review.yml`
   - `.gitleaks.toml`
   - `.npmrc`
   - `eslint.config.mjs`
   - `package.json`
   - `package-lock.json`
   - `scripts/bootstrap-codegen.mjs`
   - `scripts/bootstrap-harden.mjs`
   - `scripts/cli-gate.mjs`
   - `scripts/cli-init.mjs`
   - `scripts/cli-review.mjs`
   - `scripts/cli-runtime.d.mts`
   - `scripts/cli-runtime.mjs`
   - `scripts/effect-containment.d.mts`
   - `scripts/effect-containment.mjs`
   - `scripts/eslint-worker.mjs`
   - `scripts/fence-constants.d.mts`
   - `scripts/fence-constants.mjs`
   - `scripts/fence-invariants.mjs`
   - `scripts/fence-policy.mjs`
   - `scripts/harden-intrinsics.d.mts`
   - `scripts/harden-intrinsics.mjs`
   - `scripts/ironcage-cli-main.mjs`
   - `scripts/ironcage.mjs`
   - `scripts/load-checklist.mjs`
   - `scripts/verify-fence.mjs`
   - `src/security/pii.ts`
   - `src/shared/type-guards.ts`
   - `tests/fence/dist-eval-preload.mjs`
   - `tests/fence/harden-preload.mjs`
   - `tests/fence/singleton-hostile-probe.mjs`
   - `tests/review/cli-harness.d.mts`
   - `tests/review/cli-harness.mjs`
   - `tsconfig.build.json`
   - `tsconfig.json`
   - `vitest.config.mjs`
2. **Loaded config, codegen, containment, and `.npmrc` invariants.** ESLint is asked for the config it would apply to representative paths. Because `scripts/fence-invariants.mjs` imports policy constants from `scripts/fence-policy.mjs`, edits to `scripts/fence-policy.mjs` itself are caught by the `fence.lock.json` SHA-256 checksum (and targeted `tests/fence/rules.test.ts` tests), not by the loaded-config check after `--update`. The check fails unless those configs still ban the host modules, globals, `.__proto__` (member, destructured, object-literal, and TypeScript property keys), legacy `Object.prototype` accessors (`__defineGetter__`, `__defineSetter__`, `__lookupGetter__`, `__lookupSetter__`), built-in/prototype mutations, imported-member/Context-service mutations tracked via non-type-driven AST taint analysis — tainting package-factory returns (`Option.none()`, `Context.empty()`) and propagating mutating helpers passed via callbacks, arrays, `for-of` loops, and higher-order parameters across both same-file and cross-module helper declarations, as well as across `unknown` casts, local structural interfaces, inline IIFEs, object/class methods, and call-argument-to-return propagation (alongside direct aliases, object/array holders, 1-hop helper-parameter indirections, container mutations, `Map`/`Set`/`WeakMap` constructor seeding, `for..of`, `.values()`/`.entries()`/`.keys()`/`Array.from`/`Array.of`/`Object.values`/`Object.entries`/`Object.fromEntries`/`Object.assign`, array callbacks `forEach`/`map`/`filter`/`find`/`findLast`/`some`/`every`/`flatMap`/`reduce`/`reduceRight`, non-mutating array transforms `concat`/`flat`/`toReversed`/`toSorted`/`toSpliced`/`with`, generator `yield`/`.next()`, `WeakRef.deref()`, `structuredClone(...)`, `Promise.resolve`/`Promise.all`/`Promise.allSettled`/`Promise.race`/`Promise.any`/`Promise.withResolvers()`/`new Promise` executor `resolve(...)`/`.then`/`.catch`/`.finally`/`await` laundering, and `Effect.succeed`/`Effect.sync`/`Option.some`/`Option.getOrThrow`/`Option.getOrElse` round-trips via `fence/no-imported-member-mutation`; dynamic dispatch and unresolvable external modules are backed by runtime singleton/prototype freezing in `hardenRuntime()`), symbol-resolved Effect escapes (`Effect.log*`/`Effect.run*`/`*Unsafe`), and AST-only computed keys (`scripts/fence-policy.mjs`), keep `noInlineConfig` on, and keep `console` legal only in `src/capabilities/logger.ts`. `codegenFlagProblems` parses `package.json` (scripts and `files`), `.github/workflows/review.yml` (non-comment `run:` steps invoking `scripts/ironcage.mjs` without `scripts/ironcage-cli.mjs`, `scripts/ironcage-cli-main.mjs`, or negated codegen flags), `vitest.config.mjs` (AST `test.execArgv`), `scripts/ironcage.mjs` (static imports limited strictly to `./bootstrap-codegen.mjs`, failing closed with exit 1 on `!isAllowedCliEntryArgv1(process.argv[1])`, and dynamically importing `./bootstrap-harden.mjs` before `./ironcage-cli-main.mjs` behind `!isReexecChildRunning`), `scripts/ironcage-cli-main.mjs` (static imports of `node:fs`, `node:url`, `effect`, `./bootstrap-codegen.mjs`, `./cli-init.mjs`, and `./cli-runtime.mjs` with zero static `../dist/` imports, dynamically importing `./bootstrap-harden.mjs` behind the entry check, gating execution on `!isReexecChildRunning`, and loading `dist/`/`./cli-gate.mjs`/`./cli-review.mjs` via `loadCliDeps()` only after `!isReexecChildRunning && isEvalBlockedByBehavior()`), and `scripts/bootstrap-codegen.mjs` (entry-only top-level `if (isAllowedCliEntryArgv1(process.argv[1])) { runCodegenBootstrap(); }`, `spawn` with `shell: false`, `IRONCAGE_CODEGEN_REEXEC` loop guard, and behavioral `EvalError` check); `bootstrap-harden.mjs` installs the CLI root containment hook (`installCliRootContainmentHook()`, declared in `scripts/cli-runtime.d.mts`, which throws `ironcage: CLI containment hook must be installed before hardenRuntime()` if called after hardening or if contained runners run after hardening without the hook) before invoking `hardenRuntime({ throwOnFailure: false, lockPrepareStackTrace: true })` (with `requireCodegenFlag: !isReexecParent`, combining `hardenIntrinsics`, `Reflect.ownKeys(globalThis)` string- and symbol-keyed binding locks — locking lazy builtin `globalThis` accessors non-configurable read-only without invoking getters so `hardenRuntime()` stays getter-safe under `node -e` and `--throw-deprecation`, and pre-defining Effect 4's active-fiber register slot `globalThis["~effect/Fiber/currentFiber"]` as `{ writable: true, enumerable: false, configurable: false }` — except `UNLOCKED_GLOBAL_BINDING_ALLOWLIST = ["process"]` and optional `unlockedGlobals` — restricted to the exact 5 host globals in `UNLOCK_ELIGIBLE_HOST_GLOBALS` (`fetch`, `setTimeout`, `clearTimeout`, `setInterval`, `clearInterval`) plus consumer-defined own globals excluding native functions, native platform objects, WebIDL constructors carrying `prototype[Symbol.toStringTag]`, and call-time aliases pointing to any of them, validated fail-fast against `LOCKED_GLOBAL_DENYLIST` (derived as a strict superset of `EXPLICIT_INTRINSIC_NAMES`, `KNOWN_WEB_AND_NODE_GLOBAL_INTRINSICS`, `LOCKED_GLOBAL_CROWN_JEWELS`, non-eligible `LOCKED_HOST_GLOBAL_NAMES`, and lazy/getter-safe provenance-discovered native functions, native platform objects, and WebIDL constructors, verified against an independent denylist baseline in `fenceProblems`), and rejecting unknown names not present as own properties on `globalThis` as well as already non-writable/non-configurable globals (`undefined`, `NaN`, `Infinity`); note the host footgun that unlocking an eligible global such as `fetch` or `setTimeout` leaves both its `globalThis` binding and its underlying function/object value and prototype unfrozen, losing runtime tamper protection for that global — programmatic `hardenEffectPrimitives` via `collectEffectHardeningTargets()` unique-labeled seeded + module-export hardening inventories covering non-Exit Effect combinators such as `Effect.exit` and `Effect.withFiberSucceed`, `Config`, `Metric`, `DateTime`, `Semaphore`, `Latch`, `Effectable`, `PubSub`, `Optic`, `Match`, `Layer` MemoMap, Effect error/module constructors plus constructor superclasses and generator/empty ES class prototypes, `ServiceProto`, `Layer.empty`, `Data.Error`/`YieldableError` bases, shared Effect primitives, every exported non-Module Effect singleton value (plus nested plain arrays/objects such as `Cause.empty.reasons`) and shared zero-argument singleton factory outputs (`Option.none()`, `Context.empty()` with pre-warmed `_fiberCache`/`_flat` and neutered `Context.empty().mapUnsafe` mutators, `Chunk.empty()`, `HashMap.empty()._root`, etc.), and every `Context.Reference` export (29 in `effect@4.1.4`) (`Context.isReference(x) === true`, e.g., `Logger.CurrentLoggers`, `Console.Console`, `ConfigProvider.ConfigProvider`, `References.*`, `Clock.Clock`, `Scheduler.Scheduler`, `Tracer.Tracer`) pre-warmed, descriptor-locked with strict locked data descriptors on `key`, `~effect/Context/Reference`, and `defaultValue` (accepting a getter-only accessor ONLY on `~effect/Context/defaultValue` for the 3 CLI refs when authenticated by `isRegisteredCliContainmentGetter()` backed by a private `WeakMap` registry (`cliHookGetterByRef`) in `scripts/cli-runtime.mjs`), and frozen (`Object.isFrozen === true`) alongside their tamed and frozen `ServiceProto` so **0** `Context.Reference` instances stay writable for `cli-runtime`, programmatic `hardenZodGlobals` via `collectZodHardeningTargets()` unique-labeled seeded + module-export inventories covering Zod schema prototypes/constructors and globals verified alongside `inspectEffectFreezeStatus()` / `inspectZodFreezeStatus()` whose key counts match the unique target counts, and `hardenRuntime()`'s inventory-independent post-hardening discovery-completeness walk: `findUnhardenedReachableEffectPrototypes()` walks all `EffectPkg` module exports (`DISCOVERY_EFFECT_NAMESPACE_NAMES`, derived from canonical `ALLOWED_SRC_EFFECT_IMPORTS` plus every remaining `EffectPkg` `Module` namespace, skipping native built-in stop prototypes and ephemeral probe objects) — including every exported non-Module singleton value and shared zero-argument singleton factory result — and the public `Effect.*` combinator surface (with non-Exit probes, excluding `run*`/`fork*` runners and unexported private factories) plus the seeded synchronous collection/factory samples (including `HashMap` HAMT internal node prototypes `Node`/`EmptyNode`/`LeafNode`/`IndexedNode`/`CollisionNode`/`ArrayNode`, `HashSet`, `Trie`, and `MutableHashMap`; unseeded data-dependent private classes outside that sampled surface are not dynamically synthesized) and every `Context.Reference` export (29 in `effect@4.1.4`), failing closed (`ironcage/harden check failed (...)`) if any prototype, exported or zero-argument factory singleton value, `Context.Reference` descriptor lock, or `~effect/Effect/evaluate` carrier across that walked and sampled surface remains extensible, writable, or configurable. `HardenOptions.extraEffectTargets` and `extraZodTargets` are verification-only post-hardening checks with no taming or freezing attempted, unlike `extraTargets`, aligning `Context.Reference` and post-hardening verification failures as `ironcage/harden check failed (...)`) and exits 1 on check or freeze failures (formatting `process.codegenFlag`, `Context.Reference`, and `Post-hardening ` verification failures on stderr as deduplicated `ironcage: runtime hardening check failed (...)`), while `harden-intrinsics.mjs` (`import { hardenRuntime } from "ironcage/harden"` for full fail-closed library opt-in with default `requireCodegenFlag: true`; `hardenIntrinsics` for built-in intrinsics only with default `requireCodegenFlag: false`) defaults to `throwOnFailure: true` (throwing fail-closed on opt-in check or freeze failure), shares `EXPLICIT_INTRINSIC_NAMES`, `LOCKED_HOST_GLOBAL_NAMES`, and canonical `ALLOWED_SRC_EFFECT_IMPORTS` with `scripts/fence-policy.mjs` (verified in `fenceProblems`), deletes `Object.prototype` legacy accessors (`__defineGetter__`, `__defineSetter__`, `__lookupGetter__`, `__lookupSetter__`), override-mistake-tames and freezes `Object.prototype`, `Function.prototype`, `Error.prototype`, all 7 native Error subclass prototypes, and provenance-discovered native Error subclasses, keeps `Error.stackTraceLimit` writable and non-configurable under `Object.preventExtensions(Error)`, and freezes `Intl` constructors/prototypes, `%IntlSegmentsPrototype%`, `%IntlSegmentIteratorPrototype%`, `Iterator`, `%IteratorHelperPrototype%`, `%WrapForValidIteratorPrototype%`, and hidden iterator/generator/async-function prototypes. `scriptsContainmentProblems` AST-parses `scripts/*.mjs` to ensure only `scripts/cli-runtime.mjs` may reference `Effect.run*`. `npmrcProblems` splits `.npmrc` on `[\r\n]+` (catching bare CR as well as LF/CRLF) and enforces a strictly comment-only `.npmrc` (rejecting any non-blank, non-`#`/`;` line including `node-options`, `ignore-scripts`, `userconfig`, `globalconfig`, `prefix`, `script-shell`, `registry`, or any active `key=value` setting). In addition, `src/` may contain only `.ts` and `.tsx` source files (no `.d.ts`, JavaScript, `TSImportEqualsDeclaration`, or symlinked entries), and ambient `declare` and TypeScript overload statements are banned in `src/`.

CI runs `npm run verify-fence` and does not pass `--update`. A green lock means the bytes on disk match the committed hashes and the loaded rules still contain the policy.

## Inline disables do not apply

Every linted file sets `linterOptions.noInlineConfig: true`. A comment that would normally disable a rule is ignored, and `no-warning-comments` reports the comment itself. `reportUnusedDisableDirectives` is an error. The same config lints `eslint.config.mjs` and `scripts/**/*.mjs` for `eval`, dynamic `import()`, and `console` (with narrow overrides on `scripts/ironcage.mjs` permitting only literal `await import("./bootstrap-harden.mjs")` and `await import("./ironcage-cli-main.mjs")`, on `scripts/ironcage-cli-main.mjs` permitting only the exact allowlisted CLI `../dist/*`, `./cli-gate.mjs`, and `./cli-review.mjs` literal specifiers, and on `scripts/cli-review.mjs` and `scripts/cli-gate.mjs` permitting only their exact allowlisted `../dist/*` literal specifiers gated by `codegenFlagProblems`).

`src/security/pii.ts` is not exempt from the `__classifiedValue` ban. The plaintext is not stored on that property.

## Who can change the fence

`.github/CODEOWNERS` names `@THE-R1CK3ST-RICK` as the repository owner, and again for the fence, the lock, the verifier, CI, `src/security/`, `src/capabilities/`, and `tests/`.

GitHub applies that file only after branch protection requires a review from code owners. Until that setting is on, CODEOWNERS is a review map, not an enforcement mechanism. The checksum is also not a signature: anyone who can commit can regenerate `fence.lock.json`. The lock's job is to make that regeneration visible in review and to fail CI when the config and the lock drift.

## Updating the lock

When changing the fence config, policy, verifier, or dependency manifests (`package.json` and `package-lock.json` during dependency bumps or `npm audit fix`):

```bash
node scripts/verify-fence.mjs --update
node scripts/verify-fence.mjs
```

The second command must print `fence lock ok`. Commit the updated `fence.lock.json` in the same pull request and expect code-owner review (`@THE-R1CK3ST-RICK` in `.github/CODEOWNERS`). Do not add an environment variable that skips the check.

## What the lock does not do

- Running `node file.ts` never consults ESLint. The fence holds in lint and CI.
- `src/capabilities/` may import host modules. Only `src/capabilities/logger.ts` may call `console`. That directory is the trusted computing base.
- `scripts/` may use Node I/O so the verifier can hash files and drive ESLint. Those scripts are in the checksum and in CODEOWNERS, and they are linted for `eval`, dynamic `import()`, and `console`.
