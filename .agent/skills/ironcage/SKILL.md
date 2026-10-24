---
name: ironcage
description: Guides development inside the Ironcage deterministic AST harness. Enforces zero-escape typing, Effect-TS capability tokens, AST-restricted syntax, and compile-time branded PII confinement.
---

# Ironcage Agent Skill

This skill defines the rules, patterns, and verification protocols for working in the Ironcage deterministic AST agent harness.

## Core Architecture

Ironcage places coding agents inside an AST sandbox governed by ESLint (`eslint.config.mjs`) and TypeScript (`tsconfig.json`). Any code in `src/` (excluding `src/capabilities/`) must conform to the following invariants:

```
+--------------------------------------------------------------------+
|                         Ironcage Boundary                          |
|                                                                    |
|  [Agent Code in src/]                                              |
|    * Zero `any` or type assertions (`as ...`)                      |
|    * Zero `@ts-*` suppression directives                           |
|    * Zero ambient globals (`console`, `process`, `globalThis`)     |
|    * Pure Effect-TS control flow (no raw `try/catch`)              |
|    * Opaque PII confinement (`ClassifiedBox<Tag>`, `declassify`)   |
|         |                                                          |
|         v (Explicit Capability Tokens)                             |
|  [src/capabilities/] (Audited Host Adapters)                       |
|    * logger, llm-http, secret-exec, reachability                 |
|    * Only logger.ts may call console                               |
+--------------------------------------------------------------------+
```

## Mandatory Guardrail Rules

### 1. Zero Type Escapes
* Never use `any`. Use `unknown` and validate via Zod.
* Never use `as Type` or double casts (`as unknown as Type`). ESLint enforces `assertionStyle: "never"`.
* Never suppress compiler errors with `// @ts-ignore` or `// @ts-expect-error`.

### 2. Zero Dynamic Execution
* Never call `eval()`, `new Function()`, or dynamic `import()`.
* All imports must be static ESM statements.

### 3. Capability-Mediated Host I/O
* Never import `fs`, `child_process`, `net`, `http`, `https`, `os`, `vm`, `worker_threads`, or `process` outside `src/capabilities/`. Ban both `name` and `node:name`, including `fs/promises` and `node:process`.
* Never call `console` outside `src/capabilities/logger.ts`. Log through the `Logger` capability.
* Host operations must be implemented as Effect 4 services (`Context.Tag` does not exist):
  ```typescript
  export class HostAdapter extends Context.Service<HostAdapter, HostService>()(
    "HostAdapter",
  ) {}
  ```
* Provide implementations via `Layer` to the execution runner.
* Inline disable comments do not suppress fence rules.

### 4. Pure Functional Control Flow
* Never write raw `try { ... } catch (e) { ... }`.
* Wrap failing operations in `Effect.try`, `Effect.tryPromise`, or domain errors extending `Data.TaggedError`.

### 5. Opaque ClassifiedBox PII & Audited Declassification
* Model sensitive data using schemas transformed into opaque `ClassifiedBox<Tag>` objects:
  ```typescript
  export interface ClassifiedBox<Tag extends string> {
    readonly _tag: Tag;
    readonly toJSON: () => string;
    readonly toString: () => string;
    readonly valueOf: () => string;
  }
  ```
* **Template Coercion Prevention**: `ClassifiedBox` is an object, so `` `${payload.email}` `` fails `restrict-template-expressions` and `tsc`.
* **Direct Property Access Block**: Direct access to `box.__classifiedValue` is banned in every file, including `src/security/pii.ts`. The getter returns a redacted label. The plaintext is in a private WeakMap.
* **Mandatory Audit Trail**: `declassify` is an Effect. It records who (`actor`), why (`purpose`), and when (`Clock`). The entry never contains the value:
  ```typescript
  const revealed = yield* declassify(box, {
    purpose: "audit-log",
    actor: "workflow.name",
  });
  ```
* **Safe Logging**: `safeLog` rejects a raw `ClassifiedBox` at compile time. A non-string that reaches `safeLogRuntime` increments `readDroppedLogCount()` and warns without the value.
* **Redaction**: `toJSON`, `toString`, `valueOf`, and Node inspect return `[REDACTED_<Tag>]`.

## Verification Checklist

Always run these verification steps prior to reporting task completion:

1. **Type Check**: `npm run check`
2. **Lint** (`--max-warnings 0`): `npm run lint`
3. **Tests**: `npm test`
4. **Fence lock**: `npm run verify-fence`

All four commands must exit with code `0`. See `docs/fence-lock.md`. Do not regenerate `fence.lock.json` unless a locked fence file changed on purpose.

`process.env` is read only by `scripts/ironcage.mjs`. Do not read it from `src/`. Keychain and credential-helper commands go through `SecretExec`. `ironcage doctor` prints `set` or `missing` and does not send the API key. Author identity for review independence is `ironcage.author.json`, then pull-request metadata, then `IRONCAGE_AUTHOR_MODEL`. See `docs/reviewer.md`, `docs/walkthrough.md`, and `docs/threat-model.md`.
