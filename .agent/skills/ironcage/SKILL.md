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
|    * Zero ambient globals (`process`, `fetch`, `globalThis`)       |
|    * Pure Effect-TS control flow (no raw `try/catch`)              |
|    * Opaque PII confinement (`ClassifiedBox<Tag>`, `declassify`)   |
|         |                                                          |
|         v (Explicit Capability Tokens)                             |
|  [src/capabilities/] (Audited Host Adapters)                       |
|    * Logger, FileSystem, Network layers                            |
|    * Encapsulates raw Node I/O and ambient side-effects            |
+--------------------------------------------------------------------+
```

## Mandatory Guardrail Rules

### 1. Zero Type Escapes
* Never use `any`. Use `unknown` and validate via Zod or `@effect/schema`.
* Never use `as Type` or double casts (`as unknown as Type`). ESLint enforces `assertionStyle: "never"`.
* Never suppress compiler errors with `// @ts-ignore` or `// @ts-expect-error`.

### 2. Zero Dynamic Execution
* Never call `eval()`, `new Function()`, or dynamic `import()`.
* All imports must be static ESM statements.

### 3. Capability-Mediated Host I/O
* Never import `fs`, `child_process`, `net`, `http`, `vm`, or `worker_threads` outside `src/capabilities/`.
* Host operations must be implemented as Effect services:
  ```typescript
  export class HostAdapter extends Context.Tag("HostAdapter")<HostAdapter, HostService>() {}
  ```
* Provide implementations via `Layer` to the execution runner.

### 4. Pure Functional Control Flow
* Never write raw `try { ... } catch (e) { ... }`.
* Wrap failing operations in `Effect.try`, `Effect.tryPromise`, or domain errors extending `Data.TaggedError`.

### 5. Opaque ClassifiedBox PII & Audited Declassification
* Model sensitive data using schemas transformed into opaque `ClassifiedBox<Tag>` objects:
  ```typescript
  export interface ClassifiedBox<Tag extends string> {
    readonly _tag: Tag;
    readonly __classifiedValue: string;
  }
  ```
* **Template Coercion Prevention**: `ClassifiedBox` is an object, preventing accidental template string interpolation (`${payload.email}` fails `restrict-template-expressions` and `tsc`).
* **Direct Property Access Block**: Direct access to `box.__classifiedValue` is banned across the codebase via ESLint `no-restricted-properties` (only `src/security/pii.ts` is exempted).
* **Mandatory Audit Trail**: PII can only be extracted through `declassify(box, audit)` with an explicit audit purpose:
  ```typescript
  export interface DeclassifyAudit {
    readonly purpose: "billing" | "auth-handshake" | "user-facing-display" | "audit-log";
  }
  ```
* **Safe Logging**: `safeLog` rejects raw `ClassifiedBox` inputs at compile time.

## Verification Checklist

Always run these verification steps prior to reporting task completion:

1. **Type Check**:
   ```bash
   npx tsc --noEmit
   ```
2. **AST & Guardrail Linting**:
   ```bash
   npx eslint .
   ```
3. Ensure both commands exit with code `0`.
