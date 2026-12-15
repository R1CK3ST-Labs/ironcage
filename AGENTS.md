# Ironcage: Deterministic AST Agent Harness

Ironcage is an AST-constrained, capability-secured TypeScript development environment designed for autonomous coding agents.

All code authored in `src/` (outside `src/capabilities/`) is strictly confined by the deterministic AST harness configured in `eslint.config.mjs` and strict compiler settings in `tsconfig.json`.

---

## The Ironcage Rules

Any agent modifying or extending this repository must follow the user request and the rules in this file. This file is the source of truth. `CLAUDE.md`, `.cursorrules`, and `.github/copilot-instructions.md` only point here.

### 1. Zero Type Escapes
* **No `any`**: Explicit `any`, unsafe calls, unsafe assignments, and unsafe member accesses are hard errors.
* **No Type Assertions**: The `as` keyword and type assertions are completely banned (`assertionStyle: "never"`). Types must be narrowed using runtime checks, schema validation (Zod/Effect), or pattern matching.
* **No Compiler Suppression**: `@ts-ignore`, `@ts-expect-error`, and `@ts-nocheck` comments are strictly rejected.

### 2. Zero Dynamic Execution
* `eval()` and `new Function()` are banned.
* Dynamic CommonJS `require()` is banned.
* Dynamic `import()` expressions (`ImportExpression`) are banned. All modules must be statically analyzable.

### 3. No Ambient Host Globals
* Direct access to ambient globals (`console`, `process`, `globalThis`, `fetch`, `Function`, `Reflect`, `window`, `eval`) is banned.
* `console.*` is banned everywhere except `src/capabilities/logger.ts`. Log through the `Logger` capability.
* Accessing system environment variables or network I/O requires explicit Effect capability services (`Context.Service` / `Layer`). Effect 4 has no `Context.Tag`.
* Member access and computed bracket access on globals (for example `globalThis.process` or `globalThis["process"]`) are blocked via AST selectors.
* Prototype-chain escape properties — `.__proto__` (member, destructured, object-literal, and TypeScript property keys) and legacy `Object.prototype` accessors (`__defineGetter__`, `__defineSetter__`, `__lookupGetter__`, `__lookupSetter__`) — are banned by the AST fence and deleted from `Object.prototype` before runtime hardening freezes it.
* Inline disable comments do not suppress fence rules (`noInlineConfig`). Do not emit them.

### 4. Host I/O Isolation (`src/capabilities/`)
* Imports of Node host modules are banned in both the bare form and the `node:` form, including subpaths (`fs`, `node:fs`, `fs/promises`, `node:process`, `os`, `http`, `https`, `vm`, `worker_threads`, and the rest of `scripts/fence-policy.mjs`).
* Only human-audited capability adapters placed strictly in `src/capabilities/` may import host modules. Those files still may not read `process` or `globalThis`. Only `logger.ts` may call `console`.

### 5. Deterministic Error Handling
* Raw JavaScript `try/catch` statements (`TryStatement`) are banned.
* All error boundaries must use typed Effect primitives: `Effect.try`, `Effect.tryPromise`, or domain errors extending `Data.TaggedError`.
* Do not fail with a bare `Error`. Use a specific `Data.TaggedError`.

### 6. Classified PII Protection (Opaque `ClassifiedBox<Tag>` & Audited Declassification)
* PII fields must use transformed schemas (`ClassifiedEmail`, `ClassifiedToken` from `src/security/pii.ts`) that produce opaque objects conforming to `ClassifiedBox<Tag>`.
* **Template Coercion Prevention**: Because `ClassifiedBox` is an object, interpolating it into a template literal (e.g., `` `${payload.email}` ``) triggers compile-time rejections from `tsc` and `@typescript-eslint/restrict-template-expressions`.
* **Property Access Lock**: Direct access to `box.__classifiedValue` is blocked in every file, including `src/security/pii.ts`, via ESLint `no-restricted-properties`. The property is a redacted tripwire. The plaintext is not stored on it.
* **Audited Declassification**: `declassify(box, audit)` is an Effect. It requires `purpose` (`"billing" | "auth-handshake" | "user-facing-display" | "audit-log"`) and a non-empty `actor`. It records who, why, and when. The audit entry has no value field.
* **Safe Logging**: `safeLog` rejects a `ClassifiedBox` at compile time. A non-string that reaches `safeLogRuntime` increments `readDroppedLogCount()` and warns through `Logger` without including the value.
* **Redaction**: `toJSON`, `toString`, `valueOf`, and Node inspect return `[REDACTED_<Tag>]`.

### 7. Async correctness
* Do not pass async callbacks to `Array.prototype.map`, `filter`, `forEach`, or `reduce`.
* Do not `await` in a loop when the work can run together. Use `Effect.all`.
* Do not leave a floating promise or an unyielded Effect. `yield*` it or return it.

### 8. SQL
* Do not concatenate user input into a SQL string. Pass parameters (`$1` and a values array).

---

## Standard Workflow Pattern

```typescript
import { z } from "zod";
import { Data, Effect } from "effect";
import { Logger } from "./capabilities/logger.js";
import { ClassifiedEmail, declassify, safeLog } from "./security/pii.js";

// 1. Define schema with transformed ClassifiedBox types
export const InputSchema = z.object({
  id: z.string().min(1),
  email: ClassifiedEmail,
});

// 2. Define tagged domain errors
export class InputError extends Data.TaggedError("InputError")<{
  readonly details: string;
}> {}

// 3. Implement pure Effect pipeline
export const handleInput = (raw: unknown) =>
  Effect.gen(function* () {
    const parsed = InputSchema.safeParse(raw);
    if (!parsed.success) {
      return yield* Effect.fail(new InputError({ details: parsed.error.message }));
    }
    
    // safeLog(parsed.data.email) -> COMPILE ERROR
    // `${parsed.data.email}` -> COMPILE ERROR & LINT ERROR
    // parsed.data.email.__classifiedValue -> LINT ERROR (no-restricted-properties)

    // Audited declassification. The Effect records actor, purpose, and time.
    const safeUserEmail = yield* declassify(parsed.data.email, {
      purpose: "audit-log",
      actor: "workflow.handleInput",
    });
    yield* safeLog(
      `Processed user ${parsed.data.id}; email characters=${String(safeUserEmail.length)}`,
    );
    return parsed.data;
  });
```

---

## Verification Commands

Before completing any task, agents must run and verify:

```bash
npm run check         # tsc --noEmit
npm run lint          # eslint . --max-warnings 0
npm test              # vitest
npm run verify-fence  # fence.lock.json plus loaded-config invariants
```

All four commands must exit with 0 errors and 0 warnings. The fence lock is described in `docs/fence-lock.md`. Do not pass `--update` unless the fence files themselves were changed on purpose, and commit the regenerated `fence.lock.json` with that change.

## Independent review

`src/review/` reviews a diff against `checklist/`. Do not read `process.env` to obtain `IRONCAGE_API_KEY`. The CLI in `scripts/ironcage.mjs` is the only `process.env` reader. Keychain and credential-helper reads go through `SecretExec`. Seal the key with `ClassifiedToken` and declassify it only in `src/capabilities/llm-http.ts`. `ironcage doctor` reports `set` or `missing` and does not send the key. A review run uses a new session. Author model and session come from `ironcage.author.json`, then pull-request metadata, then the author environment variables. See `docs/reviewer.md`, `docs/walkthrough.md`, and `docs/threat-model.md`.
