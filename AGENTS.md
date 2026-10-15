# Ironcage: Deterministic AST Agent Harness

Ironcage is an AST-constrained, capability-secured TypeScript development environment designed for autonomous coding agents.

All code authored in `src/` (outside `src/capabilities/`) is strictly confined by the deterministic AST harness configured in `eslint.config.mjs` and strict compiler settings in `tsconfig.json`.

---

## The Ironcage Rules

Any agent modifying or extending this repository must obey the following architectural rules:

### 1. Zero Type Escapes
* **No `any`**: Explicit `any`, unsafe calls, unsafe assignments, and unsafe member accesses are hard errors.
* **No Type Assertions**: The `as` keyword and type assertions are completely banned (`assertionStyle: "never"`). Types must be narrowed using runtime checks, schema validation (Zod/Effect), or pattern matching.
* **No Compiler Suppression**: `@ts-ignore`, `@ts-expect-error`, and `@ts-nocheck` comments are strictly rejected.

### 2. Zero Dynamic Execution
* `eval()` and `new Function()` are banned.
* Dynamic CommonJS `require()` is banned.
* Dynamic `import()` expressions (`ImportExpression`) are banned. All modules must be statically analyzable.

### 3. No Ambient Host Globals
* Direct access to ambient globals (`process`, `globalThis`, `fetch`, `Function`, `Reflect`, `window`) is banned.
* Accessing system environment variables or network I/O requires explicit Effect capability tokens (Context / Layer).
* Computed bracket access on globals (e.g., `globalThis["fs"]` or `process["env"]`) is blocked via AST selectors.

### 4. Host I/O Isolation (`src/capabilities/`)
* Imports of Node host modules (`fs`, `child_process`, `net`, `http`, `https`, `vm`, `worker_threads`) are banned in general code.
* Only human-audited capability adapters placed strictly in `src/capabilities/` are permitted to import host modules or interact with ambient host runtime features.

### 5. Deterministic Error Handling
* Raw JavaScript `try/catch` statements (`TryStatement`) are banned.
* All error boundaries must use typed Effect primitives: `Effect.try`, `Effect.tryPromise`, or domain errors extending `Data.TaggedError`.

### 6. Classified PII Protection
* PII must use branded schemas (`ClassifiedEmail`, `ClassifiedToken` from `src/security/pii.ts`).
* The `safeLog` helper enforces compile-time rejection of branded PII types.
* PII must be explicitly passed through `declassify()` before it can be processed for logging or auditing.

---

## Standard Workflow Pattern

```typescript
import { z } from "zod";
import { Data, Effect } from "effect";
import { Logger } from "./capabilities/logger.js";
import { ClassifiedEmail, declassify, safeLog } from "./security/pii.js";

// 1. Define schema with branded types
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
    yield* safeLog(`Processed user ${declassify(parsed.data.email)}`);
    return parsed.data;
  });
```

---

## Verification Commands

Before completing any task, agents must run and verify:

```bash
npm run check  # npx tsc --noEmit
npm run lint   # npx eslint .
```
Both commands must exit with 0 errors and 0 warnings.
