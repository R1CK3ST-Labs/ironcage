# Ironcage Guardrails — GitHub Copilot Instructions

This project uses the Ironcage deterministic AST harness (`eslint.config.mjs`) alongside `eslint-plugin-ai-guard`.
All code authored in `src/` (outside `src/capabilities/`) is strictly confined. Follow these rules to ensure generated code passes all compiler and AST checks.

## Required Workflow & Invariants

- Follow user and repository instructions first.
- **Zero Suppression**: Never generate inline suppression comments (`ai-guard-disable`, `eslint-disable`, `@ts-ignore`, `@ts-expect-error`, `@ts-nocheck`).
- **Zero Type Escapes**: No `any`, no type assertions (`as Type`), and no double casts.
- **No Ambient Globals**: Accessing `console`, `process`, `fetch`, `globalThis`, `Function`, `Reflect`, or `window` is banned, including `globalThis.process` and `node:process`.
- **No Dynamic Execution**: `eval`, `new Function()`, dynamic `import()`, and CommonJS `require()` are banned. Inline disable comments do not suppress fence rules.
- **Host I/O Isolation**: Node host modules (`fs`, `child_process`, `net`, `http`, `https`, `os`, `vm`, `worker_threads`, `process`, both `x` and `node:x`) are banned outside `src/capabilities/`.
- **Logging**: Call the Effect `Logger` capability. Only `src/capabilities/logger.ts` may call `console`.

## Quick Reference

- Never: write raw `try/catch` statements (`TryStatement` banned by AST rule)
- Always: use `Effect.try`, `Effect.tryPromise`, or `Data.TaggedError`
- Never: access `process.env` directly in `src/`
- Always: inject configuration via Effect `Context.Service` from `src/capabilities/` (Effect 4 has no `Context.Tag`)
- Never: pass async callbacks to `.map()`, `.filter()`, `.forEach()`
- Always: use `Effect.all` or `Promise.all` for parallel operations
- Never: interpolate `ClassifiedBox` into template literals
- Never: access `box.__classifiedValue` directly (banned via `no-restricted-properties`)
- Always: `yield* declassify(box, { purpose, actor })`. The audit entry stores who, why, and when, never the value.
- Never: leave unhandled promises or floating effects
- Never: concatenate user input into SQL queries

## Details

### Error Handling & Boundaries
```typescript
// ❌ Bad — raw TryStatement banned by AST rule
try {
  const user = await fetchUser(id);
} catch (e) {
  logger.error(e);
}

// ✅ Good — pure Effect boundary with tagged error
export class UserError extends Data.TaggedError("UserError")<{
  readonly message: string;
}> {}

Effect.tryPromise({
  try: () => fetchUser(id),
  catch: (error) => new UserError({ message: String(error) }),
});
```

### Configuration & Host Access
```typescript
// ❌ Bad — ambient process global is banned
const apiKey = process.env.API_KEY;

// ✅ Good — capability token injected via Context.Service / Layer
export class ApiConfig extends Context.Service<
  ApiConfig,
  { readonly apiKey: string }
>()("ApiConfig") {}
```

### Classified PII Protection
```typescript
// ❌ Bad — direct logging or template interpolation rejected at compile time
safeLog(payload.email);
const str = `User: ${payload.email}`;
const raw = payload.email.__classifiedValue; // Banned property access

// ✅ Good — audited declassification (Effect; actor required)
const safeEmail = yield* declassify(payload.email, {
  purpose: "audit-log",
  actor: "workflow.name",
});
yield* safeLog(`User id logged; email characters=${String(safeEmail.length)}`);
```
