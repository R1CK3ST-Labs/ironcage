# Ironcage Guardrails — GitHub Copilot Instructions

This project uses the Ironcage deterministic AST harness (`eslint.config.mjs`) alongside `eslint-plugin-ai-guard`.
All code authored in `src/` (outside `src/capabilities/`) is strictly confined. Follow these rules to ensure generated code passes all compiler and AST checks.

## Required Workflow & Invariants

- Follow user and repository instructions first.
- **Zero Suppression**: Never generate inline suppression comments (`ai-guard-disable`, `eslint-disable`, `@ts-ignore`, `@ts-expect-error`, `@ts-nocheck`).
- **Zero Type Escapes**: No `any`, no type assertions (`as Type`), and no double casts.
- **No Ambient Globals**: Accessing `process`, `fetch`, `globalThis`, `Function`, `Reflect`, or `window` is banned.
- **No Dynamic Execution**: `eval`, `new Function()`, dynamic `import()`, and CommonJS `require()` are banned.
- **Host I/O Isolation**: Node host modules (`fs`, `child_process`, `net`, `http`, `vm`, `worker_threads`) are banned in `src/` and only permitted in `src/capabilities/`.

## Quick Reference

- Never: write raw `try/catch` statements (`TryStatement` banned by AST rule)
- Always: use `Effect.try`, `Effect.tryPromise`, or `Data.TaggedError`
- Never: access `process.env` directly in `src/`
- Always: inject configuration via Effect `Context.Tag` from `src/capabilities/`
- Never: pass async callbacks to `.map()`, `.filter()`, `.forEach()`
- Always: use `Effect.all` or `Promise.all` for parallel operations
- Never: interpolate `ClassifiedBox` into template literals
- Never: access `box.__classifiedValue` directly (banned via `no-restricted-properties`)
- Always: use `declassify(box, { purpose })` with an explicit audit purpose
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

// ✅ Good — capability token injected via Context/Layer
export class ApiConfig extends Context.Tag("ApiConfig")<
  ApiConfig,
  { readonly apiKey: string }
>() {}
```

### Classified PII Protection
```typescript
// ❌ Bad — direct logging or template interpolation rejected at compile time
safeLog(payload.email);
const str = `User: ${payload.email}`;
const raw = payload.email.__classifiedValue; // Banned property access

// ✅ Good — audited declassification
const safeEmail = declassify(payload.email, { purpose: "audit-log" });
yield* safeLog(`User: ${safeEmail}`);
```
