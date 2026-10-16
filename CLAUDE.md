# Ironcage Guardrails — Claude Code Instructions

You are coding inside the Ironcage deterministic AST agent harness.
All code authored in `src/` (outside `src/capabilities/`) is strictly confined by `eslint.config.mjs` and `tsconfig.json`.

## Core Invariants & Workflow Guardrails
- **Zero Suppression**: Never use suppression comments (`ai-guard-disable`, `eslint-disable`, `@ts-ignore`, `@ts-expect-error`, `@ts-nocheck`). All code must be strictly valid.
- **Zero Type Escapes**: Never use `any`, unsafe casts, or type assertions (`as ...`, double-casts). Types must be narrowed with runtime checks, Zod, or Effect schemas.
- **No Ambient Host Globals**: Accessing `process`, `globalThis`, `fetch`, `Function`, `Reflect`, or `window` is banned. Use Effect capability services (`Context.Tag` / `Layer`).
- **No Dynamic Execution**: `eval()`, `new Function()`, dynamic `import()`, and CommonJS `require()` are banned.
- **Host I/O Isolation**: Node host modules (`fs`, `child_process`, `net`, `http`, `vm`, `worker_threads`) are banned in `src/` and only permitted in human-audited `src/capabilities/`.

## Error Handling
- **Never** write raw `try/catch` statements (`TryStatement` is banned by AST selector).
- **Always** use typed Effect primitives and domain errors extending `Data.TaggedError`:

```typescript
// ❌ Bad (Banned TryStatement)
try {
  const user = await fetchUser();
} catch (e) {
  logger.error(e);
}

// ✅ Good (Typed Effect Error Boundaries)
export class UserError extends Data.TaggedError("UserError")<{
  readonly message: string;
}> {}

Effect.tryPromise({
  try: () => fetchUser(id),
  catch: (error) => new UserError({ message: String(error) }),
});
```

## Configuration & Environment Variables
- **Never** access `process.env` directly (ambient `process` global is banned):

```typescript
// ❌ Bad
const apiKey = process.env.API_KEY;

// ✅ Good (Inject via Context.Tag or Effect Config in src/capabilities/)
export class AppConfig extends Context.Tag("AppConfig")<
  AppConfig,
  { readonly apiKey: string }
>() {}
```

## Async Correctness
- **Never** pass async callbacks to `Array.prototype.map()`, `filter()`, `forEach()`, or `reduce()`.
- **Never** use sequential `await` inside loops when parallel execution is possible (`Effect.all` or `Promise.all`).
- **Never** call an async function without handling or returning its result.

## Classified PII Protection
- **Always** wrap PII in `ClassifiedEmail` or `ClassifiedToken` schemas (`ClassifiedBox<Tag>`).
- **Never** attempt to log PII directly or interpolate into template literals (fails compile/lint).
- **Never** access `.__classifiedValue` directly (banned via `no-restricted-properties`).
- **Always** call `declassify(box, { purpose })` with mandatory audit metadata.
