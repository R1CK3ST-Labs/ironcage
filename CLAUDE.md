# Ironcage Guardrails — Claude Code Instructions

You are coding inside the Ironcage deterministic AST agent harness.
All code authored in `src/` (outside `src/capabilities/`) is strictly confined by `eslint.config.mjs` and `tsconfig.json`.

## Core Invariants & Workflow Guardrails
- **Zero Suppression**: Never use suppression comments (`ai-guard-disable`, `eslint-disable`, `@ts-ignore`, `@ts-expect-error`, `@ts-nocheck`). All code must be strictly valid.
- **Zero Type Escapes**: Never use `any`, unsafe casts, or type assertions (`as ...`, double-casts). Types must be narrowed with runtime checks, Zod, or Effect schemas.
- **No Ambient Host Globals**: Accessing `console`, `process`, `globalThis`, `fetch`, `Function`, `Reflect`, or `window` is banned, including `globalThis.process` and `node:process`. Use Effect capability services (`Context.Service` / `Layer`). Effect 4 has no `Context.Tag`.
- **No `console`**: Log through the `Logger` capability. Only `src/capabilities/logger.ts` may call `console`.
- **No Dynamic Execution**: `eval()`, `new Function()`, dynamic `import()`, and CommonJS `require()` are banned. Inline disable comments do not suppress these rules.
- **Host I/O Isolation**: Node host modules (`fs`, `child_process`, `net`, `http`, `https`, `os`, `vm`, `worker_threads`, `process`, and the rest of `scripts/fence-policy.mjs`) are banned in both `name` and `node:name` forms outside human-audited `src/capabilities/`.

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

// ✅ Good (Inject via Context.Service in src/capabilities/)
export class AppConfig extends Context.Service<
  AppConfig,
  { readonly apiKey: string }
>()("AppConfig") {}
```

## Async Correctness
- **Never** pass async callbacks to `Array.prototype.map()`, `filter()`, `forEach()`, or `reduce()`.
- **Never** use sequential `await` inside loops when parallel execution is possible (`Effect.all` or `Promise.all`).
- **Never** call an async function without handling or returning its result.

## Classified PII Protection
- **Always** wrap PII in `ClassifiedEmail` or `ClassifiedToken` schemas (`ClassifiedBox<Tag>`).
- **Never** attempt to log PII directly or interpolate into template literals (fails compile/lint).
- **Never** access `.__classifiedValue` directly (banned via `no-restricted-properties` in every file, including `src/security/pii.ts`).
- **Always** `yield*` `declassify(box, { purpose, actor })`. The audit entry records who, why, and when, and it never stores the value.
- **Never** ignore a dropped `safeLog`. Non-strings increment `readDroppedLogCount()` and warn through `Logger`.
