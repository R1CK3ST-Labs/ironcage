# Example incident: a swallowed write became `silent-catch`

This note is an example of the path from a bug to a checklist rule. It uses the rule that already ships as `checklist/silent-catch.yaml`. It is not a report of an outage in a production system.

## Summary

A coding agent added a save helper that caught every error and continued. The pull request was green. Callers treated a failed write as success. The next person to debug it saw an empty catch and no log line.

## Impact

- The function returned normally after `save(user)` threw.
- No audit entry was written, so the failed write had no actor and no time.
- A later read observed the previous record and treated it as current.

## What failed to catch it

| Check | Result |
| --- | --- |
| Unit tests | The new branch mocked `save` to resolve. The failure path was untested. |
| Reviewer prompt | The checklist had no rule for a discarded error, so the model had nothing to cite. |
| Fence | At the time, a raw `try` statement was still legal. |

## The change that should have failed

```typescript
try {
  save(user);
} catch {
  // ignored
}
```

The catch body is empty. The error object is unused. The function that contains this snippet still returns success.

## Rule

`checklist/silent-catch.yaml` now describes that shape. `enforcement` is `lint` because the fence rejects every raw `try` statement, including a catch that does nothing. The reviewer still sees the rule so a diff reviewed outside CI is judged against it.

```yaml
id: silent-catch
enforcement: lint
description: >
  An error is caught and discarded. The fence rejects every raw try
  statement, including a catch that does nothing.
example: |
  try {
    save(user);
  } catch {
    // ignored
  }
```

The fix in product code is an Effect failure with a tagged error, not a broader catch. `TryStatement` is banned in `src/` and in tests. `Effect.try`, `Effect.tryPromise`, and `Data.TaggedError` are the replacements. See [checklist.md](../checklist.md) for how a new bug becomes the next rule, including when to bump `checklist/version.yaml`.

## What this note deliberately leaves out

The example uses `save(user)` and a comment. It does not include a credential, a stack from a real user, or a bypass for the fence. Copy that restraint when you file the next incident.
