# Checklist

`checklist/` is the machine-readable list of AI-coding mistakes the independent reviewer uses. `version.yaml` holds the integer version. Every other `*.yaml` file is one rule.

```yaml
id: hallucinated-import
enforcement: reviewer
description: >
  What the rule catches, in one paragraph.
example: |
  the smallest snippet that shows the mistake
```

`enforcement` is one of:

- `lint` — the fence already rejects the pattern. The reviewer still sees the rule so a diff reviewed outside CI can be judged against it.
- `test` — a regression test fails if the bug comes back.
- `reviewer` — a person or the independent reviewer has to judge the diff. Use this when a lint rule or a test cannot decide.

The loader accepts a flat YAML subset: comments, plain scalars, quotes, integers, and `|` / `>` blocks. It rejects tabs, lists, nested maps, and document markers. `id` is kebab-case and must match the file name.

The report from `ironcage review` includes `checklistVersion`, so a result can be tied to the rule set that produced it.

## Add a rule from a real bug

[incidents/silent-catch.md](incidents/silent-catch.md) is an example of this path: a swallowed error became `silent-catch`.

1. Write down the bug: the pull request or commit, the bad diff, and which check failed to catch it.
2. Reduce the bad code to a short `example`. Use a placeholder instead of a real credential, and do not include a working exploit.
3. Add `checklist/<id>.yaml` with `id`, `description`, `example`, and `enforcement`.
4. Pick the enforcement from the check that should have failed. If you are adding a fence rule, that change is a fence-lock update and needs the code owner. If a test can fail when the bug returns, set `enforcement: test` and add the test. Otherwise set `reviewer`.
5. Bump `checklist/version.yaml` when the set of ids changes or an existing id's enforcement changes. A wording fix does not need a bump.
6. Run `npm test`. `tests/review/checklist.test.ts` loads this directory and fails if a seeded id disappears.

The seeded ids are `hallucinated-import`, `missing-error-handling`, `silent-catch`, `dead-code`, `unbounded-loop`, `missing-tests`, `hardcoded-secret`, `console-logging`, `untyped-any`, `giant-file`, `duplicated-logic`, and `unvalidated-input`. `giant-file` means a file over 400 lines or a function over 80 lines.
