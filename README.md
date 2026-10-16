# Project Ironcage

> **Deterministic TypeScript & Effect-TS Harness for Autonomous AI Coding Agents**

[![TypeScript](https://img.shields.io/badge/TypeScript-5.6-blue.svg?logo=typescript)](https://www.typescriptlang.org/)
[![Effect-TS](https://img.shields.io/badge/Effect--TS-3.13-black.svg?logo=effect)](https://effect.website/)
[![ESLint](https://img.shields.io/badge/AST%20Guard-ESLint%209-4B32C3.svg?logo=eslint)](https://eslint.org/)
[![License: ISC](https://img.shields.io/badge/License-ISC-green.svg)](LICENSE)
[![Zero-Escape AST](https://img.shields.io/badge/Type%20Escapes-0%20Allowed-red.svg)](#the-ironcage-rules)

---

## The Problem

When autonomous AI coding agents (Claude Code, GitHub Copilot, Cursor, etc.) work in standard TypeScript repositories, they inevitably gravitate toward failure modes that degrade system coherence and security:

1. **Silent PII & Secret Exfiltration**: Agents casually interpolate sensitive variables into template strings (`` `User: ${user.email}` ``), dump unvalidated payloads into logs, or let secrets leak into `JSON.stringify()`.
2. **Type Escapes & Double-Casts**: Faced with complex type errors, agents take shortcuts using `any`, `@ts-ignore`, or `as unknown as T` assertions rather than fixing structural invariants.
3. **Control Flow Destruction**: Agents wrap large blocks in raw `try/catch`, swallowing critical domain errors, masking failure modes, or creating empty catch blocks.
4. **Ambient Host Infiltration**: Agents import arbitrary host modules (`fs`, `child_process`, `net`) or read ambient globals (`process.env`, `globalThis`) anywhere in the codebase.
5. **Human Review Fatigue**: Reviewers must manually inspect every line of agent-authored code for subtle bypasses, side effects, and escaped boundaries.

---

## The Solution: The Electric Fence

Ironcage solves this without inventing a proprietary programming language or DSL. It constructs a **deterministic AST sandbox** using standard TypeScript, Effect-TS, and ESLint flat config.

```
+-------------------------------------------------------------------------+
|                           IRONCAGE BOUNDARY                             |
|                                                                         |
|   [Agent Code in src/]                                                  |
|     * Zero `any` or type assertions (`assertionStyle: "never"`)         |
|     * Zero `@ts-*` suppression comments                                 |
|     * Zero ambient globals (`process`, `fetch`, `globalThis`, etc.)     |
|     * Pure Effect-TS control flow (Raw `try/catch` banned via AST)      |
|     * Opaque PII confinement (`ClassifiedBox<Tag>`)                     |
|          |                                                              |
|          v (Explicit Capability Injection)                              |
|   [src/capabilities/] (Human-Audited Adapters)                          |
|     * Logger, FileSystem, Network, Config services                      |
|     * Encapsulates raw Node.js runtime and ambient host I/O             |
+-------------------------------------------------------------------------+
```

### 1. Effect-TS Capability Tokens
Ambient host globals (`process`, `globalThis`, `fetch`, `Function`, `Reflect`, `window`) and Node host modules (`fs`, `child_process`, `net`, `http`, `vm`, `worker_threads`) are banned across all agent code. Any host interaction must be performed via explicit Effect capability tokens (`Context.Tag` / `Layer`). Only human-audited adapters in `src/capabilities/` are permitted to touch the host runtime.

### 2. Opaque PII Confinement (`ClassifiedBox<Tag>`)
Sensitive data (emails, tokens, credentials) is transformed at parse time into opaque objects conforming to `ClassifiedBox<Tag>`:

* **Template Coercion Prevention**: Because `ClassifiedBox` is an object, interpolating it (e.g., `` `${payload.email}` ``) triggers compile-time rejections from `tsc` and `@typescript-eslint/restrict-template-expressions`.
* **JSON Serialization Redaction**: Each `ClassifiedBox` defines a custom `toJSON()` hook returning `"[REDACTED_<Tag>]"`. Even if an agent serializes a raw payload with `JSON.stringify()`, classified values are redacted automatically.
* **AST Property Access Lock**: Direct property access to `box.__classifiedValue` is blocked across all code via ESLint `no-restricted-properties`.
* **Audited Declassification**: PII can only be extracted by calling `declassify(box, audit)`, which requires a mandatory `DeclassifyAudit` payload specifying a legitimate purpose (`"billing" | "auth-handshake" | "user-facing-display" | "audit-log"`).
* **Compile-Time Rejection in Safe Loggers**: Passing a raw `ClassifiedBox` directly to `safeLog()` triggers a custom type diagnostic (`"COMPILE_ERROR: Direct logging of classified PII is banned..."`).

### 3. Hard AST Linter Cage (`eslint.config.mjs`)
The AST harness enforces non-negotiable architectural invariants:
* **Zero Type Escapes**: Banned `any`, banned `@typescript-eslint/consistent-type-assertions` (`assertionStyle: "never"`), and banned `@ts-*` directives.
* **Zero Dynamic Execution**: Banned `eval`, `new Function`, implied eval, dynamic `import()`, and CommonJS `require()`.
* **Zero Raw Exceptions**: `TryStatement` is blocked via AST selectors. All error boundaries must use `Effect.try`, `Effect.tryPromise`, or domain errors extending `Data.TaggedError`.

---

## Project Structure

```
ironcage/
├── .agent/
│   └── skills/
│       └── ironcage/
│           └── SKILL.md            # Reusable Agent Skill definition
├── .github/
│   └── copilot-instructions.md     # Hardened GitHub Copilot context
├── src/
│   ├── capabilities/               # Human-Audited Host Capability Adapters
│   │   └── logger.ts               # Host console capability adapter (Context.Tag)
│   ├── security/
│   │   └── pii.ts                  # ClassifiedBox<Tag>, declassify(), safeLog()
│   └── example.ts                  # Reference Effect-TS workflow inside the cage
├── .cursorrules                    # Hardened Cursor assistant context
├── AGENTS.md                       # Canonical repository rules for autonomous agents
├── CLAUDE.md                       # Hardened Claude Code instructions
├── eslint.config.mjs               # Deterministic AST Electric Fence rules
├── package.json                    # Dependencies & verification scripts
└── tsconfig.json                   # Strict TypeScript compiler configuration
```

---

## Standard Pattern: Writing Confined Code

```typescript
import { z } from "zod";
import { Data, Effect } from "effect";
import { Logger } from "./capabilities/logger.js";
import { ClassifiedEmail, declassify, safeLog } from "./security/pii.js";

// 1. Define schema with transformed ClassifiedBox types
export const UserPayloadSchema = z.object({
  id: z.string().min(1),
  email: ClassifiedEmail,
});

// 2. Define tagged domain errors (Never use raw Error or throw)
export class ValidationError extends Data.TaggedError("ValidationError")<{
  readonly message: string;
}> {}

// 3. Implement pure Effect pipeline
export const processUser = (rawInput: unknown) =>
  Effect.gen(function* () {
    const parsed = UserPayloadSchema.safeParse(rawInput);
    if (!parsed.success) {
      return yield* Effect.fail(
        new ValidationError({ message: parsed.error.message })
      );
    }

    const user = parsed.data;

    // ❌ COMPILE ERROR: safeLog(user.email)
    // ❌ LINT ERROR:    `${user.email}` (restrict-template-expressions)
    // ❌ AST ERROR:     user.email.__classifiedValue (no-restricted-properties)
    // ❌ REDACTED:      JSON.stringify(user) -> { "email": "[REDACTED_ClassifiedEmail]" }

    // ✅ Audited declassification:
    const emailStr = declassify(user.email, { purpose: "audit-log" });
    yield* safeLog(`Processed user ${user.id} (${emailStr})`);

    return user;
  });
```

---

## Quick Start / Usage for Agents

### 1. Template Setup
Clone or use this repository as a GitHub Template:

```bash
git clone https://github.com/THE-R1CK3ST-RICK/ironcage.git my-agent-service
cd my-agent-service
npm install
```

### 2. Verification Protocol
Agents modifying code within this repository must execute and pass both verification checks with **0 errors and 0 warnings** prior to declaring a task complete:

```bash
npm run check  # npx tsc --noEmit
npm run lint   # npx eslint .
```

### 3. Agent Tooling Integration
Ironcage binds directly to agent workflows:
* **`AGENTS.md`**: Primary rules ingested by any autonomous agent running in the workspace.
* **`.agent/skills/ironcage/SKILL.md`**: Specialized skill definitions for skill-aware agent harnesses.
* **`CLAUDE.md` / `.cursorrules` / `.github/copilot-instructions.md`**: Aligned contexts for Claude Code, Cursor, and GitHub Copilot to prevent hallucinated violations.
