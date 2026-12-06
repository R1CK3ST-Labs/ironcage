import { Effect, Exit, Layer } from "effect";
import { describe, expect, it } from "vitest";
import {
  Reachability,
  type ReachabilityObservation,
} from "../../src/capabilities/reachability.js";
import {
  SecretExec,
  SecretExecError,
  type SecretExecRequest,
  type SecretExecResult,
} from "../../src/capabilities/secret-exec.js";
import type { AuthorRecord } from "../../src/review/author-manifest.js";
import { SYSTEM_ROOT_ENV, WINDIR_ENV } from "../../src/review/env-names.js";
import { resolveCredentialForCli } from "../../src/review/credentials.js";
import {
  doctorExitCode,
  renderDoctorJson,
  runDoctor,
  type DoctorInput,
  type DoctorReport,
} from "../../src/review/doctor.js";
import { inspectKeyFormat, reachabilityUrl } from "../../src/review/key-format.js";
import { readRepoText } from "./cli-harness.mjs";
import {
  helperRequestStdin,
  planKeychainRead,
  parseHelperStdout,
} from "../../src/review/key-sources.js";
import { CREDENTIAL_COMMAND_TIMEOUT_MS } from "../../src/review/limits.js";
import {
  GEMINI_DEFAULT_URL,
  OPENAI_DEFAULT_URL,
  type LlmEndpoint,
} from "../../src/review/llm-request.js";
import { REDACTED_TOKEN } from "../../src/security/redact.js";

const keychainSample = "sk-keychain-ironcage-doctor-fixture";
const envSample = "sk-env-ironcage-doctor-fixture-value";
const helperSample = "sk-helper-ironcage-doctor-fixture";
const badPrefix = "pk-test-ironcage-doctor-fixture";
const shortSample = "sk-short";

const openAi: LlmEndpoint = {
  kind: "openai",
  url: OPENAI_DEFAULT_URL,
};

const author: AuthorRecord = { source: "none", model: "", sessionId: "" };

const defaultWin32Powershell =
  "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";

const base = (overrides: Partial<DoctorInput> = {}): DoctorInput => ({
  mode: "auto",
  platform: "linux",
  helperPath: "",
  envSecret: "",
  endpoint: openAi,
  offline: true,
  author,
  ...overrides,
});

const reachable: ReachabilityObservation = {
  outcome: "reachable",
  httpStatus: 401,
  reason: "http",
};

const run = (
  input: DoctorInput,
  exec: (request: SecretExecRequest) => Effect.Effect<SecretExecResult, SecretExecError>,
  probe: (url: string) => ReachabilityObservation = () => reachable,
) => {
  const layer = Layer.mergeAll(
    Layer.succeed(SecretExec, { run: exec }),
    Layer.succeed(Reachability, { probe: (url) => Effect.succeed(probe(url)) }),
  );
  return Effect.runPromiseExit(runDoctor(input).pipe(Effect.provide(layer)));
};

const jsonOf = async (
  input: DoctorInput,
  exec: (request: SecretExecRequest) => Effect.Effect<SecretExecResult, SecretExecError>,
  probe?: (url: string) => ReachabilityObservation,
) => {
  const exit = await run(input, exec, probe);
  expect(Exit.isSuccess(exit)).toBe(true);
  if (!Exit.isSuccess(exit)) {
    return null;
  }
  const rendered = renderDoctorJson(exit.value.report, exit.value.redact);
  return { result: exit.value, rendered };
};

describe("doctor missing and keychain", () => {
  it("reports a missing credential as missing and prints neither value", async () => {
    const seen = await jsonOf(base({ envSecret: "" }), () =>
      Effect.fail(new SecretExecError({ code: "spawn-failed" })),
    );
    expect(seen).not.toBeNull();
    if (seen === null) {
      return;
    }
    expect(seen.result.report.key.presence).toBe("missing");
    expect(seen.result.report.key.formatReason).toBe("empty");
    expect(seen.result.report.sources.map((source) => source.presence)).toEqual([
      "unavailable",
      "unavailable",
      "missing",
    ]);
    expect(doctorExitCode(seen.result.report)).toBe(2);
    expect(seen.rendered.includes(keychainSample)).toBe(false);
    expect(seen.rendered.includes(envSample)).toBe(false);
  });

  it("prefers the keychain and keeps every secret out of the report", async () => {
    const seen = await jsonOf(
      base({
        envSecret: envSample,
        author: {
          source: "manifest",
          model: "cursor-author",
          sessionId: "author-session-id-9f3a",
        },
      }),
      (request) => {
        expect(request.command).toBe("secret-tool");
        expect(request.args.join(" ").includes(keychainSample)).toBe(false);
        return Effect.succeed({ exitCode: 0, stdout: `${keychainSample}\n` });
      },
    );
    expect(seen).not.toBeNull();
    if (seen === null) {
      return;
    }
    expect(seen.result.report.key).toEqual({
      presence: "set",
      source: "keychain",
      format: "ok",
      formatReason: "ok",
    });
    expect(seen.result.report.sources.map((source) => `${source.id}:${source.presence}`)).toEqual([
      "keychain:set",
      "helper:skipped",
      "env:skipped",
    ]);
    expect(seen.result.report.author).toEqual({
      source: "manifest",
      model: "set",
      session: "set",
    });
    expect(seen.rendered.includes("cursor-author")).toBe(false);
    expect(seen.rendered.includes("author-session-id-9f3a")).toBe(false);
    expect(seen.rendered.includes(keychainSample)).toBe(false);
    expect(seen.rendered.includes(envSample)).toBe(false);
    expect(doctorExitCode(seen.result.report)).toBe(0);
  });
});

describe("doctor env and key format", () => {
  it("falls back to the environment when the keychain is unavailable", async () => {
    const seen = await jsonOf(base({ envSecret: envSample }), () =>
      Effect.fail(new SecretExecError({ code: "spawn-failed" })),
    );
    expect(seen).not.toBeNull();
    if (seen === null) {
      return;
    }
    expect(seen.result.report.key.presence).toBe("set");
    expect(seen.result.report.key.source).toBe("env");
    expect(seen.rendered.includes(envSample)).toBe(false);
  });

  it("does not consult the keychain when the source is env", async () => {
    let called = false;
    const seen = await jsonOf(base({ mode: "env", envSecret: envSample, platform: "darwin" }), () => {
      called = true;
      return Effect.succeed({ exitCode: 0, stdout: `${keychainSample}\n` });
    });
    expect(called).toBe(false);
    expect(seen?.result.report.key.source).toBe("env");
    expect(seen?.result.report.sources).toEqual([{ id: "env", presence: "set" }]);
  });

  it("reports an unexpected prefix without echoing the credential", async () => {
    const seen = await jsonOf(base({ mode: "env", envSecret: badPrefix }), () =>
      Effect.succeed({ exitCode: 0, stdout: "" }),
    );
    expect(seen).not.toBeNull();
    if (seen === null) {
      return;
    }
    expect(seen.result.report.key.presence).toBe("set");
    expect(seen.result.report.key.format).toBe("invalid");
    expect(seen.result.report.key.formatReason).toBe("unexpected-prefix");
    expect(seen.rendered.includes(badPrefix)).toBe(false);
    expect(seen.rendered.includes("pk-test")).toBe(false);
    expect(doctorExitCode(seen.result.report)).toBe(2);
  });

  it("rejects a short credential without printing it", async () => {
    const seen = await jsonOf(base({ mode: "env", envSecret: shortSample }), () =>
      Effect.succeed({ exitCode: 0, stdout: "" }),
    );
    expect(seen?.result.report.key.formatReason).toBe("too-short");
    expect(seen?.rendered.includes(shortSample)).toBe(false);
  });
});

describe("doctor network probe and helper fallback", () => {
  it("probes the provider without putting the credential on the URL", async () => {
    const urls: string[] = [];
    const seen = await jsonOf(
      base({ mode: "env", envSecret: envSample, offline: false }),
      () => Effect.succeed({ exitCode: 0, stdout: "" }),
      (url) => {
        urls.push(url);
        return { outcome: "unreachable", httpStatus: null, reason: "timeout" };
      },
    );
    expect(urls).toEqual(["https://api.openai.com/v1/models"]);
    expect(urls[0]?.includes(envSample)).toBe(false);
    expect(seen?.result.report.provider.reachability).toBe("unreachable");
    expect(seen?.result.report.provider.reason).toBe("timeout");
    expect(seen?.result.report.provider.host).toBe("api.openai.com");
    expect(doctorExitCode(seen?.result.report ?? baseReport())).toBe(2);
    expect(seen?.rendered.includes(envSample)).toBe(false);
  });

  it("reads a credential helper when a Windows keychain read fails", async () => {
    const commands: string[] = [];
    const seen = await jsonOf(
      base({
        platform: "win32",
        helperPath: "/usr/local/bin/ironcage-secret",
        envSecret: envSample,
      }),
      (request) => {
        commands.push(request.command);
        if (request.command === defaultWin32Powershell) {
          expect(request.envProfile).toBeUndefined();
          return Effect.succeed({ exitCode: 1, stdout: "" });
        }
        expect(request.command).toBe("/usr/local/bin/ironcage-secret");
        expect(request.args).toEqual([]);
        expect(request.envProfile).toBe("credential-helper");
        expect(request.stdin.includes(helperSample)).toBe(false);
        expect(request.stdin.includes("protocol=ironcage.credential/v1")).toBe(true);
        return Effect.succeed({ exitCode: 0, stdout: `secret=${helperSample}\n` });
      },
    );
    expect(commands).toEqual([defaultWin32Powershell, "/usr/local/bin/ironcage-secret"]);
    expect(seen?.result.report.key.source).toBe("helper");
    expect(seen?.result.report.key.presence).toBe("set");
    expect(seen?.result.report.sources[0]).toEqual({ id: "keychain", presence: "unavailable" });
    expect(seen?.rendered.includes(helperSample)).toBe(false);
    expect(seen?.rendered.includes(envSample)).toBe(false);
  });
});

describe("doctor report redaction", () => {
  it("scrubs a credential that was copied into a printable field", () => {
    const report: DoctorReport = {
      key: {
        presence: "set",
        source: "env",
        format: "ok",
        formatReason: "ok",
      },
      sources: [],
      provider: {
        kind: "openai",
        host: envSample,
        reachability: "reachable",
        reason: "http",
        httpStatus: 200,
      },
      author: {
        source: "none",
        model: "missing",
        session: "missing",
      },
    };
    const rendered = renderDoctorJson(report, envSample);
    expect(rendered.includes(envSample)).toBe(false);
    expect(rendered.includes(REDACTED_TOKEN)).toBe(true);
  });
});

const baseReport = (): DoctorReport => ({
  key: {
    presence: "missing",
    source: "none",
    format: "invalid",
    formatReason: "empty",
  },
  sources: [],
  provider: {
    kind: "openai",
    host: "api.openai.com",
    reachability: "unreachable",
    reason: "timeout",
    httpStatus: null,
  },
  author: {
    source: "none",
    model: "missing",
    session: "missing",
  },
});

describe("credential plans", () => {
  it("uses fixed keychain argv and a helper protocol with no secret", () => {
    const darwin = planKeychainRead("darwin");
    expect(darwin.command).toBe("security");
    expect(darwin.args.includes("-w")).toBe(true);
    expect(darwin.supported).toBe(true);
    expect(planKeychainRead("linux").command).toBe("secret-tool");
    const win32 = planKeychainRead("win32");
    expect(win32.supported).toBe(true);
    expect(win32.command).toBe(defaultWin32Powershell);
    expect(planKeychainRead("win32", "api-key", "C:\\WINNT", "c:\\winnt").command).toBe(
      "C:\\WINNT\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    );
    expect(planKeychainRead("win32", "api-key", "C:\\WINNT", "C:\\Windows").command).toBe(
      defaultWin32Powershell,
    );
    for (const badRoot of [
      "D:\\Win",
      "\\\\evil\\share\\Windows",
      "\\\\?\\C:\\WINNT",
      "C:\\Windows\\..\\Evil",
      "C:\\WINNT\\",
      "C:/WINNT",
      ".\\evil",
      'C:\\x"y',
      "",
    ]) {
      expect(planKeychainRead("win32", "api-key", badRoot, badRoot).command).toBe(
        defaultWin32Powershell,
      );
    }
    expect(win32.args).toContain("-NoProfile");
    expect(win32.args).toContain("-NonInteractive");
    expect(win32.args).toContain("-Command");
    expect(win32.args.join(" ").includes(envSample)).toBe(false);
    expect(win32.stdin).toBe("");
    expect(win32.timeoutMs).toBe(CREDENTIAL_COMMAND_TIMEOUT_MS);
    const stdin = helperRequestStdin();
    expect(stdin.includes("protocol=ironcage.credential/v1")).toBe(true);
    expect(stdin.includes(envSample)).toBe(false);
    expect(parseHelperStdout(`secret=${envSample}\n`).status).toBe("set");
    expect(parseHelperStdout("secret=one\nsecret=two\n").status).toBe("invalid");
    const custom: LlmEndpoint = { kind: "openai", url: "https://example.com/v1" };
    expect(inspectKeyFormat("custom-gateway-token-value", custom).format).toBe("ok");
    expect(reachabilityUrl(custom)).toBe("https://example.com/v1/models");
    const spaced = inspectKeyFormat(`prefix ${envSample}`, openAi);
    expect(spaced.formatReason).toBe("whitespace");
  });
});

describe("win32 keychain and gemini doctor", () => {
  it("loads a Windows keychain credential when powershell.exe exits 0", async () => {
    const seen = await jsonOf(
      base({ platform: "win32", envSecret: envSample }),
      (request) => {
        expect(request.command).toBe(defaultWin32Powershell);
        expect(request.args.join(" ").includes(keychainSample)).toBe(false);
        return Effect.succeed({ exitCode: 0, stdout: `${keychainSample}\r\n` });
      },
    );
    expect(seen?.result.report.key).toEqual({
      presence: "set",
      source: "keychain",
      format: "ok",
      formatReason: "ok",
    });
    expect(seen?.rendered.includes(keychainSample)).toBe(false);
  });

  it("checks Gemini key prefix and reachability URL without sending the secret", async () => {
    const geminiKey = "AIza-ironcage-gemini-test";
    const urls: string[] = [];
    const ok = await jsonOf(
      base({
        mode: "env",
        envSecret: geminiKey,
        endpoint: { kind: "gemini", url: GEMINI_DEFAULT_URL },
        offline: false,
      }),
      () => Effect.succeed({ exitCode: 0, stdout: "" }),
      (url) => {
        urls.push(url);
        return reachable;
      },
    );
    expect(urls).toEqual(["https://generativelanguage.googleapis.com/v1beta/models"]);
    expect(urls[0]).not.toContain(geminiKey);
    expect(ok?.result.report.provider.kind).toBe("gemini");
    expect(ok?.result.report.key.format).toBe("ok");
    expect(ok?.rendered.includes(geminiKey)).toBe(false);

    const bad = await jsonOf(
      base({
        mode: "env",
        envSecret: envSample,
        endpoint: { kind: "gemini", url: GEMINI_DEFAULT_URL },
      }),
      () => Effect.succeed({ exitCode: 0, stdout: "" }),
    );
    expect(bad?.result.report.key.formatReason).toBe("unexpected-prefix");
    expect(doctorExitCode(bad?.result.report ?? baseReport())).toBe(2);
  });

  it("plumbs validated systemRoot and windir through runDoctor and resolveCredentialForCli", async () => {
    const doctorCommands: string[] = [];
    for (const [systemRoot, windir] of [
      ["C:\\WINNT", "c:\\winnt"],
      ["D:\\Win", "D:\\Win"],
      ["C:\\Windows\\..\\Evil", "C:\\Windows\\..\\Evil"],
      ["\\\\evil\\share\\Win", "\\\\evil\\share\\Win"],
      ["C:\\WINNT\\", "C:\\WINNT\\"],
    ] as const) {
      await jsonOf(
        base({ platform: "win32", mode: "keychain", systemRoot, windir }),
        (req) => {
          doctorCommands.push(req.command);
          return Effect.succeed({ exitCode: 0, stdout: `${keychainSample}\n` });
        },
      );
    }
    expect(doctorCommands).toEqual([
      "C:\\WINNT\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      defaultWin32Powershell,
      defaultWin32Powershell,
      defaultWin32Powershell,
      defaultWin32Powershell,
    ]);

    const cliCommands: string[] = [];
    const cliExec = Layer.succeed(SecretExec, {
      run: (req: SecretExecRequest) => {
        cliCommands.push(req.command);
        return Effect.succeed({ exitCode: 0, stdout: `${keychainSample}\n` });
      },
    });
    await Effect.runPromise(
      resolveCredentialForCli({
        mode: "keychain",
        platform: "win32",
        helperPath: "",
        envSecret: "",
        systemRoot: "C:\\CustomWin",
        windir: "c:\\customwin",
      }).pipe(Effect.provide(cliExec)),
    );
    expect(cliCommands).toEqual([
      "C:\\CustomWin\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    ]);
    expect(SYSTEM_ROOT_ENV).toBe("SystemRoot");
    expect(WINDIR_ENV).toBe("windir");
  });

  it("documents helper env allowlist accurately in walkthrough.md and deduplicates CHANGELOG.md (R5-6)", () => {
    const walkthrough = readRepoText("docs/walkthrough.md");
    expect(walkthrough).not.toContain("A wrapper around `op`, `pass`, or a cloud secret manager");
    for (const allowedVar of [
      "SSH_AUTH_SOCK",
      "GNUPGHOME",
      "GPG_AGENT_INFO",
      "PASSWORD_STORE_DIR",
      "XDG_CONFIG_HOME",
      "HTTP_PROXY",
      "HTTPS_PROXY",
      "NO_PROXY",
    ]) {
      expect(walkthrough).toContain(allowedVar);
    }
    expect(walkthrough).toContain("read them itself");

    const changelog = readRepoText("CHANGELOG.md");
    expect(changelog).toContain("hasSealedClassifiedBox");
    expect(changelog).toContain("--disallow-code-generation-from-strings");
    const allowlistMentions = changelog.match(/PASSWORD_STORE_DIR/g) ?? [];
    expect(allowlistMentions.length).toBe(1);
    const removedHeaderMatches = changelog.match(/### Removed \(breaking\)/g) ?? [];
    expect(removedHeaderMatches.length).toBe(1);
  });
});
