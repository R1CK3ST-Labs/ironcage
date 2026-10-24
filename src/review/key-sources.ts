import { CREDENTIAL_COMMAND_TIMEOUT_MS } from "./limits.js";

/** Where a provider credential may be loaded from. */
export type CredentialSourceId = "keychain" | "helper" | "env";

/** `auto` tries keychain, then the helper, then the environment. */
export type SourceMode = "auto" | CredentialSourceId;

export type KeychainPlatform = "darwin" | "linux" | "win32" | "other";

export const KEYCHAIN_SERVICE = "ironcage";

export const KEYCHAIN_ACCOUNT = "api-key";

export const HELPER_PROTOCOL = "ironcage.credential/v1";

export interface KeychainPlan {
  readonly supported: boolean;
  readonly command: string;
  readonly args: readonly string[];
  readonly stdin: string;
  readonly timeoutMs: number;
}

export const isSourceMode = (value: string): value is SourceMode =>
  value === "auto" || value === "env" || value === "keychain" || value === "helper";

export const parsePlatform = (value: string): KeychainPlatform => {
  if (value === "darwin" || value === "linux" || value === "win32") {
    return value;
  }
  return "other";
};

/**
 * OS keychain read. The command array is fixed; nothing from the secret is
 * placed in argv. Windows has no built-in reader and uses the helper instead.
 */
export const planKeychainRead = (platform: KeychainPlatform): KeychainPlan => {
  if (platform === "darwin") {
    return {
      supported: true,
      command: "security",
      args: [
        "find-generic-password",
        "-s",
        KEYCHAIN_SERVICE,
        "-a",
        KEYCHAIN_ACCOUNT,
        "-w",
      ],
      stdin: "",
      timeoutMs: CREDENTIAL_COMMAND_TIMEOUT_MS,
    };
  }
  if (platform === "linux") {
    return {
      supported: true,
      command: "secret-tool",
      args: ["lookup", "service", KEYCHAIN_SERVICE, "account", KEYCHAIN_ACCOUNT],
      stdin: "",
      timeoutMs: CREDENTIAL_COMMAND_TIMEOUT_MS,
    };
  }
  return {
    supported: false,
    command: "",
    args: [],
    stdin: "",
    timeoutMs: CREDENTIAL_COMMAND_TIMEOUT_MS,
  };
};

/** Strip the single trailing newline a keychain CLI adds. The secret body stays intact. */
export const trimCommandNewline = (value: string): string => {
  let end = value;
  if (end.endsWith("\n")) {
    end = end.slice(0, -1);
  }
  if (end.endsWith("\r")) {
    end = end.slice(0, -1);
  }
  return end;
};

/**
 * stdin for a git-credential style helper.
 * The helper prints `secret=<value>` and must not be given the value on argv.
 */
export const helperRequestStdin = (): string =>
  [
    `protocol=${HELPER_PROTOCOL}`,
    `service=${KEYCHAIN_SERVICE}`,
    `account=${KEYCHAIN_ACCOUNT}`,
    "",
  ].join("\n");

export type HelperStdout =
  | { readonly status: "set"; readonly secret: string }
  | { readonly status: "missing" }
  | { readonly status: "invalid" };

/** Parse helper stdout. A repeated `secret=` line is invalid and is not returned. */
export const parseHelperStdout = (stdout: string): HelperStdout => {
  const lines = stdout.split("\n");
  let secret: string | null = null;
  for (const line of lines) {
    const trimmed = line.endsWith("\r") ? line.slice(0, -1) : line;
    if (trimmed.length === 0) {
      continue;
    }
    const separator = trimmed.indexOf("=");
    if (separator <= 0) {
      continue;
    }
    const key = trimmed.slice(0, separator);
    if (key !== "secret") {
      continue;
    }
    if (secret !== null) {
      return { status: "invalid" };
    }
    secret = trimmed.slice(separator + 1);
  }
  if (secret === null || secret.length === 0) {
    return { status: "missing" };
  }
  return { status: "set", secret };
};

export const sourceOrder = (mode: SourceMode): readonly CredentialSourceId[] => {
  if (mode === "auto") {
    return ["keychain", "helper", "env"];
  }
  return [mode];
};
