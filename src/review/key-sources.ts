import { isSourceMode } from "../shared/type-guards.js";
import { CREDENTIAL_COMMAND_TIMEOUT_MS } from "./limits.js";

export { isSourceMode };

/** Where a provider credential may be loaded from. */
export type CredentialSourceId = "keychain" | "helper" | "env";

/** `auto` tries keychain, then the helper, then the environment. */
export type SourceMode = "auto" | CredentialSourceId;

export type KeychainPlatform = "darwin" | "linux" | "win32" | "other";

export const KEYCHAIN_SERVICE = "ironcage";

export const KEYCHAIN_ACCOUNT = "api-key";

export const DECISION_KEYCHAIN_ACCOUNT = "decision-api-key";

export const DEFAULT_WIN32_SYSTEM_ROOT = "C:\\Windows";

const SAFE_WIN32_SYSTEM_ROOT =
  /^[Cc]:\\(?:[A-Za-z0-9_-]+(?: [A-Za-z0-9_-]+)*)(?:\\(?:[A-Za-z0-9_-]+(?: [A-Za-z0-9_-]+)*))*$/;

const resolveWin32Powershell = (systemRoot?: string, windir?: string): string => {
  const valid =
    systemRoot !== undefined &&
    windir !== undefined &&
    SAFE_WIN32_SYSTEM_ROOT.test(systemRoot) &&
    SAFE_WIN32_SYSTEM_ROOT.test(windir) &&
    systemRoot.toLowerCase() === windir.toLowerCase();
  const root = valid ? systemRoot : DEFAULT_WIN32_SYSTEM_ROOT;
  return `${root}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`;
};

export type KeychainAccount = typeof KEYCHAIN_ACCOUNT | typeof DECISION_KEYCHAIN_ACCOUNT;

export const HELPER_PROTOCOL = "ironcage.credential/v1";

export interface KeychainPlan {
  readonly supported: boolean;
  readonly command: string;
  readonly args: readonly string[];
  readonly stdin: string;
  readonly timeoutMs: number;
}

export const parsePlatform = (value: string): KeychainPlatform => {
  if (value === "darwin" || value === "linux" || value === "win32") {
    return value;
  }
  return "other";
};

const safeWin32Account = (account: KeychainAccount): string => {
  switch (account) {
    case DECISION_KEYCHAIN_ACCOUNT:
      return DECISION_KEYCHAIN_ACCOUNT;
    case KEYCHAIN_ACCOUNT:
      return KEYCHAIN_ACCOUNT;
  }
};

const buildWin32KeychainScript = (account: KeychainAccount): string => {
  const checkedAccount = safeWin32Account(account);
  return `$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class IroncageCred {
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  private struct CREDENTIAL {
    public uint Flags;
    public uint Type;
    public string TargetName;
    public string Comment;
    public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
    public uint CredentialBlobSize;
    public IntPtr CredentialBlob;
    public uint Persist;
    public uint AttributeCount;
    public IntPtr Attributes;
    public string TargetAlias;
    public string UserName;
  }
  [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  private static extern bool CredRead(string target, uint type, uint flags, out IntPtr credPtr);
  [DllImport("advapi32.dll")]
  private static extern void CredFree(IntPtr credPtr);
  public static string Read(string target, string expectedUser) {
    IntPtr ptr;
    if (!CredRead(target, 1, 0, out ptr)) return null;
    try {
      CREDENTIAL c = (CREDENTIAL)Marshal.PtrToStructure(ptr, typeof(CREDENTIAL));
      if (!string.IsNullOrEmpty(expectedUser) && !string.Equals(c.UserName, expectedUser, StringComparison.OrdinalIgnoreCase)) return null;
      if (c.CredentialBlob == IntPtr.Zero || c.CredentialBlobSize == 0) return "";
      byte[] bytes = new byte[c.CredentialBlobSize];
      try {
        Marshal.Copy(c.CredentialBlob, bytes, 0, bytes.Length);
        string decoded = (bytes.Length % 2 == 0 && Array.IndexOf(bytes, (byte)0) >= 0)
          ? Encoding.Unicode.GetString(bytes)
          : Encoding.UTF8.GetString(bytes);
        return decoded.TrimEnd('\\0');
      } finally {
        Array.Clear(bytes, 0, bytes.Length);
      }
    } finally {
      CredFree(ptr);
    }
  }
}
"@
$s = [IroncageCred]::Read('${KEYCHAIN_SERVICE}:${checkedAccount}', '')
if ($null -eq $s) { $s = [IroncageCred]::Read('${KEYCHAIN_SERVICE}', '${checkedAccount}') }
if ($null -eq $s) { exit 1 }
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
[Console]::Out.Write($s)`;
};

/**
 * OS keychain read. The command array is fixed; nothing from the secret is
 * placed in argv.
 */
export const planKeychainRead = (
  platform: KeychainPlatform,
  account: KeychainAccount = KEYCHAIN_ACCOUNT,
  systemRoot?: string,
  windir?: string,
): KeychainPlan => {
  if (platform === "darwin") {
    return {
      supported: true,
      command: "security",
      args: [
        "find-generic-password",
        "-s",
        KEYCHAIN_SERVICE,
        "-a",
        account,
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
      args: ["lookup", "service", KEYCHAIN_SERVICE, "account", account],
      stdin: "",
      timeoutMs: CREDENTIAL_COMMAND_TIMEOUT_MS,
    };
  }
  if (platform === "win32") {
    return {
      supported: true,
      command: resolveWin32Powershell(systemRoot, windir),
      args: ["-NoProfile", "-NonInteractive", "-Command", buildWin32KeychainScript(account)],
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
export const helperRequestStdin = (
  account: KeychainAccount = KEYCHAIN_ACCOUNT,
): string =>
  [
    `protocol=${HELPER_PROTOCOL}`,
    `service=${KEYCHAIN_SERVICE}`,
    `account=${account}`,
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
