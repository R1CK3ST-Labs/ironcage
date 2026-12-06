import type { CapabilityRunnerRestriction } from "./fence-policy.mjs";

export const LOCK_FILES: readonly string[];

export function currentHashes(repoRoot?: string): Readonly<Record<string, string>>;

export function writeLock(repoRoot?: string): void;

export function lockProblems(repoRoot?: string): readonly string[];

export function calculateFileConfig(
  filename: string,
): Promise<Record<string, unknown> | undefined>;

export function codegenFlagProblems(repoRoot?: string): readonly string[];

export function sourceTreeProblems(repoRoot?: string): readonly string[];

export function listScriptMjsFiles(repoRoot?: string): readonly string[];

export function scriptsContainmentProblems(repoRoot?: string): readonly string[];

export interface LintHit {
  readonly ruleId: string | null;
  readonly message: string;
}

export interface ProjectLintResult {
  readonly filePath: string;
  readonly errorCount: number;
  readonly warningCount: number;
  readonly messages: readonly LintHit[];
}

export interface TemporarySourceOptions {
  readonly rootDir?: string;
  readonly unique?: boolean;
}

export function lintSnippet(filename: string, code: string): Promise<readonly LintHit[]>;

export function lintTemporarySource(filename: string, code: string): Promise<readonly LintHit[]>;

export function withTemporarySourceFile<T>(
  filename: string,
  code: string,
  fn: (createdRelativePath: string) => T,
  options?: TemporarySourceOptions,
): T;

export function withTemporarySourceFileAsync<T>(
  filename: string,
  code: string,
  fn: (createdRelativePath: string) => Promise<T>,
  options?: TemporarySourceOptions,
): Promise<T>;

export function lintExisting(filename: string): Promise<readonly LintHit[]>;

export function lintProject(): Promise<readonly ProjectLintResult[]>;

export function capabilityExportProblems(
  restrictions?: readonly CapabilityRunnerRestriction[],
  repoRoot?: string,
): readonly string[];

export function packageAllowlistProblems(
  allowedPackages?: readonly string[],
  repoRoot?: string,
  allowedPackageImports?: Readonly<Record<string, readonly string[]>>,
): readonly string[];

export function npmrcProblems(repoRoot?: string): readonly string[];

export function singletonFreezeProblems(repoRoot?: string): readonly string[];

export function fenceProblems(
  configLoader?: (relativePath: string) => Promise<unknown>,
  repoRoot?: string,
): Promise<readonly string[]>;

export function runBootstrapSignalProbe(
  bootstrapFn: unknown,
  policyPath: string,
): Promise<{
  readonly reexeced: boolean;
  readonly childAliveAfterTerm: boolean;
  readonly recordedExit: number | null;
  readonly recordedSignal: string | null;
  readonly stderr: string;
}>;

export interface DistEvalModuleRecord {
  readonly url: string;
  readonly evalBlocked: boolean;
}

export interface DistEvalProcessRecord {
  readonly pid: number;
  readonly ppid: number;
  readonly isReexecChild: boolean;
  readonly hasCodegenFlag: boolean;
  readonly evalBlockedAtStart: boolean;
  readonly evalBlockedAtExit: boolean;
  readonly exitCode: number | null;
  readonly distLoadCount: number;
  readonly distModules: readonly DistEvalModuleRecord[];
}

export function probeUnflaggedCliReexec(
  scriptRel:
    | "scripts/ironcage.mjs"
    | "scripts/ironcage-cli-main.mjs"
    | "scripts/cli-review.mjs"
    | "scripts/cli-gate.mjs",
  args?: readonly string[],
  envOverrides?: Readonly<Record<string, string>>,
  options?: { readonly distEvalProbe?: boolean },
): {
  readonly status: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly distEvalProcesses: readonly DistEvalProcessRecord[];
};

export function probeNonEntryHostImportCliMain(): {
  readonly status: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly distEvalProcesses: readonly DistEvalProcessRecord[];
};
