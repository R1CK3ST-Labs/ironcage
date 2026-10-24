export const LOCK_FILES: readonly string[];

export function currentHashes(): Readonly<Record<string, string>>;

export function writeLock(): void;

export function lockProblems(): readonly string[];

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

export function lintSnippet(filename: string, code: string): Promise<readonly LintHit[]>;

export function lintTemporarySource(filename: string, code: string): Promise<readonly LintHit[]>;

export function lintExisting(filename: string): Promise<readonly LintHit[]>;

export function lintProject(): Promise<readonly ProjectLintResult[]>;

export function fenceProblems(): Promise<readonly string[]>;
