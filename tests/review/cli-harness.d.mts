export interface CliResult {
  readonly status: number;
  readonly stdout: string;
  readonly stderr: string;
}

export interface CliOptions {
  readonly cwd?: string;
  readonly env?: Readonly<Record<string, string>>;
}

export function withTempDir<T>(fn: (dir: string) => T): T;

export function withTempDirAsync<T>(fn: (dir: string) => Promise<T>): Promise<T>;

export function runIroncage(args: readonly string[], options?: CliOptions): CliResult;

export function readRepoText(relPath: string): string;

export function readText(filePath: string): string;

export function writeText(filePath: string, content: string): void;

export function fileExists(filePath: string): boolean;

export function listChecklistYaml(targetRoot?: string): readonly string[];
