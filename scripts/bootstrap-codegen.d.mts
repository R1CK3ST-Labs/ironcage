export const CODEGEN_FLAG: string;
export const REEXEC_GUARD_ENV: string;
export const isReexecChildRunning: boolean;

export function isAllowedCliEntryArgv1(argv1: unknown): boolean;
export function isNegatedCodegenFlag(flag: unknown): boolean;
export function stripCodegenFlags(execArgv: readonly string[]): string[];
export function hasNegatedCodegenInNodeOptions(nodeOptions: unknown): boolean;
export function isEvalBlockedByBehavior(): boolean;

export function runCodegenBootstrap(deps?: {
  readonly proc?: unknown;
  readonly spawnFn?: unknown;
  readonly execPath?: string;
  readonly stdio?: unknown;
  readonly verifyEvalBlocked?: () => boolean;
  readonly allowNonEntry?: boolean;
}): { readonly reexeced: boolean; readonly child: unknown };
