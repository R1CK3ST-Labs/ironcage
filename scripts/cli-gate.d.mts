import type { Layer } from "effect";
import type { SecretExec } from "../src/capabilities/secret-exec.js";
import type { DecisionProvider, GateDecision } from "../src/decision/index.js";
import type { ChecklistFile } from "../src/review/checklist.js";
import type { SourceMode } from "../src/review/key-sources.js";

export interface GateCliContext {
  readonly mode: SourceMode;
  readonly platform: string;
  readonly helperPath: string;
  readonly decisionEnvSecret: string;
  readonly providerEnvSecret: string;
  readonly reviewProvider: string;
  readonly decisionBaseUrl: string;
  readonly systemRoot?: string | undefined;
  readonly windir?: string | undefined;
  readonly secretExecLayer: Layer.Layer<SecretExec>;
  readonly isStdinTty: boolean;
  readonly stdinStream?: AsyncIterable<Uint8Array | string>;
  readonly writeOut: (text: string) => void;
  readonly writeErr: (text: string) => void;
  readonly providerLayer?: Layer.Layer<DecisionProvider>;
}

export interface GateCommandArgs {
  readonly policyPath: string;
  readonly inputPath: string | null;
}

export function runGateCommand(parsed: GateCommandArgs, ctx: GateCliContext): Promise<number>;

export function runFastGatePreflight(
  diffText: string,
  checklistFiles: readonly ChecklistFile[],
  sessionId: string,
  ctx: GateCliContext,
): Promise<
  | { readonly ok: false; readonly details: string }
  | { readonly ok: true; readonly decision: GateDecision; readonly redact: (text: string) => string }
>;
