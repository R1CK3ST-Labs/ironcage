import type { Layer } from "effect";
import type { SecretExec } from "../src/capabilities/secret-exec.js";
import type { ReviewProvider } from "../src/review/provider.js";

export interface ReviewCliContext {
  readonly packageRoot: string;
  readonly mode: "auto" | "env" | "keychain" | "helper";
  readonly platform: string;
  readonly helperPath: string;
  readonly providerEnvSecret: string;
  readonly systemRoot?: string;
  readonly windir?: string;
  readonly secretExecLayer?: Layer.Layer<SecretExec>;
  readonly reviewProvider: string;
  readonly reviewBaseUrl: string;
  readonly reviewerModel: string;
  readonly prBody: string;
  readonly envAuthorModel: string;
  readonly envAuthorSession: string;
  readonly isStdinTty: boolean;
  readonly diffText?: string;
  readonly writeOut: (text: string) => void;
  readonly writeErr: (text: string) => void;
  readonly buildGateContext?: (mode: "auto" | "env" | "keychain" | "helper") => unknown;
  readonly reviewLayer?: Layer.Layer<ReviewProvider>;
}

export interface ReviewCommandParsed {
  readonly diffPath: string | null;
  readonly checklistDir: string;
  readonly authorManifestPath: string | null;
  readonly prMetadataPath: string | null;
  readonly fastGate: boolean;
}

export function runReviewCommand(
  parsed: ReviewCommandParsed,
  ctx: ReviewCliContext,
): Promise<number>;
