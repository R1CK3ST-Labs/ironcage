import { Data } from "effect";

export class DecisionConfigError extends Data.TaggedError("DecisionConfigError")<{
  readonly details: string;
}> {}

export class DecisionProviderError extends Data.TaggedError("DecisionProviderError")<{
  readonly details: string;
}> {}

export class DecisionSchemaError extends Data.TaggedError("DecisionSchemaError")<{
  readonly details: string;
}> {}

export type DecisionError =
  | DecisionConfigError
  | DecisionProviderError
  | DecisionSchemaError;
