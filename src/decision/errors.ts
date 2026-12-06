import { Data } from "effect";
import { freezeErrorClass } from "../shared/type-guards.js";

export class DecisionConfigError extends Data.TaggedError("DecisionConfigError")<{
  readonly details: string;
}> {}
freezeErrorClass(DecisionConfigError);

export class DecisionProviderError extends Data.TaggedError("DecisionProviderError")<{
  readonly details: string;
}> {}
freezeErrorClass(DecisionProviderError);

export class DecisionSchemaError extends Data.TaggedError("DecisionSchemaError")<{
  readonly details: string;
}> {}
freezeErrorClass(DecisionSchemaError);

export type DecisionError =
  | DecisionConfigError
  | DecisionProviderError
  | DecisionSchemaError;
