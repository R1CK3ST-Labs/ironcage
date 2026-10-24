import { Effect, Option, SchemaGetter, type Schema } from "effect";
import { JsonParseError } from "./errors.js";

type MutableJson = Schema.MutableJson;

/**
 * Parse JSON into Effect's JSON type.
 *
 * `JSON.parse` is typed as `any`, which the fence rejects. `SchemaGetter.parseJson`
 * returns `MutableJson`, and the failure text is a fixed string so a payload
 * cannot leak into the error.
 */
export const parseJsonValue = (text: string): Effect.Effect<MutableJson, JsonParseError> =>
  SchemaGetter.run(SchemaGetter.parseJson(), Option.some(text), {}).pipe(
    Effect.mapError(() => new JsonParseError({ details: "text was not valid JSON" })),
    Effect.flatMap((parsed) => {
      if (Option.isNone(parsed)) {
        return Effect.fail(new JsonParseError({ details: "text was not valid JSON" }));
      }
      return Effect.succeed(parsed.value);
    }),
  );
