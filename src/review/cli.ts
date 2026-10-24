import {
  PROVIDER_CREDENTIAL_ENV,
  AUTHOR_MODEL_ENV,
  AUTHOR_SESSION_ENV,
  REVIEW_BASE_URL_ENV,
  REVIEW_MODEL_ENV,
  REVIEW_PROVIDER_ENV,
} from "./env-names.js";

export type ParsedArgs =
  | { readonly _tag: "help" }
  | {
      readonly _tag: "review";
      readonly diffPath: string | null;
      readonly checklistDir: string;
    }
  | { readonly _tag: "invalid"; readonly details: string };

export const helpText = [
  "ironcage review [--diff <file>] [--checklist <dir>]",
  "",
  "Read a unified diff and review it against checklist YAML.",
  "The diff is read from stdin when --diff is omitted.",
  "A new reviewer session is created for every run and is not read from the environment.",
  "",
  `${PROVIDER_CREDENTIAL_ENV}          provider credential, environment only`,
  `${REVIEW_MODEL_ENV}     reviewer model, required`,
  `${AUTHOR_MODEL_ENV}     author model, optional; the reviewer model must differ`,
  `${AUTHOR_SESSION_ENV}   author session, optional; the new session must differ`,
  `${REVIEW_PROVIDER_ENV}  openai or anthropic (default openai)`,
  `${REVIEW_BASE_URL_ENV}  https base URL (default is the provider API)`,
  "",
  "The API key is never accepted as an argument and is never written to the report.",
  "Exit 0 is a pass, 1 is a failed review or provider error, 2 is local configuration.",
  "",
].join("\n");

const KEY_FLAGS = ["--api-key", "--key", "-k"];

const takeValue = (
  argv: readonly string[],
  index: number,
  flag: string,
): { readonly value: string } | { readonly details: string } => {
  const value = argv[index + 1];
  if (value === undefined || value.startsWith("--")) {
    return { details: `${flag} requires a value` };
  }
  return { value };
};

/** Parse argv after the node binary and script path. Values that are not flags are not echoed. */
export const parseArgs = (argv: readonly string[]): ParsedArgs => {
  if (argv.includes("--help") || argv.includes("-h")) {
    return { _tag: "help" };
  }
  const command = argv[0];
  if (command === undefined) {
    return {
      _tag: "invalid",
      details: "usage: ironcage review [--diff <file>] [--checklist <dir>]",
    };
  }
  if (command !== "review") {
    return { _tag: "invalid", details: "unknown command (value omitted)" };
  }
  let diffPath: string | null = null;
  let checklistDir = "checklist";
  let index = 1;
  while (index < argv.length) {
    const flag = argv[index];
    if (flag === undefined) {
      break;
    }
    if (KEY_FLAGS.includes(flag)) {
      return {
        _tag: "invalid",
        details: `${PROVIDER_CREDENTIAL_ENV} is read from the environment and cannot be passed as an argument`,
      };
    }
    if (flag === "--diff" || flag === "--checklist") {
      const taken = takeValue(argv, index, flag);
      if ("details" in taken) {
        return { _tag: "invalid", details: taken.details };
      }
      if (flag === "--diff") {
        diffPath = taken.value;
      } else {
        checklistDir = taken.value;
      }
      index += 2;
      continue;
    }
    return { _tag: "invalid", details: "unexpected argument (value omitted)" };
  }
  return { _tag: "review", diffPath, checklistDir };
};
