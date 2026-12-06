import { AUTHOR_MANIFEST_FILENAME } from "./author-manifest.js";
import {
  AUTHOR_MODEL_ENV,
  AUTHOR_SESSION_ENV,
  CREDENTIAL_HELPER_ENV,
  DECISION_BASE_URL_ENV,
  DECISION_CREDENTIAL_ENV,
  KEY_SOURCE_ENV,
  PR_BODY_ENV,
  PROVIDER_CREDENTIAL_ENV,
  REVIEW_BASE_URL_ENV,
  REVIEW_MODEL_ENV,
  REVIEW_PROVIDER_ENV,
} from "./env-names.js";
import { isSourceMode, type SourceMode } from "./key-sources.js";

export type ParsedArgs =
  | { readonly _tag: "help" }
  | {
      readonly _tag: "review";
      readonly diffPath: string | null;
      readonly checklistDir: string;
      readonly authorManifestPath: string | null;
      readonly prMetadataPath: string | null;
      readonly keySource: SourceMode | null;
      readonly fastGate: boolean;
    }
  | {
      readonly _tag: "gate";
      readonly policyPath: string;
      readonly inputPath: string | null;
      readonly keySource: SourceMode | null;
    }
  | {
      readonly _tag: "doctor";
      readonly authorManifestPath: string | null;
      readonly prMetadataPath: string | null;
      readonly keySource: SourceMode | null;
      readonly offline: boolean;
    }
  | {
      readonly _tag: "author";
      readonly model: string;
      readonly sessionId: string;
      readonly outPath: string;
    }
  | {
      readonly _tag: "init";
      readonly dir: string;
      readonly force: boolean;
    }
  | { readonly _tag: "invalid"; readonly details: string };

export const helpText = [
  "ironcage review [--diff <file>] [--checklist <dir>] [--fast-gate]",
  "ironcage gate --policy <file> [--input <file>] [--key-source auto|env|keychain|helper]",
  "ironcage doctor [--offline] [--key-source auto|env|keychain|helper]",
  "ironcage author --model <name> --session <id> [--out <file>]",
  "ironcage init [--dir <target>] [--force]",
  "",
  "review    Read a unified diff and review it against checklist YAML.",
  "          The diff is read from stdin when --diff is omitted.",
  "          Pass --fast-gate to screen with Gemini Decision 1 before generative review.",
  "gate      Run a fail-closed Gemini Decision 1 policy gate over text input.",
  "          Input is read from stdin when --input is omitted.",
  "doctor    Check credential presence, format, and provider reachability.",
  "          Prints set or missing. The credential value is never printed.",
  "author    Write an author manifest so review independence has a record.",
  "init      Copy checklist/, AGENTS.md, and agent pointer files into a target directory.",
  "",
  "A new reviewer session is created for every review and is not read from the environment.",
  "Author identity is read from ironcage.author.json, then pull-request metadata, then the environment.",
  "",
  `${PROVIDER_CREDENTIAL_ENV}           provider credential`,
  `${DECISION_CREDENTIAL_ENV}  dedicated Gemini Decision 1 credential (falls back to ${PROVIDER_CREDENTIAL_ENV} when provider=gemini)`,
  `${DECISION_BASE_URL_ENV}  https base URL for Gemini Decision 1`,
  `${KEY_SOURCE_ENV}        auto (default), env, keychain, or helper`,
  `${CREDENTIAL_HELPER_ENV}   credential helper executable`,
  `${REVIEW_MODEL_ENV}      reviewer model, required for review`,
  `${AUTHOR_MODEL_ENV}      author model fallback when no manifest or PR metadata is present`,
  `${AUTHOR_SESSION_ENV}    author session fallback`,
  `${PR_BODY_ENV}        pull-request body, used when --pr-metadata is omitted`,
  `${REVIEW_PROVIDER_ENV}   openai, anthropic, or gemini (default openai)`,
  `${REVIEW_BASE_URL_ENV}   https base URL (default is the provider API)`,
  "",
  "The API key is never accepted as an argument and is never written to a report.",
  "review exit 0 is a pass, 1 is a failed review or provider error, 2 is local configuration.",
  "gate exit 0 is allow, 1 is deny, 2 is local configuration, 3 is escalate.",
  "doctor exit 0 means the credential is present and well formed and the provider answered.",
  "doctor exit 2 means the credential is missing or invalid, or the provider did not answer.",
  "init skips existing files by default; pass --force to overwrite existing files.",
  "",
].join("\n");

const KEY_FLAGS = ["--api-key", "--key", "-k"];

type CliCommand = "review" | "gate" | "doctor" | "author" | "init";

interface FlagState {
  diffPath: string | null;
  checklistDir: string;
  authorManifestPath: string | null;
  prMetadataPath: string | null;
  keySource: SourceMode | null;
  offline: boolean;
  fastGate: boolean;
  policyPath: string | null;
  inputPath: string | null;
  model: string | null;
  sessionId: string | null;
  outPath: string | null;
  dir: string;
  force: boolean;
}

const emptyState = (): FlagState => ({
  diffPath: null,
  checklistDir: "checklist",
  authorManifestPath: null,
  prMetadataPath: null,
  keySource: null,
  offline: false,
  fastGate: false,
  policyPath: null,
  inputPath: null,
  model: null,
  sessionId: null,
  outPath: null,
  dir: ".",
  force: false,
});

const takeValue = (
  argv: readonly string[],
  index: number,
  flag: string,
): { readonly value: string } | { readonly details: string } => {
  const value = index + 1 < 0 ? undefined : argv.at(index + 1);
  if (value === undefined || value.startsWith("--")) {
    return { details: `${flag} requires a value` };
  }
  return { value };
};

const flagsFor = (command: CliCommand): ReadonlySet<string> => {
  if (command === "review") {
    return new Set([
      "--diff",
      "--checklist",
      "--author-manifest",
      "--pr-metadata",
      "--key-source",
      "--fast-gate",
    ]);
  }
  if (command === "gate") {
    return new Set(["--policy", "--input", "--key-source"]);
  }
  if (command === "doctor") {
    return new Set(["--offline", "--author-manifest", "--pr-metadata", "--key-source"]);
  }
  if (command === "init") {
    return new Set(["--dir", "--force"]);
  }
  return new Set(["--model", "--session", "--out"]);
};

const applyFlag = (
  state: FlagState,
  argv: readonly string[],
  index: number,
  flag: string,
): { readonly next: number } | { readonly details: string } => {
  if (flag === "--offline") {
    state.offline = true;
    return { next: index + 1 };
  }
  if (flag === "--force") {
    state.force = true;
    return { next: index + 1 };
  }
  if (flag === "--fast-gate") {
    state.fastGate = true;
    return { next: index + 1 };
  }
  const taken = takeValue(argv, index, flag);
  if ("details" in taken) {
    return taken;
  }
  if (flag === "--diff") {
    state.diffPath = taken.value;
  } else if (flag === "--checklist") {
    state.checklistDir = taken.value;
  } else if (flag === "--author-manifest") {
    state.authorManifestPath = taken.value;
  } else if (flag === "--pr-metadata") {
    state.prMetadataPath = taken.value;
  } else if (flag === "--policy") {
    state.policyPath = taken.value;
  } else if (flag === "--input") {
    state.inputPath = taken.value;
  } else if (flag === "--out") {
    state.outPath = taken.value;
  } else if (flag === "--model") {
    state.model = taken.value;
  } else if (flag === "--session") {
    state.sessionId = taken.value;
  } else if (flag === "--dir") {
    if (taken.value.trim().length === 0) {
      return { details: "--dir requires a non-empty value" };
    }
    state.dir = taken.value;
  } else if (flag === "--key-source") {
    if (!isSourceMode(taken.value)) {
      return { details: "key source must be auto, env, keychain, or helper" };
    }
    state.keySource = taken.value;
  } else {
    return { details: "unexpected argument (value omitted)" };
  }
  return { next: index + 2 };
};

const buildParsedArgs = (command: CliCommand, state: FlagState): ParsedArgs => {
  if (command === "review") {
    return {
      _tag: "review",
      diffPath: state.diffPath,
      checklistDir: state.checklistDir,
      authorManifestPath: state.authorManifestPath,
      prMetadataPath: state.prMetadataPath,
      keySource: state.keySource,
      fastGate: state.fastGate,
    };
  }
  if (command === "gate") {
    if (state.policyPath === null) {
      return { _tag: "invalid", details: "gate requires --policy <file>" };
    }
    return {
      _tag: "gate",
      policyPath: state.policyPath,
      inputPath: state.inputPath,
      keySource: state.keySource,
    };
  }
  if (command === "doctor") {
    return {
      _tag: "doctor",
      authorManifestPath: state.authorManifestPath,
      prMetadataPath: state.prMetadataPath,
      keySource: state.keySource,
      offline: state.offline,
    };
  }
  if (command === "init") {
    return { _tag: "init", dir: state.dir, force: state.force };
  }
  if (state.model === null || state.sessionId === null) {
    return { _tag: "invalid", details: "author requires --model and --session" };
  }
  return {
    _tag: "author",
    model: state.model,
    sessionId: state.sessionId,
    outPath: state.outPath ?? AUTHOR_MANIFEST_FILENAME,
  };
};

/** Parse argv after the node binary and script path. Values that are not flags are not echoed. */
export const parseArgs = (argv: readonly string[]): ParsedArgs => {
  if (argv.includes("--help") || argv.includes("-h")) {
    return { _tag: "help" };
  }
  if (argv.length === 0) {
    return {
      _tag: "invalid",
      details: "usage: ironcage review | gate | doctor | author | init",
    };
  }
  const command = argv[0];
  if (
    command !== "review" &&
    command !== "gate" &&
    command !== "doctor" &&
    command !== "author" &&
    command !== "init"
  ) {
    return { _tag: "invalid", details: "unknown command (value omitted)" };
  }
  const allowed = flagsFor(command);
  const state = emptyState();
  let index = 1;
  while (index < argv.length) {
    const flag = index < 0 ? undefined : argv.at(index);
    if (flag === undefined) {
      break;
    }
    if (KEY_FLAGS.includes(flag)) {
      const envName = command === "gate" ? DECISION_CREDENTIAL_ENV : PROVIDER_CREDENTIAL_ENV;
      return {
        _tag: "invalid",
        details: `${envName} is read from a credential source and cannot be passed as an argument`,
      };
    }
    if (!flag.startsWith("--") || !allowed.has(flag)) {
      return { _tag: "invalid", details: "unexpected argument (value omitted)" };
    }
    const applied = applyFlag(state, argv, index, flag);
    if ("details" in applied) {
      return { _tag: "invalid", details: applied.details };
    }
    index = applied.next;
  }
  return buildParsedArgs(command, state);
};
