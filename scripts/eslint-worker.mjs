import readline from "node:readline";
import {
  calculateFileConfig,
  lintExisting,
  lintProject,
  lintSnippet,
  lintTemporarySource,
} from "./fence-invariants.mjs";

const dispatch = async (op, args) => {
  if (op === "calculateFileConfig") return calculateFileConfig(args[0]);
  if (op === "lintSnippet") return lintSnippet(args[0], args[1]);
  if (op === "lintTemporarySource") return lintTemporarySource(args[0], args[1]);
  if (op === "lintExisting") return lintExisting(args[0]);
  if (op === "lintProject") return lintProject();
  throw new Error(`Unknown eslint-worker op: ${String(op)}`);
};

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  if (line.length === 0) return;
  let req;
  try {
    req = JSON.parse(line);
  } catch {
    return;
  }
  const { id, op, args } = req;
  void dispatch(op, Array.isArray(args) ? args : [])
    .then((value) => {
      process.stdout.write(`${JSON.stringify({ id, ok: true, value })}\n`);
    })
    .catch((err) => {
      process.stdout.write(
        `${JSON.stringify({ id, ok: false, error: String(err?.message ?? err) })}\n`,
      );
    });
});
rl.on("close", () => {
  process.exit(0);
});
