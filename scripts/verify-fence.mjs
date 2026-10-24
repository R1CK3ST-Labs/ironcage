import { fenceProblems, lockProblems, writeLock } from "./fence-invariants.mjs";

const update = process.argv.includes("--update");
if (update) {
  writeLock();
}

const problems = [...lockProblems(), ...(await fenceProblems())];
if (problems.length > 0) {
  process.stderr.write(`${problems.join("\n")}\n`);
  process.exitCode = 1;
} else {
  process.stdout.write("fence lock ok\n");
}
