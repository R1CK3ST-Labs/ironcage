#!/usr/bin/env node

import { isAllowedCliEntryArgv1, isReexecChildRunning } from "./bootstrap-codegen.mjs";

if (!isReexecChildRunning) {
  if (!isAllowedCliEntryArgv1(process.argv[1])) {
    process.stderr.write("ironcage: must be run as the CLI entrypoint\n");
    process.exitCode = 1;
  } else {
    await import("./bootstrap-harden.mjs");
    await import("./ironcage-cli-main.mjs");
  }
}
