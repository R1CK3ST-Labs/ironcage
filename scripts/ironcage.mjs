#!/usr/bin/env node

import { isReexecChildRunning } from "./bootstrap-codegen.mjs";
import "./bootstrap-harden.mjs";

if (!isReexecChildRunning) {
  await import("./ironcage-cli-main.mjs");
}
