#!/usr/bin/env node
/**
 * CLI bridge: forwards every argument, unchanged and without a shell, to the
 * Python `capauth` CLI (pip install capauth).
 * Usage: capauth-js --help
 */

const { spawnSync } = require("child_process");

const r = spawnSync("capauth", process.argv.slice(2), { stdio: "inherit" });
if (r.error) {
  if (r.error.code === "ENOENT") {
    console.error("capauth not found on PATH. Install the Python package: pip install capauth");
    process.exit(127);
  }
  throw r.error;
}
process.exit(r.status === null ? 1 : r.status);
