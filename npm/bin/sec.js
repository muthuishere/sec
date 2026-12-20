#!/usr/bin/env node
// Launcher for @muthuishere/sec: runs the native sec binary for this
// platform (fetched and SHA-256-checked on install, or on first run when
// install scripts were skipped) and passes its exit code through.
"use strict";

const { spawn } = require("child_process");
const { ensure, manualHelp } = require("../lib/binary");

ensure()
  .then((bin) => {
    const child = spawn(bin, process.argv.slice(2), { stdio: "inherit" });
    // Like sec itself: at a terminal Ctrl-C reaches the child already, so only
    // swallow it; without one, and for SIGTERM/SIGHUP, pass the signal on.
    const interactive = process.stdin.isTTY;
    process.on("SIGINT", () => {
      if (!interactive) child.kill("SIGINT");
    });
    for (const sig of ["SIGTERM", "SIGHUP"]) {
      process.on(sig, () => child.kill(sig));
    }
    child.on("error", (err) => {
      process.stderr.write(`sec: could not start ${bin}: ${err.message}\n`);
      process.exit(1);
    });
    child.on("exit", (code, signal) => {
      if (signal) {
        process.removeAllListeners(signal);
        process.kill(process.pid, signal);
        return;
      }
      process.exit(code === null ? 1 : code);
    });
  })
  .catch((err) => {
    process.stderr.write(`sec: ${err.message}\n${manualHelp()}\n`);
    process.exit(1);
  });
