// Fetches the binary at install time so the first `sec` run is instant.
// Never fails the install: if the download cannot happen now (offline,
// proxy), bin/sec.js tries again on first run and explains what to do.
"use strict";

const { ensure } = require("./binary");

ensure({ quiet: true })
  .then((bin) => {
    process.stderr.write(`sec: installed ${bin}\n  next: sec init   (the first sec run also installs the agent skill)\n`);
  })
  .catch((err) => {
    process.stderr.write(`sec: binary not fetched yet (${err.message}); it will be on first run\n`);
  });
