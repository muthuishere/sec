// Finds, downloads and verifies the native sec binary for this platform.
// The npm package carries no binaries: it carries the SHA-256 of each
// release binary (checksums.json, written by the release workflow and
// covered by npm provenance). The binary comes from the GitHub release of the
// same version and is refused unless its hash matches.
"use strict";

const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");

const pkg = require("../package.json");
const REPO = "muthuishere/sec";

const OS = { darwin: "darwin", linux: "linux", win32: "windows" };
const ARCH = { x64: "amd64", arm64: "arm64" };

function assetName() {
  const o = OS[process.platform];
  const a = ARCH[process.arch];
  if (!o || !a) {
    throw new Error(
      `no sec build for ${process.platform}-${process.arch} (macOS, Linux, Windows on x64 or arm64). ` +
        `Build from source: go install github.com/${REPO}/cmd/sec@latest`,
    );
  }
  return `sec_${o}_${a}${o === "windows" ? ".exe" : ""}`;
}

function checksums() {
  try {
    return require("../checksums.json");
  } catch {
    throw new Error("checksums.json is missing from this package; reinstall @muthuishere/sec");
  }
}

// Candidate places for the binary: inside the package (normal), else a
// per-user cache when the package folder is read-only (a root-owned global).
function locations(name) {
  const inPkg = path.join(__dirname, "..", "native", name);
  const base =
    process.platform === "win32"
      ? process.env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local")
      : process.env.XDG_CACHE_HOME || path.join(os.homedir(), ".cache");
  const cache = path.join(base, "sec", "npm", pkg.version, name);
  return [inPkg, cache];
}

function sha256(file) {
  return crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");
}

function verified(file, want) {
  try {
    return fs.statSync(file).isFile() && sha256(file) === want;
  } catch {
    return false;
  }
}

async function download(url) {
  if (typeof fetch !== "function") {
    throw new Error("Node 18 or later is needed to download sec");
  }
  const res = await fetch(url, { redirect: "follow" });
  if (!res.ok) {
    throw new Error(`download failed: ${res.status} ${res.statusText} (${url})`);
  }
  return Buffer.from(await res.arrayBuffer());
}

function writeAtomic(dest, data) {
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  const tmp = `${dest}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, data, { mode: 0o755 });
  fs.chmodSync(tmp, 0o755);
  fs.renameSync(tmp, dest);
}

// ensure returns the path of a verified binary, downloading it if needed.
async function ensure({ quiet } = {}) {
  const name = assetName();
  const want = checksums()[name];
  if (!want) {
    throw new Error(`checksums.json has no entry for ${name}`);
  }
  const places = locations(name);
  for (const p of places) {
    if (verified(p, want)) return p;
  }
  const url = `https://github.com/${REPO}/releases/download/v${pkg.version}/${name}`;
  if (!quiet) process.stderr.write(`sec: downloading ${name} v${pkg.version}…\n`);
  const data = await download(url);
  const got = crypto.createHash("sha256").update(data).digest("hex");
  if (got !== want) {
    throw new Error(`${name} from ${url} does not match its published SHA-256; refusing to run it`);
  }
  let lastErr;
  for (const p of places) {
    try {
      writeAtomic(p, data);
      return p;
    } catch (err) {
      lastErr = err;
    }
  }
  throw new Error(`could not save sec: ${lastErr && lastErr.message}`);
}

function manualHelp() {
  return (
    "Install it without npm instead:\n" +
    `  macOS/Linux:  curl -fsSL https://raw.githubusercontent.com/${REPO}/main/install.sh | sh\n` +
    `  Windows:      curl.exe -fsSL https://raw.githubusercontent.com/${REPO}/main/install.cmd -o "%TEMP%\\sec-install.cmd" && "%TEMP%\\sec-install.cmd"\n` +
    "Behind a proxy on Node 24+: set NODE_USE_ENV_PROXY=1 with HTTPS_PROXY."
  );
}

module.exports = { ensure, assetName, manualHelp };
