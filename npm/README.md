# @muthuishere/sec

**sec** is one vault for you, your team and your coding agents. Agents use a secret by writing
`{{NAME}}`; sec fills it into the child process and scrubs the value out of the output, so the
value never enters the agent's context.

```bash
npm i -g @muthuishere/sec        # or run once: npx @muthuishere/sec --version
sec init                         # the vault, key in the OS keyring (servers/CI: --backend file)
sec import .env                  # bring a repo's .env in
sec run -- npm start             # run the app with every secret of this project, nothing on disk
```

macOS, Linux and Windows, on x64 and arm64. Node 18 or later.

## How this package works

It carries no binaries. It carries the SHA-256 of each release binary, published with npm
provenance from the release workflow. On install (or on the first `sec` run, when install
scripts are blocked, as npm 12 and pnpm do by default) it downloads the binary for your
platform from the GitHub release of the same version and refuses it unless the hash matches.

The binary lives inside the package folder, or in `~/.cache/sec/npm/<version>/`
(`%LOCALAPPDATA%\sec\npm\<version>\` on Windows) when that folder is read-only. Behind a proxy on
Node 24+, set `NODE_USE_ENV_PROXY=1` with `HTTPS_PROXY`.

Without Node:

```bash
curl -fsSL https://raw.githubusercontent.com/muthuishere/sec/main/install.sh | sh     # macOS, Linux
```

```bat
curl.exe -fsSL https://raw.githubusercontent.com/muthuishere/sec/main/install.cmd -o "%TEMP%\sec-install.cmd" && "%TEMP%\sec-install.cmd"
```

Docs: <https://muthuishere.github.io/sec/> · Setup guides: <https://muthuishere.github.io/sec/setup.html> ·
Source: <https://github.com/muthuishere/sec>
