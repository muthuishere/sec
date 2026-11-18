# SSH servers (and containers or pods behind them)

| task | command |
|---|---|
| copy secrets into the server's own sec vault | `sec sync A,B ssh://deploy@web` |
| …into a container or pod on that server | `sec sync A,B ssh://web+docker://api` · `ssh://web+k8s://ns/pod` · via a bastion `ssh://bastion+ssh://db` |
| check first (names + remote key fingerprint, sends nothing) | `sec sync A,B ssh://web --dry` |
| pull back from the server | `sec sync A,B --from ssh://web` |
| a program there reads a file, `.env` or folder | `sec push NAME ssh://web/etc/app/.env` · `sec push TLS ssh://web/etc/app/certs` |
| is sec there, which version | `sec remote status ssh://web` |
| install / upgrade sec there (owner) | `sec remote install ssh://web --dry` then without `--dry` · `sec remote upgrade ssh://web` |
| save the host under a short name | `sec target add web ssh://deploy@web` then `sec sync A,B web` |

## Trust

- First contact, `--install` and `--repin` are owner-only: they decide which machine is trusted.
  An agent may sync to a target whose key is already pinned.
- **REMOTE KEY CHANGED**: stop and tell the owner. Never `--repin` yourself.
- sec on the server goes into `~/.local/bin`, never as root. In an SSH session sec uses the file
  identity, so nothing prompts.
- The server runs commands with `sec run NAME -- app` / `sec exec`, never `sec get --print`.
