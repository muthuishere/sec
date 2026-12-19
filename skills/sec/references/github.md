# GitHub Actions

Two ways for a workflow to get secrets. Pick one per repo; never hand-type `gh secret set`.

## A. Push each secret into GitHub (simplest)

```bash
sec push DB_PW,API_KEY gh://owner/repo              # repo-level Actions secrets (via gh)
sec push DB_PW gh://owner/repo:production           # environment-level
sec push DB_PW gh://owner/repo --as DATABASE_PASSWORD
```

The workflow reads `${{ secrets.DB_PW }}` as usual. `sec where DB_PW` lists the GitHub copy, and
`sec rotate DB_PW` re-pushes it. A first push to a new repo is owner-only.

## B. Pull from the team hub at run time (one GitHub secret)

The repo holds one GitHub secret: `SEC_HUB_KEY`, the private key of a **read-only** hub user scoped
to that project and env. `sec run` / `sec exec` then pull `project@env` in memory: no `sec init`,
nothing on disk.

```bash
# owner, once:
ssh-keygen -t ed25519 -N '' -f ci -C ci
sec hub user add ci-billing ci.pub --role read --project billing --env production
# then store ci (the private half) as the repo secret SEC_HUB_KEY, and delete the local file
```

```yaml
env:
  SEC_HUB_KEY: ${{ secrets.SEC_HUB_KEY }}
  SEC_ENV: production
  SEC_PROJECT: billing        # only needed when the checkout has no .sec.toml
  SEC_READONLY: "1"
steps:
  - uses: actions/checkout@v4
  - run: curl -fsSL https://raw.githubusercontent.com/muthuishere/sec/main/install.sh | sh
  - run: sec run DB_PW=DATABASE_URL -- ./deploy.sh
```

## Wrong

- `SEC_IDENTITY` (the vault's private key) as a GitHub secret: every workflow, and every action it
  runs, can then open the whole vault. Use A or a scoped read key (B).
- A hub key with `--role write` or no `--project`/`--env` scope for CI.
- `echo`/`cat` of a secret in a step: `sec run` output is scrubbed, but GitHub logs are not yours to trust.
