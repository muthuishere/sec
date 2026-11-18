# Kamal deploy

Kamal reads `.kamal/secrets`. Keep that file to **references only**, and let sec supply the values
as env vars for the one `kamal` process. Nothing is printed and nothing lands on disk.

```sh
# .kamal/secrets (commit it: it holds no values)
KAMAL_REGISTRY_PASSWORD=$KAMAL_REGISTRY_PASSWORD
DATABASE_URL=$DATABASE_URL
RAILS_MASTER_KEY=$RAILS_MASTER_KEY
```

```bash
sec run KAMAL_REGISTRY_PASSWORD,DATABASE_URL,RAILS_MASTER_KEY -- kamal deploy
sec run REGISTRY_PW=KAMAL_REGISTRY_PASSWORD,DB_PW=DATABASE_URL -- kamal deploy   # rename on the way in
sec run app@production:DATABASE_URL -- kamal deploy                                # a scoped name arrives as DATABASE_URL
```

An agent may run these: it sees names, never values.

## Kamal from CI or your own runner

Same `.kamal/secrets`. Supply the env vars from GitHub secrets ([github.md](github.md) A), or pull
from the hub with `SEC_HUB_KEY` and wrap the deploy in `sec run … -- kamal deploy` (github.md B).

## Wrong

- `$(sec get X --print)` inside `.kamal/secrets`: `--print` is owner-only, so an agent or CI deploy
  fails, and it puts the value through a shell substitution.
- `kamal secrets fetch` / `kamal secrets print`: prints values.
- A generated `.env` committed next to `config/deploy.yml`. Check with `sec seal FILE --check`.
