# scan-e2e-fixture

A small example agent used to test 1Claw end to end. It is a test fixture,
not a product, and **some of it is wrong on purpose**.

What is here:

| Path | What it is |
|---|---|
| `1claw/agent.json` | The agent's setup as code: its vault, the secret paths it needs, and the policy that lets it read only those paths. No secret values. |
| `scripts/provision.py` | Creates that vault, agent and policy in a 1Claw organization from `1claw/agent.json`. |
| `agent/main.py` | The agent. It signs in with its own key, reads one secret at the moment it needs it, and never writes it anywhere. `--check` proves the policy: the allowed path reads, another path is refused. |
| `fixtures/` | **Deliberately vulnerable** files (an old dependency, an unsafe shell call). Nothing runs them. They exist so a code scanner has something to find. |
| `.github/workflows/ci.yml` | A workflow with common hardening gaps left in, for the same reason. It uses no secrets. |

## Try it

```sh
export ONECLAW_TOKEN=...        # a person's 1Claw token, for setup only
python3 scripts/provision.py    # writes the agent's credentials to .agent.env (git-ignored)
set -a; . ./.agent.env; set +a
python3 agent/main.py --check
```

`provision.py --destroy` removes what it created.

There are no credentials in this repository. The agent's key is created at
setup time and kept in `.agent.env`, which git ignores.
