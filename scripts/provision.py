#!/usr/bin/env python3
"""Create (or remove) the vault, agent and policy described in 1claw/agent.json.

Needs ONECLAW_TOKEN, a person's token. The agent's own credentials are
written to .agent.env with mode 600 and are never printed.
"""
import json
import os
import secrets
import sys
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
API = os.environ.get("ONECLAW_API_URL", "https://api.1claw.co").rstrip("/")
STATE = os.path.join(ROOT, ".provisioned.json")
ENV = os.path.join(ROOT, ".agent.env")


def call(method, path, token, body=None):
    req = urllib.request.Request(
        API + path,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json",
                 "User-Agent": "scan-e2e-fixture"},
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, {}


def must(status, body, what, ok=(200, 201, 204)):
    if status not in ok:
        sys.exit(f"{what} failed: {status} {str(body.get('detail', ''))[:200]}")
    return body


def destroy(token):
    if not os.path.exists(STATE):
        sys.exit("nothing to remove: .provisioned.json is not here")
    state = json.load(open(STATE))
    for what, path in (("agent", f"/v1/agents/{state['agent_id']}"), ("vault", f"/v1/vaults/{state['vault_id']}")):
        status, _ = call("DELETE", path, token)
        print(f"removed {what}: {status}")
    for f in (STATE, ENV):
        if os.path.exists(f):
            os.remove(f)


def main():
    token = os.environ.get("ONECLAW_TOKEN")
    if not token:
        sys.exit("set ONECLAW_TOKEN")
    if "--destroy" in sys.argv:
        return destroy(token)
    spec = json.load(open(os.path.join(ROOT, "1claw", "agent.json")))
    suffix = os.environ.get("FIXTURE_SUFFIX", "")

    vault = must(*call("POST", "/v1/vaults", token, {
        "name": spec["vault"]["name"] + suffix, "description": spec["vault"]["description"]}), "create vault")
    vault_id = vault["id"]
    for s in spec["secrets"]:
        # A stand-in value when none is supplied, so the flow can be tried
        # without a real upstream key.
        value = os.environ.get(s["from_env"]) or "example-" + secrets.token_hex(12)
        must(*call("PUT", f"/v1/vaults/{vault_id}/secrets/{s['path']}", token,
                   {"type": s["type"], "value": value}), f"store {s['path']}")
    # A secret the agent must NOT be able to read.
    must(*call("PUT", f"/v1/vaults/{vault_id}/secrets/{spec['denied_example']}", token,
               {"type": "api_key", "value": "example-" + secrets.token_hex(12)}), "store the denied example")

    created = must(*call("POST", "/v1/agents", token, {"name": spec["agent"]["name"] + suffix}), "create agent")
    agent_id, api_key = created["agent"]["id"], created["api_key"]
    for p in spec["policies"]:
        must(*call("POST", f"/v1/vaults/{vault_id}/policies", token, {
            "secret_path_pattern": p["secret_path_pattern"], "principal_type": "agent",
            "principal_id": agent_id, "permissions": p["permissions"]}), "create policy")

    json.dump({"vault_id": vault_id, "agent_id": agent_id}, open(STATE, "w"))
    fd = os.open(ENV, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(f"ONECLAW_AGENT_ID={agent_id}\nONECLAW_AGENT_API_KEY={api_key}\nONECLAW_VAULT_ID={vault_id}\n")
    print(f"vault {vault_id}\nagent {agent_id}\ncredentials written to .agent.env")


if __name__ == "__main__":
    main()
