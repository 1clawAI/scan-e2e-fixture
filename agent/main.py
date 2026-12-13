#!/usr/bin/env python3
"""The example agent.

It holds one credential, its own agent key. Everything else it needs is
read from its 1Claw vault at the moment of use and kept only in memory.
"""
import json
import os
import sys
import urllib.error
import urllib.request

API = os.environ.get("ONECLAW_API_URL", "https://api.1claw.co").rstrip("/")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def call(method, path, token=None, body=None):
    headers = {"Content-Type": "application/json", "User-Agent": "scan-e2e-fixture"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(API + path, data=None if body is None else json.dumps(body).encode(),
                                 headers=headers, method=method)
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


def sign_in():
    status, body = call("POST", "/v1/auth/agent-token", body={
        "agent_id": os.environ["ONECLAW_AGENT_ID"], "api_key": os.environ["ONECLAW_AGENT_API_KEY"]})
    if status != 200:
        sys.exit(f"sign-in failed: {status}")
    return body["access_token"]


def read_secret(token, path):
    return call("GET", f"/v1/vaults/{os.environ['ONECLAW_VAULT_ID']}/secrets/{path}", token)


def check():
    """Prove the policy: the path the agent needs reads, another is refused,
    and (when a repository is linked to this agent in 1Claw Scan) the agent
    can list that repository's open findings."""
    spec = json.load(open(os.path.join(ROOT, "1claw", "agent.json")))
    token = sign_in()
    failed = 0

    def report(ok, text):
        nonlocal failed
        failed += 0 if ok else 1
        print(("  ok    " if ok else "  FAIL  ") + text)

    for s in spec["secrets"]:
        status, body = read_secret(token, s["path"])
        report(status == 200 and bool(body.get("value")), f"reads {s['path']} ({status}); value held in memory only")
    status, _ = read_secret(token, spec["denied_example"])
    report(status in (403, 404), f"is refused {spec['denied_example']} ({status})")
    status, body = call("GET", "/v1/scan/linked/repos", token)
    repos = body.get("repos", []) if status == 200 else []
    report(status == 200, f"asks which repositories are linked to it ({status}): {len(repos)}")
    for r in repos:
        print(f"        {r.get('full_name')}: {r.get('open_critical', 0)} critical, {r.get('open_high', 0)} high open")
    sys.exit(1 if failed else 0)


def main():
    if "--check" in sys.argv:
        return check()
    token = sign_in()
    status, body = read_secret(token, "upstream/api-key")
    if status != 200:
        sys.exit(f"could not read the upstream key: {status}")
    key = body["value"]
    # A real agent would call its upstream here with `key`. It is never
    # logged, written to disk or put in an environment variable.
    print(f"ready: upstream key loaded ({len(key)} characters)")


if __name__ == "__main__":
    main()
