"""sentinel-secure: audit verification / export / view / self-test and policy validation.

(The official `sentinel` command from the sandbox runs the tool server, the broker and the scoring harness;
this one is ours and deliberately has a different name.)
"""
import argparse
import json
import sys

from . import audit
from .policy import PolicyError, validate


def cmd_audit(a) -> int:
    if a.action == "test":
        ok, lines = audit.self_test()
        print("\n".join(lines))
        print("AUDIT SELF-TEST: " + ("PASS" if ok else "FAIL"))
        return 0 if ok else 1
    if not a.path:
        sys.exit("a log path is required")
    if a.action == "verify":
        ok, msg = audit.verify(a.path, require_mac=a.require_mac)
        print(("VERIFIED " if ok else "TAMPERING DETECTED: ") + msg)
        return 0 if ok else 1
    if a.action == "export":
        for event in audit.export_ndjson(a.path):
            print(json.dumps(event))
        return 0
    print(audit.view(a.path))
    return 0


def cmd_policy(a) -> int:
    import yaml
    try:
        validate(yaml.safe_load(open(a.path)))
    except (PolicyError, OSError, yaml.YAMLError) as e:
        print(f"INVALID: {e}")
        return 1
    print("OK: policy is valid against the active catalogue")
    return 0


def main(argv=None) -> None:
    p = argparse.ArgumentParser(prog="sentinel-secure", description="Sentinel Secure audit and policy tools")
    sub = p.add_subparsers(dest="cmd", required=True)
    au = sub.add_parser("audit", help="verify | export (ECS NDJSON for a SIEM) | view | test (tamper self-test)")
    au.add_argument("action", choices=["verify", "export", "view", "test"])
    au.add_argument("path", nargs="?")
    au.add_argument("--require-mac", action="store_true", help="fail if MACs are present but no key is available")
    au.set_defaults(fn=cmd_audit)
    po = sub.add_parser("policy", help="validate a policy file against the active catalogue")
    po.add_argument("action", choices=["validate"])
    po.add_argument("path")
    po.set_defaults(fn=cmd_policy)
    a = p.parse_args(argv)
    sys.exit(a.fn(a))


if __name__ == "__main__":
    main()
