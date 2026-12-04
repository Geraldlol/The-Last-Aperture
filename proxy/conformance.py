"""Runs the shared scope-kernel fixtures against the Python implementation.

Emits one JSON object so the Node conformance test can compare decisions without
parsing prose. Exit 0 when every case matches, 1 otherwise.
"""

from __future__ import annotations

import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from bounty_helpers import compose_user_agent  # noqa: E402
from bounty_scope_kernel import decide_scope  # noqa: E402

FIXTURE_DIR = pathlib.Path(__file__).resolve().parent.parent / "fixtures" / "bounty"
FIXTURES = FIXTURE_DIR / "scope-kernel-cases.json"
USER_AGENT_FIXTURES = FIXTURE_DIR / "user-agent-cases.json"

ADVERSARIAL_PATH_SCOPE = {
    "scope_rules": {
        "allow": [
            {
                "rule_id": "allow-api",
                "host_kind": "exact",
                "host": "api.example.com",
                "path_prefix": "/api",
            }
        ],
        "deny": [
            {
                "rule_id": "deny-api-admin",
                "host_kind": "exact",
                "host": "api.example.com",
                "path_prefix": "/api/admin",
            }
        ],
    }
}

ADVERSARIAL_EXTRA_CASES = [
    {
        "case_id": "ipv4-mapped-loopback-dotted-denied",
        "candidate": "http://[::ffff:127.0.0.1]/",
        "expect": "DENY",
        "expect_reason": "private-target-not-sealed",
    },
    {
        "case_id": "ipv4-mapped-loopback-hex-denied",
        "candidate": "http://[::ffff:7f00:1]/",
        "expect": "DENY",
        "expect_reason": "private-target-not-sealed",
    },
    {
        "case_id": "ipv4-mapped-metadata-dotted-denied",
        "candidate": "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "expect": "DENY",
        "expect_reason": "private-target-not-sealed",
    },
    {
        "case_id": "ipv4-mapped-metadata-hex-denied",
        "candidate": "http://[::ffff:a9fe:a9fe]/latest/meta-data/",
        "expect": "DENY",
        "expect_reason": "private-target-not-sealed",
    },
    {
        "case_id": "ipv4-mapped-rfc1918-10-denied",
        "candidate": "http://[::ffff:10.0.0.1]/",
        "expect": "DENY",
        "expect_reason": "private-target-not-sealed",
    },
    {
        "case_id": "ipv4-mapped-rfc1918-192-denied",
        "candidate": "http://[::ffff:192.168.1.1]/",
        "expect": "DENY",
        "expect_reason": "private-target-not-sealed",
    },
    {
        "case_id": "ipv4-mapped-rfc1918-172-denied",
        "candidate": "http://[::ffff:172.16.0.1]/",
        "expect": "DENY",
        "expect_reason": "private-target-not-sealed",
    },
    {
        "case_id": "ipv4-mapped-cgnat-100-64-denied",
        "candidate": "http://[::ffff:100.64.0.1]/",
        "expect": "DENY",
        "expect_reason": "private-target-not-sealed",
    },
    {
        "case_id": "nat64-private-loopback-denied",
        "candidate": "http://[64:ff9b::127.0.0.1]/",
        "expect": "DENY",
        "expect_reason": "private-target-not-sealed",
    },
    {
        "case_id": "nat64-private-metadata-denied",
        "candidate": "http://[64:ff9b::169.254.169.254]/",
        "expect": "DENY",
        "expect_reason": "private-target-not-sealed",
    },
    {
        "case_id": "nat64-private-rfc1918-denied",
        "candidate": "http://[64:ff9b::10.0.0.1]/",
        "expect": "DENY",
        "expect_reason": "private-target-not-sealed",
    },
    {
        "case_id": "percent-encoded-slash-traversal-escape-denied",
        "candidate": "https://api.example.com/api/v1%2f..%2f..%2fadmin",
        "scope": ADVERSARIAL_PATH_SCOPE,
        "expect": "DENY",
        "expect_reason": "candidate-unlisted",
    },
    {
        "case_id": "percent-encoded-uppercase-slash-traversal-escape-denied",
        "candidate": "https://api.example.com/api/v1%2F..%2F..%2Fadmin",
        "scope": ADVERSARIAL_PATH_SCOPE,
        "expect": "DENY",
        "expect_reason": "candidate-unlisted",
    },
    {
        "case_id": "percent-encoded-dot-and-slash-traversal-escape-denied",
        "candidate": "https://api.example.com/api/v1%2f%2e%2e%2f%2e%2e%2fadmin",
        "scope": ADVERSARIAL_PATH_SCOPE,
        "expect": "DENY",
        "expect_reason": "candidate-unlisted",
    },
    {
        "case_id": "percent-encoded-slash-segment-split-deny-preserved",
        "candidate": "https://api.example.com/api/admin%2fsecret/../users",
        "scope": ADVERSARIAL_PATH_SCOPE,
        "expect": "DENY",
        "expect_reason": "explicit-deny-rule",
    },
]


def user_agent_suite() -> dict:
    """The identifying marker is the second boundary both languages implement.

    Reported under its own key so the scope-kernel contract this file already
    emits stays byte-compatible for the Node test that reads it.
    """
    suite = json.loads(USER_AGENT_FIXTURES.read_text(encoding="utf-8"))
    results = []
    mismatches = []
    for case in suite["cases"]:
        actual = compose_user_agent(case["captured"], case["marker"])
        entry = {
            "case_id": case["case_id"],
            "composed": actual,
            "expected": case["expect"],
            "matches": actual == case["expect"],
        }
        results.append(entry)
        if not entry["matches"]:
            mismatches.append(entry)
    return {
        "total": len(results),
        "matched": len(results) - len(mismatches),
        "mismatches": mismatches,
        "results": results,
    }


def main() -> int:
    suite = json.loads(FIXTURES.read_text(encoding="utf-8"))
    scope = suite["scope"]
    results = []
    mismatches = []
    for case in [*suite["cases"], *ADVERSARIAL_EXTRA_CASES]:
        case_scope = case.get("scope", scope)
        actual = decide_scope(case_scope, case["candidate"])
        entry = {
            "case_id": case["case_id"],
            "candidate": case["candidate"],
            "decision": actual["decision"],
            "reason": actual["reason"],
            "expected_decision": case["expect"],
            "expected_reason": case["expect_reason"],
        }
        entry["matches"] = (
            actual["decision"] == case["expect"] and actual["reason"] == case["expect_reason"]
        )
        results.append(entry)
        if not entry["matches"]:
            mismatches.append(entry)

    user_agent = user_agent_suite()

    print(
        json.dumps(
            {
                "implementation": "python",
                "total": len(results),
                "matched": len(results) - len(mismatches),
                "mismatches": mismatches,
                "results": results,
                "user_agent": user_agent,
            }
        )
    )
    return 0 if not mismatches and not user_agent["mismatches"] else 1


if __name__ == "__main__":
    sys.exit(main())
