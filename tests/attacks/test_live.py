"""Every payload, sent through a running proxy in block mode.

Skipped unless CHOKIDAAR_LIVE_URL is set. See README.md in this folder."""
import os

import pytest
from live import is_block, send
from test_rule_payloads import _cases

PROXY = os.environ.get("CHOKIDAAR_LIVE_URL", "").strip()
# The protected app itself, to check that a normal request gets the same status.
UPSTREAM = os.environ.get("CHOKIDAAR_LIVE_UPSTREAM", "").strip()
# What the proxy answers when it, not the app, failed the request.
PROXY_FAILURES = {429: "rate limited: run the proxy with RATE_LIMIT_PER_MINUTE=0",
                  502: "the proxy could not reach the app",
                  503: "the classifier failed",
                  504: "the app took too long"}

if not PROXY:
    pytest.skip("set CHOKIDAAR_LIVE_URL to run the live tests", allow_module_level=True)


@pytest.mark.parametrize("attack_type, kind, payload", list(_cases()))
def test_live(attack_type, kind, payload, record_property):
    record_property("live", (attack_type, kind))
    status, headers, body = send(PROXY, payload)
    said = body[:300].decode("utf-8", "replace")
    if kind == "malicious":
        assert is_block(status, headers), f"not blocked ({status}): {payload}"
        return
    assert not is_block(status, headers), f"false positive: {payload}: {said}"
    assert status not in PROXY_FAILURES, f"{status}, {PROXY_FAILURES.get(status)}: {payload}"
    if UPSTREAM:
        expected = send(UPSTREAM, payload)[0]
        assert status == expected, f"the app answers {expected}, through the proxy {status}: {payload}"
