"""
Tests for agentproof.attest — bind a key to an identity, and verify that binding
against injectable (offline) .well-known and DNS channels. No network is used.
Runnable directly (python tests/test_attest.py) and under pytest.
"""
import base64
import json
import os
import tempfile

from agentproof import (
    ProofChain,
    dns_txt_record,
    export_public_key,
    generate_key,
    read_identity,
    sign_identity,
    verify_dns_binding,
    verify_domain_binding,
    well_known_document,
    well_known_url,
)


def _chain(d):
    raw, _ = generate_key()
    pub = base64.b64decode(export_public_key(signing_key=raw))
    pub_b64 = export_public_key(signing_key=raw)
    log = os.path.join(d, "agent.log")
    return ProofChain(log, signing_key=raw), log, pub, pub_b64


def test_sign_and_read_identity():
    d = tempfile.mkdtemp(prefix="ap_att_")
    chain, log, pub, pub_b64 = _chain(d)
    sign_identity(chain, "example.com", "domain")
    chain.sign_event("tool_call", {"did": "something"})

    ok, claim = read_identity(log, pubkey_bytes=pub)
    assert ok, claim
    assert claim["identity"] == "example.com"
    assert claim["kind"] == "domain"
    assert claim["pubkey_b64"] == pub_b64


def test_read_identity_none_when_absent():
    d = tempfile.mkdtemp(prefix="ap_att_")
    chain, log, pub, _ = _chain(d)
    chain.sign_event("tool_call", {"did": "something"})  # no identity event
    ok, info = read_identity(log, pubkey_bytes=pub)
    assert not ok and "no identity claim" in info["error"]


def test_well_known_binding_offline():
    d = tempfile.mkdtemp(prefix="ap_att_")
    _, _, _, pub_b64 = _chain(d)

    doc = well_known_document([pub_b64], identity="example.com")
    assert well_known_url("example.com") == "https://example.com/.well-known/agentproof.json"

    def fetch_ok(url):
        assert url.startswith("https://")
        return json.dumps(doc)

    ok, detail = verify_domain_binding("example.com", pub_b64, fetch=fetch_ok)
    assert ok, detail

    ok2, _ = verify_domain_binding("example.com", "SomeOtherKeyB64", fetch=fetch_ok)
    assert not ok2

    def fetch_fail(url):
        raise OSError("no network")

    ok3, detail3 = verify_domain_binding("example.com", pub_b64, fetch=fetch_fail)
    assert not ok3 and "could not fetch" in detail3


def test_dns_binding_offline():
    d = tempfile.mkdtemp(prefix="ap_att_")
    _, _, _, pub_b64 = _chain(d)

    name, value = dns_txt_record("example.com", pub_b64)
    assert name == "_agentproof.example.com"
    assert pub_b64 in value and value.startswith("v=ap1;")

    def lookup_ok(n):
        return [value] if n == name else []

    ok, detail = verify_dns_binding("example.com", pub_b64, txt_lookup=lookup_ok)
    assert ok, detail

    ok2, _ = verify_dns_binding("example.com", pub_b64,
                                txt_lookup=lambda n: ['v=ap1; k=WRONGKEY'])
    assert not ok2


if __name__ == "__main__":
    test_sign_and_read_identity()
    print("PASS: sign + read identity (claim names the signing key)")
    test_read_identity_none_when_absent()
    print("PASS: read_identity reports absence cleanly")
    test_well_known_binding_offline()
    print("PASS: .well-known binding verifies / rejects / handles fetch failure")
    test_dns_binding_offline()
    print("PASS: DNS TXT binding verifies / rejects")
    print("ALL PASS")
