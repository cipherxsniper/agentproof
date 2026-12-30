#!/usr/bin/env python3
"""
End-to-end AgentProof example — run it:  python examples/sign_an_agent_run.py

It shows the whole story in ~40 lines:
  1. instrument a small toolset so every call is signed automatically
  2. sign a model's turn of tool calls (OpenAI / Anthropic / MCP shapes)
  3. bind the key to an identity
  4. verify the chain with only the PUBLIC key (what a third party has)
  5. confirm an artifact matches the signed hash
  6. mint an anchor to publish for immutability even against the signer
"""
import base64
import tempfile
import os

from agentproof import (
    Recorder, instrument, record_tool_calls, sign_identity, read_identity,
    verify_log, verify_artifact, make_anchor, generate_key, export_public_key,
)


def main():
    raw, _ = generate_key()                       # your private key (never leaves the machine)
    pub = base64.b64decode(export_public_key(signing_key=raw))   # what you publish
    log = os.path.join(tempfile.mkdtemp(), "agent.log")
    rec = Recorder(log_path=log, signing_key=raw)

    # (3) say who this key belongs to
    sign_identity(rec.chain, "acme.com", kind="domain")

    # (1) make a toolset self-signing
    def read_file(path):            # a pretend tool
        return f"contents of {path}"

    def charge_card(amount, to):
        return {"status": "ok", "amount": amount, "to": to}

    tools = instrument(rec, {"read_file": read_file, "charge_card": charge_card})
    tools["read_file"]("config.yaml")              # signed automatically

    # (2) sign a model's turn of tool calls, whatever framework shape they are
    model_tool_calls = [
        {"id": "c1", "function": {"name": "charge_card",
                                  "arguments": '{"amount": 50, "to": "acct_9"}'}},  # OpenAI
        {"id": "c2", "name": "read_file", "input": {"path": "invoice.txt"}},        # Anthropic
    ]
    results = record_tool_calls(rec, model_tool_calls,
                                executor=lambda name, args: tools[name](**args))

    # (5) prove a real artifact matches what was signed
    out = os.path.join(os.path.dirname(log), "report.txt")
    entry = rec.record_file_mutation(out, lambda: open(out, "w").write("quarterly numbers"))
    matched, _ = verify_artifact(entry, path=out, pubkey_bytes=pub)

    # (6) an anchor to publish to an append-only surface you don't control
    anchor = make_anchor(log, label="end-of-run")

    # (4) verify as a third party would: public key only
    ok, msg = verify_log(log, pubkey_bytes=pub)
    ident_ok, claim = read_identity(log, pubkey_bytes=pub)

    print(f"tool-call results : {[(r['name'], r['ok']) for r in results]}")
    print(f"artifact matches  : {matched}")
    print(f"chain verifies    : {ok}  ({msg})")
    print(f"signed by identity: {claim.get('identity') if ident_ok else 'unknown'}")
    print(f"anchor to publish : head={anchor['log_head_hash'][:12]}... "
          f"at entry {anchor['entry_count']}")


if __name__ == "__main__":
    main()
