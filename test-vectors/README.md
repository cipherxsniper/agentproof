# Test vectors

`manifest.json` lists each log, its public key, whether it is valid, and which rule of [SPEC.md](../SPEC.md) it tests.
`python tools/make_test_vectors.py` rebuilds them. CI runs the library, the eval tool and the plugin against them.

## Verifiers that are not in this repo

The browser verifier and the MCP server live on the web server. To check them, copy this repo there and run
these two read-only commands from its root:

```bash
node tools/vectors_browser.js test-vectors /var/www/agentproof/verify-model/index.html
python3 tools/vectors_mcp.py test-vectors /var/www/agentproof/dl
```

Each prints how many logs agree, then every disagreement, and exits 1 if there are any.

Measured on 2026-12-30 against the deployed code: browser 32 of 54, MCP 33 of 54. **Neither passes.**

- The browser rejects honest logs that contain a float written like `3.0`, `NaN`, very large integers or keys
  outside the basic Unicode plane. The old Recorder always wrote a float (`duration_ms`), so its logs fail there.
- Both accept logs with duplicate keys, a non-canonical signature, a weak public key, an unknown version, or
  entries added after a key handover.
