# AgentProof log format

This is the whole format: what is signed, how it is hashed, and every reason a verifier must say no.
`agentproof/_format.py` implements it, and [`test-vectors/`](test-vectors/) has at least one log for each
rule name shown in **bold**. A verifier in any language is correct if it gives the answer in
`test-vectors/manifest.json` for every vector.

There are two versions. Version 1 is what every release before this document wrote. Version 2 is what is
written now. Verifiers must accept both, and one log may hold v1 entries followed by v2 entries (or the
other way round, if an old writer touches it).

## 1. The file

- **lines** A log is a sequence of lines, each ending in LF (`0x0A`). One CR directly before the LF is
  dropped. Only LF ends a line: not U+2028, U+0085, form feed or a lone CR. The last line may lack its LF.
- Lines holding only spaces, tabs and CR are skipped and not counted. Every count and position in this
  document counts entries, not lines.
- **empty** A log with no entries is not valid.

## 2. Reading a line

- **json** Each line is one JSON object in valid UTF-8, with no byte order mark. Escaped lone surrogates
  (`"\ud800"`) are legal.
- **duplicate-keys** No object, at any depth, may repeat a key. Keys are compared after unescaping.
- **limits** Nesting deeper than 500 levels is rejected, as is an integer token longer than 4300 characters.
- A number that overflows a 64-bit float (`1e999`) is rejected.

Every entry has at least `prev_hash`, `signature` and `entry_hash`, all strings.

- **base64** `signature` is standard base64 (`+/`, with padding) of exactly 64 bytes, in its one canonical
  spelling: decoding and re-encoding must give the same text.

## 3. Which version

**version** If the object has no top-level `v`, it is a v1 entry. If it has one, it must be the integer `2`,
spelled `2`. Anything else, including `1` and `2.0`, is rejected. The field is inside the signed bytes, so it
cannot be added, removed or changed. A verifier never guesses.

## 4. Version 2

An entry is written as exactly this, on one line:

```
{ ...body..., "v": 2, "signature": "<88 characters>", "entry_hash": "<64 lowercase hex>"}
```

**v2-bytes** The signed bytes are the stored bytes: take the line, remove
`, "signature": "…", "entry_hash": "…"}` from the end, and put `}` back. **Never parse and re-serialize to
get them.** That is why number spellings, key order, escapes and spacing inside the body cannot cause two
verifiers to disagree.

**v2-layout**

- The line ends with `, "v": 2, "signature": "`, 86 base64 characters and `==`, `", "entry_hash": "`, 64
  lowercase hex characters and `"}`. Nothing follows, not even a space.
- The top-level keys are exactly `data`, `prev_hash`, `signed_at`, `type`, `v`, `signature`, `entry_hash`.
- `type` is a non-empty string. `data` is any JSON value.
- `prev_hash` is `genesis` or 64 lowercase hex characters.
- `signed_at` matches `YYYY-MM-DDTHH:MM:SS[.ffffff]+00:00`. It is the signer's own clock and proves nothing
  about time.

**v2-numbers** `NaN`, `Infinity` and `-Infinity` are rejected.

The reference writer emits the body with keys sorted, `", "` and `": "` as separators, and all non-ASCII
escaped. Other writers may format the body as they like, as long as `"v": 2` comes last. The reference
layout has a useful side effect: v1 verifiers that ignore unknown fields can still check these entries.

A writer must refuse data that would not read back the same: `NaN`, keys that collide once they are text
(`{1: …, "1": …}`), or keys that cannot be text.

## 5. Version 1

The signed bytes are a re-serialization: the object without `signature` and `entry_hash`, written the way
Python's `json.dumps(obj, sort_keys=True)` writes it. That means:

- **v1-order** keys sorted by Unicode code point (not by UTF-16 unit, which is what JavaScript's default
  sort does), and `", "` and `": "` as separators
- every character outside printable ASCII escaped as `\uXXXX` in lowercase hex, as a surrogate pair above
  U+FFFF, with the short escapes `\" \\ \n \r \t \f \b`
- **v1-numbers** integers in plain decimal at full precision (never through a 64-bit float), floats as
  Python's `repr`: `3.0`, `0.1`, `1e+16`, `1e-07`, `-0.0`. A verifier must keep the number's original text
  rather than its value. JavaScript's `JSON.parse` turns `3.0` into `3` and loses this.
- `NaN`, `Infinity` and `-Infinity` can occur, because v1 writers did not refuse them.

A number whose stored spelling differs from what the writer would have produced (`3.00`, `1E2`, `-0`) is
rejected, because the stored text is then not the text that was signed.

Extra top-level fields are allowed. They are covered by the signature.

## 6. Hashes, signatures and the chain

- **entry-hash** `entry_hash = lowercase_hex(SHA-256(signed bytes || signature text))`, where the signature
  text is the base64 string, not the decoded bytes.
- **signature** `signature` is an Ed25519 signature (RFC 8032) over the signed bytes. `S` must be below the
  group order. Verification is cofactorless.
- **public-key** The public key is exactly 32 bytes, encodes a point on the curve with `y` below the field
  prime, and is not one of the eight points of small order. Under those, anyone can sign anything.
- **chain** The first entry's `prev_hash` is `genesis`. Every other entry's is the `entry_hash` of the entry
  before it.

A log is valid if every entry passes. Report the first failure.

## 7. What a valid log does not show

**truncation** Remove entries from the END and what is left is a valid, shorter log. No verifier can tell
from the file alone. Compare the last `entry_hash`, or the count, with one obtained elsewhere, or use an
anchor. A verifier should say so when it had nothing to compare with.

## 8. Anchors

An anchor is a JSON object, meant to be published where the signer cannot change it:

```json
{"version": 1, "log_head_hash": "<entry_hash>", "entry_count": 42, "anchored_at": "…", "label": null}
```

**anchor** It holds if the log is valid, has at least `entry_count` entries, and entry number `entry_count`
(counting from 1) has `log_head_hash` as its `entry_hash`. It is malformed, and does not hold, unless
`version` is the integer 1, `entry_count` is an integer of at least 1 and `log_head_hash` is 64 lowercase hex
characters. An anchor says nothing about entries after it.

## 9. Key rotation

**rotation** Rotating from key A to key B takes two entries, and both must be v2:

1. The LAST entry of the old log, signed by A: type `key_handover`, data exactly
   `{"old_pubkey": "<A>", "new_pubkey": "<B>"}`. Nothing may follow it. `old_pubkey` must be the key the log
   verifies under, and the two must differ.
2. The FIRST entry of the new log, signed by B: type `key_rotation`, data
   `{"prev_chain_log": "<file name>", "prev_chain_entries": n, "prev_chain_final_hash": "<hash of the handover>",
   "prev_chain_pubkey": "<A>"}`. This type is not allowed anywhere else in a v2 log.

To verify the history of a log under B, verify it, then its predecessor under A, and check that the
predecessor ends at `prev_chain_final_hash`, has `prev_chain_entries` entries, and **ends in a handover naming
B**. Repeat until a log does not start with `key_rotation`. Stop with a failure if a log comes up twice.

`prev_chain_log` is untrusted. Use only its last path component, and look only in folders the person running
the check chose.

**rotation-legacy** v1 rotations have only step 2, so anyone could have written one about anyone's log. Report
them as an *unauthenticated legacy link*, never as verified. The entry types above have no special meaning in
v1 entries.

`log_recovered` is written by `agentproof recover`: data
`{"damaged_bytes": n, "damaged_sha256": "…", "preserved_as": "<file name>"}`.

## 10. Commitments

A plain hash of a short value can be found by trying values. Where the library must not reveal a value, it
stores `hmac-sha256:<nonce>:<mac>`, with a random 16-byte nonce as 32 hex characters and a 32-byte MAC as 64.

```
root    = HMAC-SHA256(signing key seed, "agentproof/commitment-root/1")
opening = HMAC-SHA256(root, "agentproof/opening/1" 0x00 || nonce || role)
mac     = HMAC-SHA256(opening, "agentproof/commitment/1" 0x00 || role || 0x00 || tag || value bytes)
```

`role` says what the value was: `args`, `result`, `error`, `stdout`, `stderr`, `http_body`, `before`, `after`,
`url`. `tag` is `b` for bytes, `t` for text (then UTF-8), or `j` for any other JSON value (then JSON with
sorted keys, `", "` and `": "` separators, and non-ASCII left as UTF-8).

To reveal one value, publish the value and its `opening` (64 lowercase hex characters; any other length is
rejected). Anyone can recompute the MAC. One opening reveals nothing about any other commitment, the root or
the signing key. The signer can always open their own commitments, and cannot open one to two different values
without breaking SHA-256.

## 11. Checking another implementation

1. For each vector in `test-vectors/manifest.json`, verify `file` against `pubkey` (base64).
2. For `"check": "log"` the answer must equal `valid`. For `expect`, `anchor` and `history`, also apply
   `expected_head`/`expected_count`, `anchor`, or section 9.
3. Read the files as bytes. Decoding them as text first hides the BOM and invalid UTF-8 cases.
