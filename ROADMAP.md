# AgentProof — Roadmap & Completion Record

**Signed, verifiable proof for AI agents.** A legal Nevada business — Thomas Lee Harvey dba AgentProof.

Every line below carries its evidence tag:
`[git]` committed in this repo · `[live]` verified live · `[WINK]` signed channel receipt.

Last updated: 2026-12-23.

---

## Shipped

### Core library — Aug 2026
| Date | Milestone | Evidence |
|------|-----------|----------|
| 2026-08-13 | Initial `agentproof` package: Ed25519-signed, SHA-256 hash-chained audit log | `[git]` |
| 2026-08-14 | Production hardening — malformed-key rejection, file locking + fsync on append, corrupt/truncated-tail detection; 8×20 cross-process concurrency stress test | `[git]` |
| 2026-08-14 | Key rotation with a continuously verifiable chain (`rotate_key`, `verify_chain_history`) | `[git]` |
| 2026-08-14 | Framework adapters (`wrap_tool_call`, OpenAI, HTTP) + signed policy engine (`PolicyEngine.check_action` signs allow/deny into the same log it gates) | `[git]` |
| 2026-08-17 | `replay_log` — re-verify policy decisions against declared rules, confirm fixture hashes match recorded evidence | `[git]` |

### Distribution & hosted service — Nov–Dec 2026
| Date | Milestone | Evidence |
|------|-----------|----------|
| 2026-11-29 | Claude Code plugin + Cursor Marketplace plugin files; live MCP server docs | `[git]` |
| 2026-11-30 | Hosted MCP server live and answering | `[git]` |
| 2026-12-03 | MCP endpoint consolidated to `https://agentproofchain.com/mcp` | `[git]` |
| 2026-12-23 | MCP server live — `agentproof` v0.3.0, Ed25519 + SHA-256, answering `initialize`/`tools` | `[live]` verified `https://agentproofchain.com/mcp` |

### Directory presence
| Date | Listing | Evidence |
|------|---------|----------|
| 2026-11-14 | Official MCP Registry — `com.agentproofchain/agentproof`, status **active** | `[live]` [registry API](https://registry.modelcontextprotocol.io/v0/servers?search=agentproof) |

### Paper
| Date | Milestone | Evidence |
|------|-----------|----------|
| 2026-12-12 | *The Linked System* published (Doc `TLS-2026-1212-01`) — live page + on-chain verification | `[live]` [page](https://aioceanblue.com/agentproof/linked-system/) · [chain verify](https://aioceanblue.com/agentproof/log/n4ktprnunkke4) (both HTTP 200, 2026-12-23) |

### Legal
| Date | Milestone | Evidence |
|------|-----------|----------|
| 2026-12-13 | Legal milestone — Nevada business, Thomas Lee Harvey dba AgentProof | `[WINK]` #38604 |

### Product — v0.3.0, 2026-12-14
| Date | Milestone | Evidence |
|------|-----------|----------|
| 2026-12-14 | External anchoring — publish a checkpoint so history is immutable *even to the key holder* (`make_anchor`, `verify_against_anchor`) | `[git]` |
| 2026-12-14 | Boundary-capture recorder — sign the *real* tool I/O (args, results, file bytes, command output, HTTP body) by hash, not the agent's self-report (`Recorder`, `verify_artifact`) | `[git]` |
| 2026-12-14 | Key→identity attestation — bind a key to a domain/email/URL, verifiable against DNS or `.well-known` (`sign_identity`, `verify_domain_binding`) | `[git]` |
| 2026-12-14 | Scale — O(1) appends + streaming verification for long-running agents | `[git]` |
| 2026-12-14 | Auto-instrumentation — make a whole toolset self-signing in one line, framework-agnostic (`instrument`, `record_tool_calls`) | `[git]` |
| 2026-12-14 | Windows portability; `SECURITY.md` threat model + CI + runnable example; version bumped to **0.3.0** | `[git]` |

---

## Pricing

| Tier | Price | What |
|------|-------|------|
| Open source | **$0** | The library, MIT. Sign + verify locally, forever. |
| Verified Listing | **$49/mo** | Your MCP server audited and listed as verified. |
| Founding Pilot | **$998** one-time | Hands-on integration + the full proof stack. |

---

## In progress / next
- First external traffic to `/audit` (distribution — the current bottleneck; 0 real inbound leads to date).
- Boundary recorder → front-door story + one-command install.
- Directory-listing completion sweep across remaining free registries.

---

*Nothing on this page is claimed without evidence: every milestone links to a commit, a live endpoint, or a signed receipt.*
