# TinTrace GitHub Action & TypeScript SDKs

[![GitHub Release](https://img.shields.io/github/v/release/tinspace/tintrace-action?label=Release)](https://github.com/tinspace/tintrace-action/releases/tag/v0.1.0)
[![npm @tinspace/tintrace-hono](https://img.shields.io/npm/v/%40tinspace%2Ftintrace-hono?label=npm%20%40tinspace%2Ftintrace-hono)](https://www.npmjs.com/package/@tinspace/tintrace-hono)
[![Hosted MCP](https://img.shields.io/badge/MCP-api.tintrace.dev%2Fmcp-0ea5e9)](https://api.tintrace.dev/mcp)
[![MCP Registry](https://img.shields.io/badge/MCP_Registry-io.github.tinspace%2Ftintrace-6366f1)](https://registry.modelcontextprotocol.io/)
[![Glama MCP server](https://glama.ai/mcp/connectors/io.github.tinspace/tintrace/badges/score.svg)](https://glama.ai/mcp/connectors/io.github.tinspace/tintrace)
[![TinLab 100/100 Agent Ready](https://img.shields.io/badge/TinLab_Readiness-100%2F100_Agent_Ready-22c55e)](https://tinlab.dev/ratings)
[![Tin Suite Hub](https://img.shields.io/badge/Tin_Suite-tinspace.dev-111827)](https://tinspace.dev)

Public distribution repository for the **TinTrace** GitHub Action (`tinspace/tintrace-action`), prebuilt CLI release binaries, and `@tinspace/*` TypeScript SDKs.

TinTrace is a zero-storage black-box recorder, tamper-evident verifier, structural diff gate, and sandbox-only replay planner for **MCP**, **A2A v1.0**, and **x402 v2**.

- **Web Viewer & Docs:** [https://tintrace.dev](https://tintrace.dev)
- **Trust Center:** [https://tintrace.dev/security](https://tintrace.dev/security)
- **Support:** [https://tintrace.dev/support](https://tintrace.dev/support) (`support@tinspace.dev`)

## GitHub Action Usage

```yaml
- uses: tinspace/tintrace-action@v0
  with:
    mode: diff
    baseline: ./cassettes/baseline.tintrace
    cassette: ./cassettes/candidate.tintrace
    fail_on_breaking: "true"
```

### Modes

- `verify`: Verify cassette hash chain and Ed25519 checkpoint signatures.
- `diff`: Verify candidate cassette and run structural diff against `baseline`.
- `replay-dry-run`: Verify cassette and validate sandbox-only replay plan.

## TypeScript SDKs

| Package | Description |
| --- | --- |
| `@tinspace/tintrace-hono` | Hono middleware & redaction/event spool primitives |
| `@tinspace/tintrace-proxy` | Zero-storage recording proxy middleware |
| `@tinspace/tintrace-tap` | Tinplate guardrail & MCP/A2A/x402 tap recorder |
| `@tinspace/suite-auth` | Tin Suite Ed25519 / HMAC verification helpers |

## Glama & Official MCP Registry

- **Hosted Streamable HTTP MCP:** [`https://api.tintrace.dev/mcp`](https://api.tintrace.dev/mcp) (`4` stateless forensics tools, `435` tokens, `100/100` Grade A)
- **Official MCP Registry:** `io.github.tinspace/tintrace` ([registry.modelcontextprotocol.io](https://registry.modelcontextprotocol.io/))
- **Glama Directory:** [glama.ai/mcp/connectors/io.github.tinspace/tintrace](https://glama.ai/mcp/connectors/io.github.tinspace/tintrace)

## Security

See [SECURITY.md](./SECURITY.md) for coordinated vulnerability disclosure instructions. Do **not** file security vulnerabilities as public GitHub issues.

## License

MIT — see [LICENSE-MIT](./LICENSE-MIT).

Service status: **provided as-is, best-effort, no SLA unless agreed in a written Business/Enterprise contract.**
