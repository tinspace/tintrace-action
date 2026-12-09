# TinTrace GitHub Action & TypeScript SDKs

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

## Security

See [SECURITY.md](./SECURITY.md) for coordinated vulnerability disclosure instructions. Do **not** file security vulnerabilities as public GitHub issues.

## License

MIT — see [LICENSE-MIT](./LICENSE-MIT).

Service status: **provided as-is, best-effort, no SLA unless agreed in a written Business/Enterprise contract.**
