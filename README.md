# Eisoptric Workbench SDK

Reusable, zero-product-dependency Rust building blocks for AI agent runtimes, sandboxing, MCP clients, browser/desktop automation, and local encrypted storage.

## Crates

| Crate | Purpose |
| --- | --- |
| `workbench-foundation` | Shared primitives: JS-compatible string helpers, UTC time (`jiff`), public URL validation, random IDs, mutex helpers |
| `workbench-telemetry` | OpenTelemetry-style spans, trace export, and `SendNoted` HTTP network logging |
| `workbench-appcontainer` | Windows AppContainer ACL & process isolation |
| `workbench-sandbox` | Cross-platform command sandboxing (macOS Seatbelt, Linux bubblewrap/network, Windows AppContainer), process-group supervision, DNS public-host checks |
| `workbench-store` | Atomic JSON state persistence, OS credential store (macOS Keychain, Windows DPAPI, Linux file), encrypted secrets |
| `workbench-programs` | Manifest-verified external CLI program installer & lifecycle runner (`claude-code`, `codex`, `uv`) |
| `workbench-computer` | Cross-platform desktop screenshot, input, and UI accessibility automation |
| `workbench-browser` | Chrome DevTools Protocol & Safari browser automation with live screencast & recording |
| `workbench-mcp` | MCP client over stdio (`rmcp`), Streamable HTTP, legacy SSE (`eventsource-stream`), plain JSON-RPC, and OAuth 2.1 PKCE |

## Verification

```bash
cargo fmt --all --check
cargo clippy --all-targets
cargo test
```

## License

Apache-2.0
