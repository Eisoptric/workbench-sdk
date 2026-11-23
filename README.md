# Eisoptric Workbench SDK

Standalone, zero-product-dependency Rust SDK crates for AI agent runtimes: command sandboxing, desktop & browser automation, MCP clients, and verified CLI program installers.

Every functional SDK crate in this workspace is **100% independent** of the others — install only the crate you need from crates.io without pulling in any private foundation or telemetry crates.

## Crates

| Crate | Intra-Workspace Dependencies | Purpose |
| --- | --- | --- |
| `workbench-appcontainer` | *(none)* | Windows AppContainer ACL & process isolation FFI |
| `workbench-sandbox` | `workbench-appcontainer` *(Win32 FFI)* | Cross-platform command sandboxing (macOS Seatbelt, Linux bubblewrap, Windows AppContainer), process-group supervision, DNS public-host SSRF guard |
| `workbench-computer` | *(none)* | Cross-platform desktop screenshot, mouse/keyboard input, and UI accessibility tree automation (macOS Accessibility & Windows UI Automation) |
| `workbench-browser` | *(none)* | Chrome DevTools Protocol & Safari WebDriver browser automation with live screencast & video recording |
| `workbench-programs` | *(none)* | Resumable SHA-512-verified archive downloader, system `tar` unpacker, and bounded CLI prober |
| `workbench-mcp` | *(none)* | MCP client over stdio (`rmcp`), Streamable HTTP, legacy SSE (`eventsource-stream`), plain JSON-RPC, and OAuth 2.1 PKCE (with pluggable `SecretStore` and `McpObserver` traits) |

## Verification

```bash
cargo fmt --all --check
cargo clippy --all-targets
cargo test
```

## License

Apache-2.0
