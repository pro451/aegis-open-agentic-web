# Aegis MCP server — stamp first, connect second, inside your agent

Aegis is not only a website. The website is the **control room** (human
inspection desk). Under it sits one deterministic trust engine, exposed four
ways: the browser workbench, the JS **SDK/API/widget**, the agentic-web
**bridge** other sites call, and now this **MCP server** — so Claude, Cursor, VS Code, Windsurf
and any MCP-capable AI agent can check a peer agent site *before* connecting
to it, in the middle of a task, without a human opening a page.

```
your agent ──MCP (stdio)──▶ aegis_scan_peer(url)
                              │ fetch public manifest+network (https, no creds)
                              │ 16 trust checks, locally
                              ▼
                         100 ALLOW / 0 BLOCK + findings + decision
your agent ──MCP──────────▶ aegis_policy_grant(...)  → least-privilege grant + policy
```

## Tools

| Tool | What it does |
|---|---|
| `aegis_scan_peer(url, policy?)` | Fetch a peer's public `agent-manifest.json` + network, run 16 checks, return score, ALLOW/WARN/BLOCK, findings with evidence/fixes, connect decision |
| `aegis_analyze_manifest(manifest, network, policy?)` | Same analysis offline on JSON you supply — no fetch |
| `aegis_explain(report \| manifest+network)` | Deduction waterfall 100 → score + best-first repair plan |
| `aegis_policy_grant(report \| manifest+network, purpose?, ttl_minutes?)` | Least-privilege grant, `aegis-policy/v1` JSON + YAML, illustrative risk quote. Blocked peer gets an empty, denied grant |
| `aegis_benchmark()` | 95-case labeled corpus metrics, coverage, caveats, dated real-peer snapshot |

Plus one prompt, `aegis_gate_before_connect(url)`, that instructs the agent
to scan first, respect BLOCK, and stay inside the grant.

## Install (honest version)

This package is publish-ready as `aegis-mcp` (root `package.json`) but
**not published to npm yet** — after publish it will be `npx -y aegis-mcp`.
Until then clone the repo and point your client at the file. Node ≥ 18, zero
dependencies, nothing to `npm install`.

```bash
git clone https://github.com/pro451/aegis-open-agentic-web.git
node /absolute/path/to/aegis-open-agentic-web/mcp/server.mjs   # speaks MCP on stdio
```

### Claude Desktop

Settings → Developer → Edit Config (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "aegis": {
      "command": "node",
      "args": ["/absolute/path/to/aegis-open-agentic-web/mcp/server.mjs"]
    }
  }
}
```

### Claude Code

```bash
claude mcp add aegis -- node /absolute/path/to/aegis-open-agentic-web/mcp/server.mjs
```

### Cursor

`.cursor/mcp.json` in your project (or Settings → MCP):

```json
{
  "mcpServers": {
    "aegis": {
      "command": "node",
      "args": ["/absolute/path/to/aegis-open-agentic-web/mcp/server.mjs"]
    }
  }
}
```

### VS Code

`.vscode/mcp.json` in your workspace (note: VS Code uses the `servers` key):

```json
{
  "servers": {
    "aegis": {
      "type": "stdio",
      "command": "node",
      "args": ["/absolute/path/to/aegis-open-agentic-web/mcp/server.mjs"]
    }
  }
}
```

### Windsurf

`~/.codeium/windsurf/mcp_config.json`:

```json
{
  "mcpServers": {
    "aegis": {
      "command": "node",
      "args": ["/absolute/path/to/aegis-open-agentic-web/mcp/server.mjs"]
    }
  }
}
```

### Generic MCP client — any MCP-capable AI

Aegis speaks plain MCP over stdio, so **any MCP-capable AI agent or client**
can use it, not only the ones named above. Any client that launches a stdio
server: command `node`, args
`["/absolute/path/to/aegis-open-agentic-web/mcp/server.mjs"]`, transport
stdio, newline-delimited JSON-RPC 2.0. Protocol versions `2025-03-26` and
`2024-11-05` are accepted; `initialize`, `ping`, `tools/list`,
`tools/call`, `prompts/list` and `prompts/get` are implemented.

**AI without MCP support?** It cannot call this server directly — no
honest way around that. Those agents use the same engine through the
JS SDK/API (`sdk/aegis.js`, `api.html`) or the embeddable widget instead.
One engine, several doors: MCP for MCP-capable agents, SDK/API for the rest.

## Example prompts

- “Before you connect to https://example.org/agents/, scan it with Aegis and
  tell me the verdict and any critical findings.”
- “This peer's manifest and network JSON are attached — analyze them offline
  with Aegis, then explain the score.”
- “Aegis said WARN. Get the policy grant and only use the allowed tools;
  confirm with me before any write.”
- “How good is the Aegis detector itself? Show me its benchmark and caveats.”

## Safety model

- **No credentials, ever.** The server needs no API key and never receives
  your LLM key. Peer fetches are GET-only, `credentials: omit`, https-only.
- **SSRF guard.** Private, loopback, link-local and `.local`/`.internal`
  hosts are refused, as are URLs with embedded credentials and non-https
  targets — an agent cannot use Aegis to probe your LAN or cloud metadata.
  Residual risk: a public hostname whose DNS rebinds to a private address
  is not fully excluded by hostname checks alone; run it where that matters
  with egress controls. For local demo peers only, set
  `AEGIS_MCP_ALLOW_LOOPBACK=1` to permit loopback http.
- **Caps.** 10 s fetch timeout, 1.5 MB artifact/input caps, manifest network
  pointers get the same protocol/https/credential rules as the peer URL, so
  a hostile manifest cannot bounce the scanner elsewhere.
- **Read-only.** Every tool is annotated read-only; nothing is written,
  sent to the peer, or stored.
- **Honest limits.** Heuristic inspection of *published* artifacts —
  evidence, not a guarantee. A peer can behave worse than its manifest;
  re-scan after changes (drift voids grants/quotes). The benchmark is a
  self-authored regression corpus, not field accuracy. This is a **local
  stdio** server, not a hosted remote MCP endpoint.
