# TrueSight · 真瞳之眼

Commercial-grade, isolated **Search, 3-Tier Fetch Funnel & Render MCP Server** built for AI Agents and multi-bot teams.

## Key Capabilities

- **Unlimited Private Metasearch (`web_search`)**: Powered by tuned SearXNG + Valkey, URL deduplication, language/time-range filtering, and automatic category fallback.
- **3-Tier Cost-Aware Fetch & Render Funnel (`web_fetch` / `browser_render`)**:
  - **L1 Static (`~0.2s`)**: Chrome TLS impersonation (`curl_cffi`) + clean main-content Markdown extraction (`trafilatura`, fallback to denoised BeautifulSoup).
  - **L2 Lightweight JS Rendering**: Pluggable low-memory sidecar bridge (e.g. **Obscura**, Apache-2.0) for JS-rendered pages.
  - **L3 Heavy Anti-Bot Fallback**: On-demand single-instance **Patchright / Playwright** guarded by a strict concurrency semaphore to prevent OOM.
- **Zero-Network Multi-Agent Shared Cache (`fetch_cached`)**: Canonical URL normalization (strips UTM/tracking params), SQLite WAL shared cache, SHA-256 content provenance, and strict `private=true` exclusion for authenticated pages.
- **Compliant Exit Pool Isolation**: Separates `datacenter`, `internal_mobile` (personal mobile Tailscale Exit Node — hard-blocked for commercial tenants), and `commercial_res` (pluggable commercial residential proxy).
- **Per-Hop SSRF Guard & Multi-Tenant Metering**: Blocks private/loopback/link-local/CGNAT/metadata IPs on every redirect hop; logs 24h usage metrics per API key.
- **Built-in Web Console (`/`)**: Zero-CDN dark console for live search, dual-exit fetch/render debugging, node health, and cache management.

## Quick Start (Docker Compose)

```bash
git clone <repo-url> truesight
cd truesight
bash deploy/install.sh
```

Then open `http://127.0.0.1:8890/` and unlock with the `TRUESIGHT_MASTER_TOKEN` generated in `.env`.

## Local Python Development & Testing

```bash
python -m venv .venv
source .venv/bin/activate  # or .venv\Scripts\activate on Windows
pip install -e .
python -m unittest discover -s tests -v
```

## MCP Client Configuration

```json
{
  "mcpServers": {
    "truesight": {
      "serverUrl": "http://127.0.0.1:8890/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_TOKEN"
      }
    }
  }
}
```

### Exposed MCP Tools

| Tool | Purpose |
| :--- | :--- |
| `web_search` | Metasearch with `categories`, `language`, `time_range`, `engines`, `limit` |
| `web_fetch` | Cost-aware 3-tier fetch (`auto` / `l1` / `l2` / `l3`) + compliant exit routing |
| `fetch_cached` | Zero-network read from shared deduplication cache |
| `browser_render` | Explicit JS rendering (`l2` / `l3`) with optional base64 PNG screenshot |
| `batch_fetch` | Concurrent multi-URL fetch (up to 20 URLs) through the 3-tier funnel |
| `site_map` | Website URL discovery via `sitemap.xml` and homepage link extraction |
| `vertical_search` | Platform-scoped vertical search (`media_viral`, `geo_monitor`, `ecommerce_select`, `ai_intel`) with noise-farm filtering |
| `list_verticals` | List available vertical ecosystem channels and target platforms |
| `extract_structured` | Zero-LLM structured JSON extraction (OpenGraph, JSON-LD, tables, custom CSS/regex schema) |
| `search_mcp_status` | Live health, 3-tier readiness, exit pools, and 24h usage stats |

## Dual-Face Web Experience

- **Human Mobile PWA (`/app`)**: Ad-free, single-input vertical search & clean reader with installable web manifest (`/manifest.webmanifest`).
- **Developer Console (`/`)**: Multi-tier fetch/render debugger, exit-pool telemetry, and shared cache manager.

## License

Apache-2.0
