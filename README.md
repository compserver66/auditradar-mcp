# AuditRadar MCP Server

[![Verified by AuditRadar](https://auditradar.io/badge/auditradar.io.svg)](https://auditradar.io)
[![AuditRadar MCP server](https://glama.ai/mcp/servers/compserver66/auditradar-mcp/badges/score.svg)](https://glama.ai/mcp/servers/compserver66/auditradar-mcp)

Official **zero-dependency** Model Context Protocol (MCP) server for **[AuditRadar](https://auditradar.io)** (`https://auditradar.io` / `https://auditradar.ru`).

Let **Cursor**, **Claude Desktop**, **Claude Code**, or **Windsurf** autonomously scan your live websites, vibe-coded apps (Lovable, Bolt, v0, Supabase, Firebase), GitHub repositories, and live actively exploited CVEs (**CISA KEV + FIRST EPSS + FSTEC BDU**).

- **Live Demo Full Report:** [View Interactive Demo (EN)](https://auditradar.io/demo-report?lang=en) · [Пример отчёта (RU)](https://auditradar.ru/demo-report?lang=ru)
- **MCP Setup Guide:** [auditradar.io/mcp](https://auditradar.io/mcp)
- **Glama Registry Listing:** [glama.ai/mcp/servers/compserver66/auditradar-mcp](https://glama.ai/mcp/servers/compserver66/auditradar-mcp) — inspect tools, quality score, and test online with MCP Inspector

## Exposed MCP Tools

| Tool | Description |
|---|---|
| `auditradar_scan_url` | Safe passive security check of any live website (TLS, CSP/HSTS/cookies, JS secret leaks, Supabase/Firebase public exposure, DNS SPF/DMARC, WordPress/CVE radar, executive AI verdict) |
| `auditradar_scan_repo` | Audit a public GitHub or GitLab repository for leaked secrets, SAST/vibe-code bugs, Docker/Nginx misconfigs, and exploited CVEs |
| `auditradar_radar_trending` | Query the freshest actively exploited vulnerabilities from CISA KEV + FIRST EPSS + FSTEC BDU |
| `auditradar_status` | Check AuditRadar service & threat radar status |

## Quick Install (Python 3.10+, zero external dependencies)

```bash
pip install git+https://github.com/compserver66/auditradar-mcp.git
```

### Cursor (`~/.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "auditradar": {
      "command": "auditradar-mcp",
      "env": {
        "AUDITRADAR_API_URL": "https://auditradar.io"
      }
    }
  }
}
```

### Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "auditradar": {
      "command": "python",
      "args": ["-m", "auditradar_mcp.server"],
      "env": {
        "AUDITRADAR_API_URL": "https://auditradar.io"
      }
    }
  }
}
```

## Privacy & Pricing

- **Free express scans** require no API key or subscription.
- Uploaded archives, files (including private zero-execution `.exe`/`.apk`/`.ps1` static analysis via [auditradar.io/check-exe](https://auditradar.io/check-exe)), and repo snapshots are **never published publicly** and are deleted immediately after scanning.
- Full deep AI audits with 1-click Copy-All Fix Prompts & `.cursor/rules` export: **$5 one-time** (`250 ₽` on [auditradar.ru](https://auditradar.ru)).

## License

MIT — see [LICENSE](LICENSE).
