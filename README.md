# AuditRadar MCP Server (`v1.1.0`)

[![Verified by AuditRadar](https://auditradar.io/badge/auditradar.io.svg)](https://auditradar.io)
[![AuditRadar MCP server](https://glama.ai/mcp/servers/compserver66/auditradar-mcp/badges/score.svg)](https://glama.ai/mcp/servers/compserver66/auditradar-mcp)

Official **zero-dependency** Model Context Protocol (MCP) server for **[AuditRadar](https://auditradar.io)** (`https://auditradar.io` / `https://auditradar.ru`).

Let **Cursor**, **Claude Desktop**, **Claude Code**, or **Windsurf** autonomously scan live websites, vibe-coded apps (Lovable, Bolt, v0, Supabase, Firebase), GitHub repositories, mail deliverability (SPF/DKIM/DMARC/DNSBL), 152-FZ compliance, and 570,000+ vulnerabilities (**CISA KEV + FIRST EPSS + FSTEC BDU + Exploit-DB + Wordfence**).

- **Live Demo Full Report:** [View Interactive Demo (EN)](https://auditradar.io/demo-report?lang=en) · [Пример отчёта (RU)](https://auditradar.ru/demo-report?lang=ru)
- **REST API, X-API-Key & GitHub Action Docs:** [auditradar.io/api-docs](https://auditradar.io/api-docs)
- **MCP Setup Guide:** [auditradar.io/mcp](https://auditradar.io/mcp)
- **Glama Registry Listing:** [glama.ai/mcp/servers/compserver66/auditradar-mcp](https://glama.ai/mcp/servers/compserver66/auditradar-mcp)

## Exposed MCP Tools (`7`)

| Tool | Description |
|---|---|
| `auditradar_scan_url` | Safe passive security check of any live website (TLS, CSP/HSTS/cookies, JS secret leaks, Supabase/Firebase public exposure, DNS SPF/DMARC, WordPress/CVE radar, executive AI verdict) |
| `auditradar_scan_repo` | Audit a public GitHub or GitLab repository for leaked secrets, SAST/vibe-code bugs, Docker/Nginx misconfigs, and exploited CVEs |
| `auditradar_check_email` | Audit email domain deliverability & spam risk (SPF, DKIM selector, DMARC policy, MX/rDNS alignment, and 12 DNSBL blacklists) |
| `auditradar_check_152fz` | Audit a website against Russian Federal Law 152-FZ / RKN compliance (foreign trackers, fonts/reCAPTCHA, geo-hosting, forms, Privacy Policy, CoAP Art. 13.11 fine brackets) |
| `auditradar_lookup_cve` | Instant lookup of any `CVE-YYYY-NNNN`, `BDU:YYYY-NNNNN`, or WordPress plugin slug across 570,000+ records (CISA KEV, FIRST EPSS, FSTEC BDU, Exploit-DB & Wordfence) |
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
        "AUDITRADAR_API_URL": "https://auditradar.io",
        "AUDITRADAR_API_KEY": ""
      }
    }
  }
}
```

> Leave `AUDITRADAR_API_KEY` empty for free express scans, or paste your personal `ar_live_...` key from [auditradar.io/#cabinet](https://auditradar.io/#cabinet) to run full deep audits automatically.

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

- **Free express scans & CVE lookups** require no API key or subscription.
- Uploaded archives, files (including private zero-execution `.exe`/`.apk`/`.ps1` static analysis via [auditradar.io/check-exe](https://auditradar.io/check-exe)), and repo snapshots are **never published publicly** and are deleted immediately after scanning.
- Full deep AI audits with PDF export, Copy-All Fix Prompts & `.cursor/rules`: **$5 one-time** (`250 ₽` on [auditradar.ru](https://auditradar.ru)).

## License

MIT — see [LICENSE](LICENSE).
