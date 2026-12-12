"""Standalone zero-dependency JSON-RPC 2.0 MCP server for AuditRadar (https://auditradar.io).

Connects Cursor, Claude Desktop, Windsurf, or any MCP client to the live AuditRadar API:
  - auditradar_scan_url: Safe website security check (TLS, headers, JS leaks, Supabase/Firebase, DNS, CVEs)
  - auditradar_scan_repo: Scan a public GitHub/GitLab repository for secrets, SAST, SCA & vibe-code bugs
  - auditradar_check_email: Check email domain deliverability (SPF, DKIM, DMARC, rDNS & 12 DNSBL blacklists)
  - auditradar_check_152fz: Audit a Russian website against Federal Law 152-FZ / RKN compliance & CoAP Art. 13.11 fines
  - auditradar_lookup_cve: Lookup any CVE, FSTEC BDU ID, or WordPress plugin slug across 570K+ threat records
  - auditradar_radar_trending: Fetch freshest actively exploited CVEs (CISA KEV + FIRST EPSS + FSTEC BDU)
  - auditradar_status: Check AuditRadar service & threat radar status
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

VERSION = "1.1.0"
DEFAULT_API_BASE = os.environ.get("AUDITRADAR_API_URL", "https://auditradar.io").rstrip("/")
USER_AGENT = f"AuditRadar-MCP/{VERSION} (+https://auditradar.io/mcp)"

TOOLS = [
    {
        "name": "auditradar_scan_url",
        "description": "Scan a live public website URL for security issues (TLS/SSL, CSP/HSTS/cookies, JS secret leaks, Supabase/Firebase public exposure, DNS SPF/DMARC, WordPress/CVE radar, and AI executive verdict).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Public https:// URL to scan"},
                "lang": {"type": "string", "enum": ["en", "ru"], "default": "en"},
            },
            "required": ["url"],
        },
    },
    {
        "name": "auditradar_scan_repo",
        "description": "Scan a public GitHub or GitLab repository URL for leaked API secrets, SAST flaws, vibe-coding bugs (Supabase RLS, IDOR), Docker/Nginx misconfigs, and exploited CVEs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_url": {"type": "string", "description": "Public https://github.com/owner/repo or https://gitlab.com/owner/repo URL"},
                "lang": {"type": "string", "enum": ["en", "ru"], "default": "en"},
            },
            "required": ["repo_url"],
        },
    },
    {
        "name": "auditradar_check_email",
        "description": "Audit a mail domain for spam & inbox deliverability (SPF, DKIM selector, DMARC policy, MX/rDNS alignment, and 12 DNSBL blacklists).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {"type": "string", "description": "Mail domain to audit, e.g. example.com"},
                "dkim_selector": {"type": "string", "description": "Optional DKIM selector (e.g. default, google, dkim, mail)", "default": ""},
                "lang": {"type": "string", "enum": ["en", "ru"], "default": "en"},
            },
            "required": ["domain"],
        },
    },
    {
        "name": "auditradar_check_152fz",
        "description": "Audit a website for Russian Federal Law 152-FZ / RKN compliance (foreign trackers GA/GTM/FB, Google Fonts/reCAPTCHA, hosting/MX geolocation, PD consent checkboxes, Privacy Policy, INN operator lookup & CoAP Art. 13.11 fine brackets).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Public https:// URL to check for 152-FZ compliance"},
            },
            "required": ["url"],
        },
    },
    {
        "name": "auditradar_lookup_cve",
        "description": "Look up any CVE ID (e.g. CVE-2024-3094), FSTEC BDU ID (e.g. BDU:2024-02456), or WordPress plugin slug across 570,000+ live records (CISA KEV, FIRST EPSS, FSTEC BDU, Exploit-DB & Wordfence).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "id": {"type": "string", "description": "CVE ID, FSTEC BDU ID, or WordPress plugin slug"},
            },
            "required": ["id"],
        },
    },
    {
        "name": "auditradar_radar_trending",
        "description": "Fetch the freshest actively exploited vulnerabilities from AuditRadar's live Threat Radar (CISA KEV + FIRST EPSS + FSTEC BDU).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "default": 10, "minimum": 1, "maximum": 50},
            },
        },
    },
    {
        "name": "auditradar_status",
        "description": "Check AuditRadar API status, AI tester availability, and configured payment methods.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _api_call(path: str, payload: dict[str, Any] | None = None, timeout: int = 90) -> dict[str, Any]:
    base = os.environ.get("AUDITRADAR_API_URL", DEFAULT_API_BASE).rstrip("/")
    url = f"{base}{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    api_key = os.environ.get("AUDITRADAR_API_KEY", "").strip()
    if api_key:
        headers["X-API-Key"] = api_key
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="ignore"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="ignore")
        try:
            err = json.loads(body)
        except Exception:
            err = {"error": body[:300] or f"HTTP {exc.code}"}
        raise RuntimeError(f"AuditRadar API HTTP {exc.code}: {err.get('error', err)}") from exc


def call_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    api_key = os.environ.get("AUDITRADAR_API_KEY", "").strip()
    scan_mode = "full" if api_key else "free"
    if name == "auditradar_scan_url":
        return _api_call("/api/audit", {"url": str(args["url"]).strip(), "mode": scan_mode, "lang": str(args.get("lang") or "en")})
    if name == "auditradar_scan_repo":
        return _api_call("/api/audit", {"repo_url": str(args["repo_url"]).strip(), "mode": scan_mode, "lang": str(args.get("lang") or "en")})
    if name == "auditradar_check_email":
        return _api_call(
            "/api/email-test/domain",
            {
                "domain": str(args["domain"]).strip(),
                "dkim_selector": str(args.get("dkim_selector") or "").strip(),
                "lang": str(args.get("lang") or "en"),
            },
        )
    if name == "auditradar_check_152fz":
        return _api_call(
            "/api/audit",
            {"url": str(args["url"]).strip(), "mode": scan_mode, "scan_profile": "152fz", "lang": "ru"},
        )
    if name == "auditradar_lookup_cve":
        q = urllib.parse.quote(str(args["id"]).strip())
        return _api_call(f"/api/cve/lookup?id={q}")
    if name == "auditradar_radar_trending":
        lim = max(1, min(50, int(args.get("limit") or 10)))
        return _api_call(f"/api/radar?limit={lim}")
    if name == "auditradar_status":
        return _api_call("/api/status")
    raise ValueError(f"Unknown tool: {name}")


def handle_rpc(req: Any) -> dict[str, Any] | None:
    if not isinstance(req, dict):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
    rid = req.get("id")
    method = str(req.get("method") or "")
    raw_params = req.get("params")
    if raw_params is None:
        params: dict[str, Any] = {}
    elif isinstance(raw_params, dict):
        params = raw_params
    else:
        if "id" not in req:
            return None
        return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "Invalid params"}}
    if "id" not in req or method.startswith("notifications/"):
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": rid, "result": {}}
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "auditradar-mcp", "version": VERSION},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        raw_args = params.get("arguments")
        if raw_args is None:
            call_args: dict[str, Any] = {}
        elif isinstance(raw_args, dict):
            call_args = raw_args
        else:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "Invalid tool arguments"}}
        try:
            res = call_tool(str(params.get("name") or ""), call_args)
            return {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {"content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False, indent=2)}]},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {"isError": True, "content": [{"type": "text", "text": str(exc)}]},
            }
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def main() -> int:
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except json.JSONDecodeError:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_rpc(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
