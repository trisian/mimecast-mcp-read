"""Mimecast MCP Read - read-only Mimecast API 2.0 access for Claude (metadata only).

Auth to Mimecast: OAuth2 client_credentials (POST /oauth/token, form-urlencoded) with MIMECAST_CLIENT_ID /
MIMECAST_CLIENT_SECRET (Container App secrets). Token cached until expires_in minus a margin; one re-auth on 401.
Auth for Claude: static Bearer (env MCP_API_KEY), raw token, constant-time compare (asgi.py). The Mimecast secret is
never part of the Claude header.

Method policy (enforced centrally in _mc_request):
  * GET   - any path relative to the API base that passes validate_path and the write-word blocklist.
  * POST  - ONLY the exact read/search paths in POST_READ_ALLOWLIST (bodies are built by the tools, never by the caller).
  * POST /oauth/token - only from _fetch_token.
  * Everything else (PUT/PATCH/DELETE/other POSTs) is refused before any network call.
Endpoints confirmed against the Mimecast API 2.0 OpenAPI specs published on developer.services.mimecast.com
(Email Security Cloud Gateway, Audit Events, Security Events). No API 1.0 HMAC, no Incydr.
"""
import asyncio
import datetime as dt
import json
import logging
import os
import re
import time
import urllib.parse
from typing import Any, Optional

import httpx
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError

VERSION = "1.0.0"
MC_BASE = os.environ.get("MIMECAST_BASE_URL", "https://api.services.mimecast.com").strip().rstrip("/")
MC_CLIENT_ID = os.environ.get("MIMECAST_CLIENT_ID", "").strip()
MC_CLIENT_SECRET = os.environ.get("MIMECAST_CLIENT_SECRET", "").strip()
MCP_API_KEY = os.environ.get("MCP_API_KEY", "").strip()
SERVER_NAME = os.environ.get("MIMECAST_SERVER_NAME", "Mimecast MCP Read").strip() or "Mimecast MCP Read"
TENANT_LABEL = os.environ.get("MIMECAST_TENANT_LABEL", "").strip() or None   # e.g. "Carico"; display only

TOKEN_PATH = "/oauth/token"
POST_READ_ALLOWLIST = frozenset({
    "/api/message-finder/search",            # Cloud Gateway: message tracking search
    "/api/message-finder/get-message-info",  # Cloud Gateway: message info (metadata kept, bodies redacted)
    "/api/gateway/get-hold-message-list",    # Cloud Gateway: held messages
    "/api/gateway/get-hold-summary-list",    # Cloud Gateway: held summary by reason
    "/api/ttp/url/get-logs",                 # Security Events: URL Protect logs
    "/api/audit/get-audit-events",           # Audit Events
    "/api/audit/get-categories",             # Audit Events: categories
    "/api/gateway/get-held-release-logs",    # Audit Events: held release/reject log (read)
    "/api/gateway/get-rejections",           # Audit Events: rejection log (read)
})
# Read-only policy-definition / config reads (exact paths, confirmed in the Mimecast API 2.0 specs). Reachable only via
# mimecast_policy_read. The matching create/update/delete paths are NOT listed and stay refused.
POLICY_READ_PATHS = frozenset({
    "/api/policy/blockedsenders/get-policy",            # Gateway | Policies | Read
    "/api/policy/antispoofing-bypass/get-policy",       # Gateway | Policies | Read
    "/api/policy/webwhiteurl/get-policy-with-targets",  # Web Security | Policies | Read
    "/api/ttp/url/get-all-managed-urls",                # URL Protection | Read
    "/api/ttp/impersonation/get-logs",                  # Monitoring | Impersonation Protection | Read
})
POST_READ_ALLOWLIST = POST_READ_ALLOWLIST | POLICY_READ_PATHS
# Words that indicate a write/action endpoint. Applied to every GET path (the POST allowlist is exact-match only).
# The path is split into words on / - _ . and camelCase; a word matching (or starting with) one of these is refused.
_BLOCK_WORDS = ("release", "reject", "permit", "block", "polic", "create", "update", "delete", "remove", "send",
                "upload", "restore", "remediat", "export", "import", "onboard", "bulk", "copy", "sync", "decode",
                "oauth", "token", "subscription", "add", "set", "test", "hold", "purge", "revoke", "rotate", "reset")
_BLOCK_EXCEPTIONS = ("sender", "senders", "settings", "address", "addresses")


def _blocked(path: str) -> Optional[str]:
    words = re.split(r"[/\-_.]+", re.sub(r"([a-z])([A-Z])", r"\1-\2", urllib.parse.unquote(path)))
    for w in (x.lower() for x in words if x):
        if w in _BLOCK_EXCEPTIONS:
            continue
        for b in _BLOCK_WORDS:
            if w.startswith(b) and not (b == "add" and w.startswith("addr")) and not (b == "set" and w.startswith("setting")):
                return w
    return None


TIMEOUT = float(os.environ.get("MIMECAST_TIMEOUT", "40"))
MAX_RETRIES = 4
MAX_RETRY_WAIT = 30.0
TOKEN_MARGIN = 120          # seconds subtracted from expires_in
PAGE_SIZE = 100
MAX_PAGES = 10
DEFAULT_MAX_CHARS = 20000
HARD_MAX_CHARS = 120000

log = logging.getLogger("mimecast-mcp-read")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

mcp = FastMCP(SERVER_NAME)

_transport: Optional[httpx.AsyncBaseTransport] = None   # unit-test hook
_sleep = asyncio.sleep
_token: dict = {"value": None, "exp": 0.0}
_token_lock = asyncio.Lock()


class MimecastError(Exception):
    pass


# ------------------------------------------------------------------ redaction
_SECRET_KEY_RE = re.compile(r"(pass(word|wd|phrase)?|secret|token|api[_-]?key|apikey|private[_-]?key|credential|"
                            r"authorization|bearer|cookie|session[_-]?id|signature|client[_-]?id)", re.I)
_SAFE_KEYS = {"pagetoken", "next", "previous"}
_BODY_KEYS = {"htmlbody", "textbody", "body", "content", "rawcontent", "messagebody", "emailbody", "filecontent",
              "attachmentcontent", "base64", "mimecontent", "html", "text", "raw", "data64", "messagecontent",
              "bodypreview", "snippet", "preview"}


def _scrub_str(s: str) -> str:
    for sec in (MC_CLIENT_SECRET, MC_CLIENT_ID, MCP_API_KEY, _token.get("value")):
        if sec and len(sec) >= 8 and sec in s:
            s = s.replace(sec, "[REDACTED]")
    return s


def redact(obj: Any) -> Any:
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in _BODY_KEYS and v not in (None, "", [], {}):
                out[k] = "[CONTENT REDACTED]"
            elif kl not in _SAFE_KEYS and _SECRET_KEY_RE.search(kl) and not isinstance(v, (dict, list, bool)) and v not in (None, ""):
                out[k] = "[REDACTED]"
            else:
                out[k] = redact(v)
        return out
    if isinstance(obj, list):
        return [redact(x) for x in obj]
    if isinstance(obj, str):
        return _scrub_str(obj)
    return obj


# ------------------------------------------------------------------ path validation
def validate_path(path: str) -> str:
    if not isinstance(path, str) or not path.strip():
        raise MimecastError("path is required")
    p = path.strip()
    low = urllib.parse.unquote(urllib.parse.unquote(p)).lower()
    if "://" in low or low.startswith("http") or low.startswith("//"):
        raise MimecastError("Full URLs are not allowed; pass a path relative to the API base, e.g. /identity/whoami")
    if not p.startswith("/"):
        raise MimecastError("Path must start with '/'")
    if ".." in low or "//" in low or "\\" in low:
        raise MimecastError("Path must not contain '..', '//' or backslashes")
    if any(c in p for c in "?#") or any(ord(c) < 33 for c in p):
        raise MimecastError("Pass query parameters via 'query', not in the path; no whitespace/control characters")
    return p


def _check_allowed(method: str, path: str) -> None:
    if method == "POST":
        if path not in POST_READ_ALLOWLIST:
            raise MimecastError(f"POST {path} refused: only allowlisted read/search endpoints may be POSTed")
        return
    if method != "GET":
        raise MimecastError(f"Method {method} refused: this MCP is read-only")
    w = _blocked(path)
    if w:
        raise MimecastError(f"GET {path} refused: path word '{w}' matches the write/action blocklist")


# ------------------------------------------------------------------ HTTP
def _retry_wait(resp: httpx.Response, attempt: int) -> float:
    ra = resp.headers.get("retry-after")
    if ra:
        try:
            return max(0.0, min(float(ra), MAX_RETRY_WAIT))
        except ValueError:
            pass
    rr = resp.headers.get("x-ratelimit-reset")
    if rr:
        try:
            v = float(rr)
            return max(0.0, min(v / 1000.0 if v > 1000 else v, MAX_RETRY_WAIT))
        except ValueError:
            pass
    return float(min(2 ** attempt, MAX_RETRY_WAIT))


def _parse_json(resp: httpx.Response, label: str) -> Any:
    st = resp.status_code
    if 300 <= st < 400:
        raise MimecastError(f"Mimecast returned redirect {st} for {label}; treated as an error")
    ct = (resp.headers.get("content-type") or "").lower()
    body = resp.text
    if "html" in ct or body.lstrip()[:15].lower().startswith(("<!doctype", "<html")):
        raise MimecastError(f"Mimecast returned HTML (status {st}) for {label}; treated as an error")
    if "json" not in ct:
        raise MimecastError(f"Mimecast returned non-JSON content-type '{ct[:60]}' (status {st}) for {label}")
    try:
        return resp.json()
    except Exception:
        raise MimecastError(f"Mimecast returned an unparseable JSON body for {label}")


def _fail_text(j: Any) -> str:
    msgs = []
    if isinstance(j, dict):
        for f in (j.get("fail") or []):
            if not isinstance(f, dict):
                continue
            for e in (f.get("errors") or []):
                msgs.append(f"{e.get('code')}: {e.get('message')}")
            if f.get("code") or f.get("message"):
                msgs.append(f"{f.get('code')}: {f.get('message')}")
            if f.get("code") == "app_forbidden":
                msgs.append("hint: the Mimecast API application lacks the product/permission for this endpoint "
                            "(e.g. Gateway | Policies | Read); no whitelist refusal")
        for k in ("error_description", "error", "message", "detail", "title"):
            if j.get(k) and isinstance(j.get(k), str):
                msgs.append(j[k])
        meta = j.get("meta") or {}
        if isinstance(meta, dict) and meta.get("status") and not msgs:
            msgs.append(f"meta.status {meta.get('status')}")
    return _scrub_str("; ".join(msgs))[:500]


def _client() -> httpx.AsyncClient:
    kw = {"timeout": TIMEOUT, "follow_redirects": False}
    if _transport is not None:
        kw["transport"] = _transport
    return httpx.AsyncClient(**kw)


async def _fetch_token(force: bool = False) -> str:
    async with _token_lock:
        if not force and _token["value"] and time.time() < _token["exp"]:
            return _token["value"]
        if not (MC_CLIENT_ID and MC_CLIENT_SECRET):
            raise MimecastError("MIMECAST_CLIENT_ID / MIMECAST_CLIENT_SECRET are not configured on the server")
        form = {"grant_type": "client_credentials", "client_id": MC_CLIENT_ID, "client_secret": MC_CLIENT_SECRET}
        async with _client() as c:
            for attempt in range(1, MAX_RETRIES + 1):
                try:
                    resp = await c.post(MC_BASE + TOKEN_PATH, data=form, headers={"Accept": "application/json"})
                except httpx.HTTPError as e:
                    if attempt == MAX_RETRIES:
                        raise MimecastError(f"Token request failed: {type(e).__name__}")
                    await _sleep(min(2 ** attempt, MAX_RETRY_WAIT))
                    continue
                log.info("POST %s status=%s attempt=%d", TOKEN_PATH, resp.status_code, attempt)
                if resp.status_code in (429, 502, 503, 504) and attempt < MAX_RETRIES:
                    await _sleep(_retry_wait(resp, attempt))
                    continue
                break
        j = _parse_json(resp, TOKEN_PATH)
        if resp.status_code != 200 or not isinstance(j, dict) or not j.get("access_token"):
            raise MimecastError(f"Token request failed ({resp.status_code}): {_fail_text(j) or 'no access_token'}")
        try:
            ttl = float(j.get("expires_in") or 1800)
        except (TypeError, ValueError):
            ttl = 1800.0
        _token["value"] = j["access_token"]
        _token["exp"] = time.time() + max(60.0, ttl - TOKEN_MARGIN)
        return _token["value"]


async def _mc_request(method: str, path: str, *, body: Any = None, params: Any = None) -> dict:
    """The only function that calls Mimecast data endpoints. Enforces the method policy."""
    method = str(method)
    path = validate_path(path)
    _check_allowed(method, path)
    reauthed = False
    async with _client() as c:
        attempt = 0
        while True:
            attempt += 1
            tok = await _fetch_token()
            headers = {"Authorization": f"Bearer {tok}", "Accept": "application/json"}
            try:
                if method == "POST":
                    resp = await c.post(MC_BASE + path, json=body if body is not None else {"data": []}, headers=headers)
                else:
                    resp = await c.get(MC_BASE + path, params=params, headers=headers)
            except httpx.HTTPError as e:
                if attempt >= MAX_RETRIES:
                    raise MimecastError(f"Mimecast request failed: {type(e).__name__}")
                await _sleep(min(2 ** attempt, MAX_RETRY_WAIT))
                continue
            st = resp.status_code
            log.info("%s %s status=%s attempt=%d", method, path, st, attempt)
            if st == 401 and not reauthed:
                reauthed = True
                await _fetch_token(force=True)
                continue
            if st in (429, 502, 503, 504) and attempt < MAX_RETRIES:
                await _sleep(_retry_wait(resp, attempt))
                continue
            j = _parse_json(resp, path)
            if st == 429:
                raise MimecastError("Mimecast rate limit (429) persisted after retries")
            if st < 200 or st >= 300:
                raise MimecastError(f"Mimecast error {st} for {path}: {_fail_text(j)}")
            if not isinstance(j, (dict, list)):
                raise MimecastError(f"Unexpected Mimecast response shape for {path}")
            if isinstance(j, dict) and j.get("fail"):
                raise MimecastError(f"Mimecast reported failure for {path}: {_fail_text(j)}")
            return j if isinstance(j, dict) else {"data": j}


async def _post_paged(path: str, item: dict, max_items: int) -> tuple[list, dict]:
    """POST a read endpoint with Mimecast meta.pagination, following 'next' until max_items or MAX_PAGES."""
    rows: list = []
    token = None
    pages = 0
    total = None
    while pages < MAX_PAGES and len(rows) < max_items:
        pag = {"pageSize": min(PAGE_SIZE, max(1, max_items - len(rows)))}
        if token:
            pag["pageToken"] = token
        j = await _mc_request("POST", path, body={"meta": {"pagination": pag}, "data": [item]})
        pages += 1
        rows.extend(j.get("data") or [])
        mp = ((j.get("meta") or {}).get("pagination") or {})
        total = mp.get("totalCount", total)
        token = mp.get("next")
        if not token:
            break
    return rows, {"pages": pages, "more_available": bool(token), "total_count": total}


async def _guard(coro):
    try:
        return await coro
    except MimecastError as e:
        raise ToolError(str(e))


# ------------------------------------------------------------------ helpers
def _mc_date(v: Optional[str], default: dt.datetime) -> str:
    if v:
        s = v.strip().replace("Z", "+00:00")
        try:
            d = dt.datetime.fromisoformat(s)
        except ValueError:
            try:
                d = dt.datetime.strptime(v.strip(), "%Y-%m-%dT%H:%M:%S%z")
            except ValueError:
                raise MimecastError(f"Invalid date '{v}'; use ISO 8601, e.g. 2026-12-10T00:00:00Z")
        if d.tzinfo is None:
            d = d.replace(tzinfo=dt.timezone.utc)
    else:
        d = default
    return d.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+0000")


def _range(from_date, to_date, default_hours=24):
    now = dt.datetime.now(dt.timezone.utc)
    return _mc_date(from_date, now - dt.timedelta(hours=default_hours)), _mc_date(to_date, now)


def _addr(x: Any) -> Optional[str]:
    if isinstance(x, dict):
        return x.get("emailAddress") or x.get("displayableName")
    return x if isinstance(x, str) else None


def _addrs(x: Any) -> list:
    if isinstance(x, list):
        return [a for a in (_addr(i) for i in x) if a]
    a = _addr(x)
    return [a] if a else []


def _cap(obj: Any, max_chars: int = DEFAULT_MAX_CHARS) -> Any:
    max_chars = max(1000, min(int(max_chars or DEFAULT_MAX_CHARS), HARD_MAX_CHARS))
    s = json.dumps(obj, default=str)
    if len(s) <= max_chars:
        return obj
    return {"truncated": True, "original_chars": len(s), "max_chars": max_chars,
            "note": f"Response truncated; narrow the query, lower limit, or raise max_chars (hard cap {HARD_MAX_CHARS}).",
            "partial_json": s[:max_chars]}


def _fit(result: dict, key: str, max_chars: int = DEFAULT_MAX_CHARS) -> dict:
    """Keep the summary fields; drop rows from the end of result[key] until the JSON fits max_chars."""
    max_chars = max(1000, min(int(max_chars or DEFAULT_MAX_CHARS), HARD_MAX_CHARS))
    rows = result.get(key) or []
    if len(json.dumps(result, default=str)) <= max_chars:
        return result
    lo, hi = 0, len(rows)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        trial = {**result, key: rows[:mid]}
        if len(json.dumps(trial, default=str)) <= max_chars - 200:
            lo = mid
        else:
            hi = mid - 1
    out = {**result, key: rows[:lo]}
    out["returned"] = lo
    out["size_truncated"] = {"rows_dropped": len(rows) - lo, "max_chars": max_chars,
                             "note": "Rows dropped to fit max_chars; narrow the filter or raise max_chars."}
    return out


def _lim(limit: int, hi: int = 500) -> int:
    return max(1, min(int(limit or 50), hi))


def _subj(s: Any, include_subject: bool) -> Any:
    if not include_subject:
        return None if s is None else "[omitted]"
    return (s[:200] + "…") if isinstance(s, str) and len(s) > 200 else s


# ------------------------------------------------------------------ tools
@mcp.tool()
async def search_messages(sender: Optional[str] = None, recipient: Optional[str] = None, subject: Optional[str] = None,
                          from_date: Optional[str] = None, to_date: Optional[str] = None,
                          status: Optional[list[str]] = None, route: Optional[list[str]] = None,
                          message_id: Optional[str] = None, include_subject: bool = True, limit: int = 50,
                          max_chars: int = DEFAULT_MAX_CHARS) -> dict:
    """Message tracking search (Message Finder): POST /api/message-finder/search. Default window: last 24h (UTC).
    Mimecast requires at least one of sender, recipient, subject or message_id. Filters: sender, recipient, subject, status (e.g. held, delivery, bounced, rejected), route (inbound/outbound/
    internal/external/all), message_id. Returns metadata only (id, status, route, times, sender, recipients, subject,
    attachment flag, spam verdict); never bodies. Use get_message(id) for details."""
    async def go():
        if not any(x and x.strip() for x in (sender, recipient, subject, message_id)):
            raise MimecastError("Mimecast Message Finder needs at least one of sender, recipient, subject or message_id "
                                "(an address or domain works for sender/recipient)")
        start, end = _range(from_date, to_date)
        item: dict = {"start": start, "end": end, "searchReason": "Claude MCP Read - message search"}
        adv = {k: v.strip() for k, v in (("from", sender), ("to", recipient), ("subject", subject)) if v and v.strip()}
        if adv:
            item["advancedTrackAndTraceOptions"] = adv
        if status:
            item["status"] = status
        if route:
            item["route"] = route
        if message_id:
            item["messageId"] = message_id.strip()
        j = await _mc_request("POST", "/api/message-finder/search", body={"data": [item]})
        emails = []
        for d in (j.get("data") or []):
            emails.extend(d.get("trackedEmails") or [])
        n = _lim(limit)
        rows = [redact({"id": e.get("id"), "status": e.get("status"), "route": e.get("route"), "received": e.get("received"),
                        "sent": e.get("sent"), "from_envelope": _addr(e.get("fromEnv")), "from_header": _addr(e.get("fromHdr")),
                        "to": _addrs(e.get("to"))[:20], "subject": _subj(e.get("subject"), include_subject),
                        "attachments": e.get("attachments"), "spam_verdict": e.get("spamVerdict"),
                        "detection_level": e.get("detectionLevel"), "sender_ip": e.get("senderIP")}) for e in emails[:n]]
        by_status: dict = {}
        for e in emails:
            by_status[e.get("status") or "unknown"] = by_status.get(e.get("status") or "unknown", 0) + 1
        return _fit({"window": {"start": start, "end": end}, "total": len(emails), "returned": len(rows),
                     "truncated": len(emails) > n, "by_status": by_status, "messages": rows}, "messages", max_chars)
    return await _guard(go())


@mcp.tool()
async def list_held_messages(from_date: Optional[str] = None, to_date: Optional[str] = None,
                             search_field: Optional[str] = None, search_value: Optional[str] = None,
                             admin: bool = True, summary: bool = False, include_subject: bool = True,
                             limit: int = 100, max_chars: int = DEFAULT_MAX_CHARS) -> dict:
    """Held messages queue: POST /api/gateway/get-hold-message-list (paged). Default window: last 7 days.
    search_field: all, subject, sender, recipient, reasonCode, senderIP (with search_value). admin=true lists the
    whole account's held queue. summary=true instead returns counts per hold reason (POST /api/gateway/get-hold-summary-list).
    Read-only: this MCP cannot release or reject."""
    async def go():
        if summary:
            j = await _mc_request("POST", "/api/gateway/get-hold-summary-list", body={"data": []})
            rows = [redact({k: r.get(k) for k in ("policyInfo", "numberOfItems") if k in r} or r) for r in (j.get("data") or [])]
            return _cap({"summary": rows, "reasons": len(rows),
                         "total_held": sum(int(r.get("numberOfItems") or 0) for r in rows if isinstance(r, dict))}, max_chars)
        start, end = _range(from_date, to_date, default_hours=24 * 7)
        item: dict = {"admin": bool(admin), "start": start, "end": end}
        if search_field or search_value:
            if search_field not in ("all", "subject", "sender", "recipient", "reasonCode", "senderIP") or not search_value:
                raise MimecastError("search_field must be one of all, subject, sender, recipient, reasonCode, senderIP, with search_value")
            item["searchBy"] = {"fieldName": search_field, "value": search_value}
        n = _lim(limit, 1000)
        data, meta = await _post_paged("/api/gateway/get-hold-message-list", item, n)
        by_reason: dict = {}
        for m in data:
            r = m.get("reasonCode") or m.get("reason") or "unknown"
            by_reason[r] = by_reason.get(r, 0) + 1
        rows = [redact({"id": m.get("id"), "received": m.get("dateReceived"), "from": _addr(m.get("from")),
                        "from_header": _addr(m.get("fromHeader")), "to": _addr(m.get("to")),
                        "subject": _subj(m.get("subject"), include_subject), "reason": m.get("reason"),
                        "reason_code": m.get("reasonCode"), "policy": m.get("policyInfo"), "route": m.get("route"),
                        "size": m.get("size"), "has_attachments": m.get("hasAttachments")}) for m in data[:n]]
        return _fit({"window": {"start": start, "end": end}, "returned": len(rows), **meta, "by_reason": by_reason,
                     "held_messages": rows}, "held_messages", max_chars)
    return await _guard(go())


@mcp.tool()
async def get_message(id: str, max_chars: int = DEFAULT_MAX_CHARS) -> dict:
    """Message details, METADATA ONLY: POST /api/message-finder/get-message-info. Returns subject, envelope/header
    sender, recipients, times, route, status, attachment names/types/sizes/hashes/verdicts, SPF/DKIM/DMARC results,
    spam verdict and retention dates. Bodies (text/html) and attachment content are always redacted."""
    async def go():
        mid = (id or "").strip()
        if not mid or len(mid) > 2000:
            raise MimecastError("id is required (from search_messages)")
        j = await _mc_request("POST", "/api/message-finder/get-message-info", body={"data": [{"id": mid}]})
        d = (j.get("data") or [{}])[0]
        mi = ((d.get("recipientInfo") or {}).get("messageInfo") or {})
        sp = d.get("spamInfo") or {}
        spd = sp.get("spamProcessingDetail") or {}
        ri = d.get("retentionInfo") or {}
        out = {
            "id": d.get("id"), "status": d.get("status"),
            "subject": mi.get("subject"), "from_envelope": mi.get("fromEnvelope"), "from_header": mi.get("fromHeader"),
            "to": mi.get("to"), "cc": mi.get("cc"), "sent": mi.get("sent"), "processed": mi.get("processed"),
            "route": mi.get("route"),
            "attachments": [{k: a.get(k) for k in ("filename", "contentType", "extension", "size", "verdict", "sha256", "md5", "scanDate")}
                            for a in (mi.get("attachments") or []) if isinstance(a, dict)],
            "body": "[CONTENT REDACTED - metadata only]",
            "spam": {"score": sp.get("spamScore"), "detection_level": sp.get("detectionLevel"),
                     "verdict": (spd.get("verdict") or {}).get("decision"), "risk": (spd.get("verdict") or {}).get("risk"),
                     **{k: (spd.get(k) or {}).get("allow") for k in ("spf", "dkim", "dmarc", "rbl", "managedSender", "permittedSender") if isinstance(spd.get(k), dict)}},
            "retention": {"current_purge_date": ri.get("currentPurgeDate"), "original_purge_date": ri.get("originalPurgeDate"),
                          "legal_holds": len(ri.get("litigationHoldInfo") or [])},
            "delivered_message_keys": sorted((d.get("deliveredMessage") or {}).keys()) if isinstance(d.get("deliveredMessage"), dict) else None,
        }
        return _cap({"message": redact(out)}, max_chars)
    return await _guard(go())


@mcp.tool()
async def list_url_events(from_date: Optional[str] = None, to_date: Optional[str] = None, scan_result: str = "all",
                          route: str = "all", oldest_first: bool = False, include_subject: bool = False,
                          limit: int = 100, max_chars: int = DEFAULT_MAX_CHARS) -> dict:
    """Security Events - URL Protect click logs: POST /api/ttp/url/get-logs (paged). Default window: last 24h.
    scan_result: all, clean, malicious, suspicious. route: all, internal, outbound, inbound.
    Returns date, user, sender, URL, action, scan result, category, route (subject omitted unless include_subject)."""
    async def go():
        if scan_result not in ("all", "clean", "malicious", "suspicious"):
            raise MimecastError("scan_result must be all, clean, malicious or suspicious")
        if route not in ("all", "internal", "outbound", "inbound"):
            raise MimecastError("route must be all, internal, outbound or inbound")
        start, end = _range(from_date, to_date)
        item = {"from": start, "to": end, "scanResult": scan_result, "route": route, "oldestFirst": bool(oldest_first)}
        n = _lim(limit, 1000)
        data, meta = await _post_paged("/api/ttp/url/get-logs", item, n)
        logs = []
        for d in data:
            logs.extend(d.get("clickLogs") or [])
        by_result: dict = {}
        for l in logs:
            by_result[l.get("scanResult") or "unknown"] = by_result.get(l.get("scanResult") or "unknown", 0) + 1
        rows = [redact({"date": l.get("date"), "user": l.get("userEmailAddress"), "from": l.get("fromUserEmailAddress"),
                        "url": (l.get("url") or "")[:500], "action": l.get("action"), "scan_result": l.get("scanResult"),
                        "category": l.get("category"), "route": l.get("route"), "admin_override": l.get("adminOverride"),
                        "user_override": l.get("userOverride"), "ttp_definition": l.get("ttpDefinition"),
                        "message_id": l.get("messageId"), "subject": _subj(l.get("subject"), include_subject)}) for l in logs[:n]]
        return _fit({"window": {"start": start, "end": end}, "total_returned_by_api": len(logs), "returned": len(rows),
                     **meta, "by_scan_result": by_result, "url_events": rows}, "url_events", max_chars)
    return await _guard(go())


@mcp.tool()
async def list_audit_events(from_date: Optional[str] = None, to_date: Optional[str] = None,
                            source: str = "audit", categories: Optional[list[str]] = None, query: Optional[str] = None,
                            held_status: Optional[str] = None, list_categories: bool = False, include_subject: bool = False,
                            limit: int = 100, max_chars: int = DEFAULT_MAX_CHARS) -> dict:
    """Audit Events (read-only). Default window: last 24h.
    source='audit'        -> POST /api/audit/get-audit-events (optional categories, free-text query).
    source='held_release' -> POST /api/gateway/get-held-release-logs: admin release/reject actions on held mail;
                             held_status 'released' or 'rejected' filters it.
    source='rejections'   -> POST /api/gateway/get-rejections: messages rejected at the gateway.
    list_categories=true returns the audit category list (POST /api/audit/get-categories) instead."""
    async def go():
        if list_categories:
            j = await _mc_request("POST", "/api/audit/get-categories", body={"data": []})
            return _cap({"categories": redact(j.get("data") or [])}, max_chars)
        start, end = _range(from_date, to_date)
        n = _lim(limit, 1000)
        if source == "audit":
            item: dict = {"startDateTime": start, "endDateTime": end}
            if categories:
                item["categories"] = categories
            if query:
                item["query"] = query
            data, meta = await _post_paged("/api/audit/get-audit-events", item, n)
            by_cat: dict = {}
            for e in data:
                by_cat[e.get("category") or "unknown"] = by_cat.get(e.get("category") or "unknown", 0) + 1
            rows = [redact({"id": e.get("id"), "time": e.get("eventTime"), "category": e.get("category"),
                            "type": e.get("auditType"), "info": (e.get("eventInfo") or "")[:500]}) for e in data[:n]]
            return _fit({"source": source, "window": {"start": start, "end": end}, "returned": len(rows), **meta,
                         "by_category": by_cat, "events": rows}, "events", max_chars)
        if source == "held_release":
            item = {"start": start, "end": end}
            if held_status:
                if held_status not in ("released", "rejected"):
                    raise MimecastError("held_status must be 'released' or 'rejected'")
                item["filterBy"] = [{"fieldName": "status", "value": held_status}]
            data, meta = await _post_paged("/api/gateway/get-held-release-logs", item, n)
            logs = []
            for d in data:
                logs.extend(d.get("heldReleaseLogs") or [])
            rows = [redact({"id": l.get("id"), "status": l.get("status"), "released": l.get("released"),
                            "operator": _addr(l.get("operator")), "from": _addr(l.get("fromEnv")), "to": _addrs(l.get("to"))[:20],
                            "held_reason": l.get("heldReason"), "held_group": l.get("heldGroup"), "policy": l.get("policy"),
                            "reject_reason": l.get("rejectReason"), "route": l.get("route"),
                            "subject": _subj(l.get("subject"), include_subject)}) for l in logs[:n]]
            by_status: dict = {}
            for l in logs:
                by_status[l.get("status") or "unknown"] = by_status.get(l.get("status") or "unknown", 0) + 1
            return _fit({"source": source, "window": {"start": start, "end": end}, "returned": len(rows), **meta,
                         "by_status": by_status, "events": rows}, "events", max_chars)
        if source == "rejections":
            item = {"start": start, "end": end, "admin": True}
            data, meta = await _post_paged("/api/gateway/get-rejections", item, n)
            rows = [redact({k: (v[:300] if isinstance(v, str) else v) for k, v in r.items()
                            if str(k).lower() not in _BODY_KEYS and (include_subject or str(k).lower() != "subject")})
                    for r in data[:n] if isinstance(r, dict)]
            return _fit({"source": source, "window": {"start": start, "end": end}, "returned": len(rows), **meta,
                         "events": rows}, "events", max_chars)
        raise MimecastError("source must be 'audit', 'held_release' or 'rejections'")
    return await _guard(go())


@mcp.tool()
async def debug_config() -> dict:
    """Server configuration without secrets: API base URL, and whether the client ID, client secret and MCP Bearer are
    set (booleans only), plus the method policy."""
    return {"server": SERVER_NAME, "tenant_label": TENANT_LABEL, "version": VERSION, "api": "Mimecast API 2.0", "base_url": MC_BASE,
            "token_endpoint": TOKEN_PATH, "client_id_set": bool(MC_CLIENT_ID), "client_secret_set": bool(MC_CLIENT_SECRET),
            "mcp_bearer_set": bool(MCP_API_KEY), "token_cached": bool(_token["value"] and time.time() < _token["exp"]),
            "methods": {"GET": "any path passing validation and the write-word blocklist",
                        "POST": sorted(POST_READ_ALLOWLIST),
                        "POST_policy_read_subset (mimecast_policy_read)": sorted(POLICY_READ_PATHS)},
            "page_size": PAGE_SIZE, "max_pages": MAX_PAGES, "default_max_chars": DEFAULT_MAX_CHARS, "hard_max_chars": HARD_MAX_CHARS}


@mcp.tool()
async def mimecast_get(path: str, query: Optional[dict[str, Any]] = None, max_chars: int = DEFAULT_MAX_CHARS) -> dict:
    """Generic read-only GET against Mimecast API 2.0 (e.g. /identity/whoami, /email/cloud-gateway/v1/statistics,
    /threats/v1/stats/url-clicks, /siem/v1/events/cg). GET only - POST-based searches are available only through the
    dedicated tools. Path is relative to the API base; no full URLs, '..', '//' or query string in the path. Paths
    containing write/action words (release, reject, permit, block, policy, create, update, delete, remove, send, ...)
    are refused. Output is redacted (secrets, bodies) and capped."""
    async def go():
        p = validate_path(path)
        q = []
        for k, v in (query or {}).items():
            if not isinstance(k, str) or not re.match(r"^[A-Za-z0-9_\-\[\]\.]{1,64}$", k):
                raise MimecastError("Invalid query parameter name")
            for x in (v if isinstance(v, list) else [v]):
                if isinstance(x, (dict, list)):
                    raise MimecastError("Query values must be scalars or lists of scalars")
                q.append((k, "true" if x is True else "false" if x is False else str(x)))
        j = await _mc_request("GET", p, params=q or None)
        return _cap({"path": p, "response": redact(j)}, max_chars)
    return await _guard(go())


def _validate_policy_body(body: Any) -> dict:
    """Body must be a small JSON object with only 'data' (list of flat objects) and optional 'meta'."""
    if body is None:
        return {"data": []}
    if not isinstance(body, dict) or not set(body) <= {"data", "meta"}:
        raise MimecastError("body must be an object with only 'data' (list) and optional 'meta'")
    data = body.get("data", [])
    if not isinstance(data, list) or len(data) > 10 or not all(isinstance(x, dict) for x in data):
        raise MimecastError("body.data must be a list of up to 10 objects")
    if len(json.dumps(body)) > 4000:
        raise MimecastError("body too large (max 4000 chars)")
    return body


@mcp.tool()
async def mimecast_policy_read(path: str, body: Optional[dict[str, Any]] = None, max_chars: int = DEFAULT_MAX_CHARS) -> dict:
    """Read-only POST to an allowlisted Mimecast policy/config read endpoint. Allowed paths ONLY:
    /api/policy/blockedsenders/get-policy, /api/policy/antispoofing-bypass/get-policy,
    /api/policy/webwhiteurl/get-policy-with-targets, /api/ttp/url/get-all-managed-urls, /api/ttp/impersonation/get-logs.
    body defaults to {"data": []} (all definitions); pass {"data": [{"id": "<policy id>"}]} for one. For impersonation
    logs pass {"data": [{"from": "<RFC3339>", "to": "<RFC3339>"}]}. create/update/delete paths are always refused.
    A 403 'app_forbidden' means the Mimecast API app lacks the product/permission (e.g. Gateway | Policies | Read)."""
    async def go():
        p = validate_path(path)
        if p not in POLICY_READ_PATHS:
            raise MimecastError(f"POST {p} refused: not in the policy read whitelist {sorted(POLICY_READ_PATHS)}")
        b = _validate_policy_body(body)
        j = await _mc_request("POST", p, body=b)
        d = j.get("data") or []
        return _cap({"path": p, "items": len(d), "meta": redact(j.get("meta")), "data": redact(d)}, max_chars)
    return await _guard(go())
