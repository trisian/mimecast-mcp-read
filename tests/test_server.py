"""Offline unit tests for Mimecast MCP Read. HTTP mocked with httpx.MockTransport; dummy credentials only."""
import os, sys, json, asyncio, urllib.parse
os.environ.update(MIMECAST_CLIENT_ID="DUMMY-client-id-0001", MIMECAST_CLIENT_SECRET="DUMMY-client-secret-0002",
                  MCP_API_KEY="DUMMY-bearer-0003-TEST")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import httpx, pytest
import server as S
from fastmcp import Client

calls, state, sleeps = [], {}, []
TOK = "DUMMY-access-token-0004"


def handler(req: httpx.Request):
    calls.append(req)
    p = req.url.path
    mode = state.get(p)
    if p == "/oauth/token":
        state["token_calls"] = state.get("token_calls", 0) + 1
        if state.get("token_mode") == "bad":
            return httpx.Response(401, json={"error": "invalid_client", "error_description": "Bad client"})
        return httpx.Response(200, json={"access_token": TOK + str(state["token_calls"]), "token_type": "Bearer", "expires_in": 1800})
    if mode == "redirect": return httpx.Response(302, headers={"location": "https://x/"})
    if mode == "html": return httpx.Response(200, headers={"content-type": "text/html"}, text="<html>x</html>")
    if mode == "text": return httpx.Response(200, headers={"content-type": "text/plain"}, text="hi")
    if mode == "429once":
        state[p] = None
        return httpx.Response(429, headers={"retry-after": "4"}, json={"fail": []})
    if mode == "401once":
        state[p] = None
        return httpx.Response(401, json={"fail": [{"errors": [{"code": "token_expired", "message": "expired"}]}]})
    if mode == "403":
        return httpx.Response(403, json={"meta": {"status": 403}, "data": [], "fail": [{"errors": [{"code": "err_xdk_client_access_denied", "message": "Access denied", "retryable": False}]}]})
    body = json.loads(req.content or b"{}") if req.method == "POST" else None
    state.setdefault("bodies", {})[p] = body
    if p == "/api/message-finder/search":
        return httpx.Response(200, json={"meta": {"status": 200}, "data": [{"trackedEmails": [
            {"id": "m1", "status": "delivery", "route": "inbound", "fromEnv": {"emailAddress": "a@x.com"}, "to": [{"emailAddress": "b@y.com"}], "subject": "Hi"},
            {"id": "m2", "status": "held", "route": "inbound", "fromEnv": {"emailAddress": "c@x.com"}, "to": [], "subject": "Yo"}]}], "fail": []})
    if p == "/api/message-finder/get-message-info":
        return httpx.Response(200, json={"meta": {"status": 200}, "data": [{"id": "m1", "status": "delivered",
            "recipientInfo": {"messageInfo": {"subject": "Hi", "htmlBody": "<b>SECRET BODY</b>", "textBody": "SECRET BODY",
                                              "attachments": [{"filename": "a.pdf", "size": 10, "sha256": "abc", "content": "QUJD"}]}},
            "deliveredMessage": {"x": {"textBody": "SECRET BODY"}},
            "spamInfo": {"spamScore": 1, "spamProcessingDetail": {"spf": {"allow": True}, "verdict": {"decision": "allow"}}}}], "fail": []})
    if p == "/api/gateway/get-hold-message-list":
        pag = (body.get("meta") or {}).get("pagination") or {}
        if not pag.get("pageToken"):
            return httpx.Response(200, json={"meta": {"status": 200, "pagination": {"pageSize": 1, "totalCount": 2, "next": "P2"}},
                                             "data": [{"id": "h1", "reasonCode": "spam", "subject": "s", "from": {"emailAddress": "a@x"}}], "fail": []})
        return httpx.Response(200, json={"meta": {"status": 200, "pagination": {"pageSize": 1, "totalCount": 2}},
                                         "data": [{"id": "h2", "reasonCode": "policy", "subject": "s2"}], "fail": []})
    if p == "/api/gateway/get-hold-summary-list":
        return httpx.Response(200, json={"meta": {"status": 200}, "data": [{"policyInfo": "Spam", "numberOfItems": 3}], "fail": []})
    if p == "/api/ttp/url/get-logs":
        return httpx.Response(200, json={"meta": {"status": 200}, "data": [{"clickLogs": [{"url": "http://e", "scanResult": "clean", "subject": "subj"}]}], "fail": []})
    if p == "/api/audit/get-audit-events":
        return httpx.Response(200, json={"meta": {"status": 200}, "data": [{"id": "e1", "category": "authentication_logs", "eventInfo": "login", "auditType": "x"}], "fail": []})
    if p == "/api/gateway/get-held-release-logs":
        return httpx.Response(200, json={"meta": {"status": 200}, "data": [{"heldReleaseLogs": [{"id": "r1", "status": "released"}]}], "fail": []})
    if p in S.POLICY_READ_PATHS:
        if state.get("policy403"):
            return httpx.Response(403, json={"fail": [{"code": "app_forbidden", "message": "Forbidden to perform the requested operation."}]})
        return httpx.Response(200, json={"meta": {"status": 200}, "data": [{"id": "p1", "policy": {"description": "x", "enabled": True}}], "fail": []})
    if p == "/identity/whoami":
        return httpx.Response(200, json={"user": "u", "apiKey": "LEAKME", "client_secret": "LEAK2"})
    return httpx.Response(404, json={"fail": [{"errors": [{"code": "not_found", "message": "nf"}]}]})


async def fake_sleep(s): sleeps.append(s)
S._transport = httpx.MockTransport(handler)
S._sleep = fake_sleep


def call(name, args=None):
    async def go():
        async with Client(S.mcp) as c:
            return await c.call_tool(name, args or {}, raise_on_error=False)
    return asyncio.run(go())


def data(r): return json.loads(r.content[0].text)


def setup_function(_):
    calls.clear(); state.clear(); sleeps.clear(); S._token.update(value=None, exp=0.0)
    S._token_lock = asyncio.Lock()


def _no_secrets(t):
    for v in ("DUMMY-client-id-0001", "DUMMY-client-secret-0002", "DUMMY-bearer-0003-TEST", TOK):
        assert v not in t


def test_tools_list():
    async def go():
        async with Client(S.mcp) as c: return sorted(t.name for t in await c.list_tools())
    assert asyncio.run(go()) == sorted(["search_messages", "list_held_messages", "get_message", "list_url_events",
                                        "list_audit_events", "debug_config", "mimecast_get", "mimecast_policy_read"])


def test_token_form_and_cache():
    call("list_held_messages"); call("list_url_events")
    tok = [c for c in calls if c.url.path == "/oauth/token"]
    assert len(tok) == 1 and tok[0].method == "POST"
    assert tok[0].headers["content-type"].startswith("application/x-www-form-urlencoded")
    f = urllib.parse.parse_qs(tok[0].content.decode())
    assert f["grant_type"] == ["client_credentials"] and f["client_id"] == ["DUMMY-client-id-0001"]
    data_calls = [c for c in calls if c.url.path != "/oauth/token"]
    assert all(c.headers["authorization"] == "Bearer " + TOK + "1" for c in data_calls)


def test_reauth_once_on_401():
    state["/api/ttp/url/get-logs"] = "401once"
    r = call("list_url_events"); assert not r.is_error and state["token_calls"] == 2


def test_token_failure_is_error_without_secret():
    state["token_mode"] = "bad"; r = call("list_held_messages"); assert r.is_error and "Bad client" in r.content[0].text
    _no_secrets(r.content[0].text)


def test_method_policy():
    for m, p in [("PUT", "/x"), ("PATCH", "/x"), ("DELETE", "/x"), ("POST", "/api/gateway/hold-release"),
                 ("POST", "/api/gateway/hold-reject"), ("POST", "/api/email/send-email"), ("POST", "/oauth/token"),
                 ("post", "/api/message-finder/search"), ("GET", "/api/gateway/hold-release"),
                 ("GET", "/policy-management/cloud-gateway/v1/blocked-senders/policies")]:
        with pytest.raises(S.MimecastError):
            asyncio.run(S._mc_request(m, p))
    assert not calls


def test_search_messages_body_and_output():
    r = call("search_messages", {"sender": "a@x.com", "subject": "Hi"}); d = data(r)
    b = state["bodies"]["/api/message-finder/search"]["data"][0]
    assert b["advancedTrackAndTraceOptions"] == {"from": "a@x.com", "subject": "Hi"} and b["start"].endswith("+0000")
    assert d["total"] == 2 and d["by_status"] == {"delivery": 1, "held": 1}


def test_get_message_redacts_bodies():
    r = call("get_message", {"id": "m1"}); t = r.content[0].text
    assert not r.is_error and "SECRET BODY" not in t and "QUJD" not in t and "a.pdf" in t


def test_held_pagination_and_summary():
    d = data(call("list_held_messages"))
    assert d["returned"] == 2 and d["pages"] == 2 and d["by_reason"] == {"spam": 1, "policy": 1}
    d = data(call("list_held_messages", {"summary": True})); assert d["total_held"] == 3
    assert call("list_held_messages", {"search_field": "bogus", "search_value": "x"}).is_error


def test_url_events_and_audit():
    d = data(call("list_url_events")); assert d["returned"] == 1 and d["url_events"][0]["subject"] == "[omitted]"
    d = data(call("list_audit_events")); assert d["by_category"] == {"authentication_logs": 1}
    d = data(call("list_audit_events", {"source": "held_release", "held_status": "rejected"}))
    assert state["bodies"]["/api/gateway/get-held-release-logs"]["data"][0]["filterBy"] == [{"fieldName": "status", "value": "rejected"}]
    assert call("list_audit_events", {"source": "nope"}).is_error


def test_mimecast_get_rules_and_redaction():
    for p in ["https://api.services.mimecast.com/identity/whoami", "//x/y", "/a/../b", "/a//b", "/identity/whoami?x=1",
              "/%2e%2e/x", "identity/whoami", "/api/gateway/hold-release", "/api/email/send-email", "/x/delete-thing"]:
        assert call("mimecast_get", {"path": p}).is_error, p
    assert not [c for c in calls if c.url.path != "/oauth/token"]
    r = call("mimecast_get", {"path": "/identity/whoami"}); t = r.content[0].text
    assert not r.is_error and "LEAKME" not in t and "LEAK2" not in t
    assert all(c.method == "GET" for c in calls if c.url.path == "/identity/whoami")


def test_errors_3xx_html_nonjson_403():
    for mode in ("redirect", "html", "text", "403"):
        state.clear(); state["/api/ttp/url/get-logs"] = mode
        r = call("list_url_events"); assert r.is_error, mode; _no_secrets(r.content[0].text)
    assert "Access denied" in r.content[0].text


def test_429_backoff_honours_retry_after():
    state["/api/audit/get-audit-events"] = "429once"
    r = call("list_audit_events"); assert not r.is_error and 4.0 in sleeps


def test_debug_config_booleans_only():
    r = call("debug_config"); d = data(r); _no_secrets(r.content[0].text)
    assert d["client_id_set"] and d["client_secret_set"] and d["mcp_bearer_set"]


def test_cap():
    big = {"x": "y" * 500000}; out = S._cap(big, 10**9); assert len(json.dumps(out)) < 130000 and out["truncated"]


def test_asgi_auth():
    from starlette.testclient import TestClient
    import asgi
    with TestClient(asgi.app) as c:
        assert c.get("/healthz").status_code == 200
        assert c.post("/mcp", json={}).status_code == 401
        assert c.post("/mcp", json={}, headers={"Authorization": "Bearer wrong"}).status_code == 401
        r = c.post("/mcp", headers={"Authorization": "Bearer DUMMY-bearer-0003-TEST", "Accept": "application/json, text/event-stream"},
                   json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}})
        assert r.status_code == 200


def test_search_requires_filter_and_fit_drops_rows():
    r = call("search_messages"); assert r.is_error and "at least one" in r.content[0].text
    rows = [{"i": i, "pad": "z" * 200} for i in range(500)]
    out = S._fit({"returned": 500, "rows": rows}, "rows", 5000)
    assert len(json.dumps(out)) <= 5000 and out["size_truncated"]["rows_dropped"] > 0 and out["returned"] == len(out["rows"])


def test_default_name_and_label():
    d = data(call("debug_config")); assert d["server"] == "Mimecast MCP Read" and d["tenant_label"] is None


NEW_POLICY = ["/api/policy/blockedsenders/get-policy", "/api/policy/antispoofing-bypass/get-policy",
              "/api/policy/webwhiteurl/get-policy-with-targets", "/api/ttp/url/get-all-managed-urls", "/api/ttp/impersonation/get-logs"]
WRITE_POLICY = ["/api/policy/blockedsenders/create-policy", "/api/policy/blockedsenders/update-policy",
                "/api/policy/blockedsenders/delete-policy", "/api/policy/antispoofing-bypass/create-policy",
                "/api/policy/antispoofing-bypass/update-policy", "/api/policy/antispoofing-bypass/delete-policy",
                "/api/policy/webwhiteurl/update-policy-with-targets", "/api/policy/webwhiteurl/create-policy-with-targets",
                "/api/policy/webwhiteurl/delete-policy-with-targets", "/api/ttp/url/create-managed-url",
                "/api/ttp/url/delete-managed-url", "/api/managedsender/permit-or-block-sender", "/api/gateway/hold-release",
                "/api/gateway/hold-reject"]


def test_new_policy_paths_allowed():
    for p in NEW_POLICY:
        assert p in S.POST_READ_ALLOWLIST
        r = call("mimecast_policy_read", {"path": p}); assert not r.is_error, p
        assert data(r)["items"] == 1
    assert all(c.method == "POST" for c in calls if c.url.path in NEW_POLICY)


def test_policy_403_is_clear_error():
    state["policy403"] = True
    r = call("mimecast_policy_read", {"path": NEW_POLICY[0]}); assert r.is_error and "app_forbidden" in r.content[0].text


def test_write_policy_paths_refused_everywhere():
    for p in WRITE_POLICY:
        assert p not in S.POST_READ_ALLOWLIST
        with pytest.raises(S.MimecastError):
            asyncio.run(S._mc_request("POST", p, body={"data": []}))
        with pytest.raises(S.MimecastError):
            asyncio.run(S._mc_request("GET", p))
        assert call("mimecast_policy_read", {"path": p}).is_error
        assert call("mimecast_get", {"path": p}).is_error
    assert not calls  # refused before any network call (no token request either)


def test_get_policy_block_still_holds():
    for p in NEW_POLICY[:3] + ["/policy-management/cloud-gateway/v1/blocked-senders/policies"]:
        r = call("mimecast_get", {"path": p}); assert r.is_error and "blocklist" in r.content[0].text
    assert not calls


def test_policy_read_body_validation():
    for b in ({"data": "x"}, {"evil": 1}, {"data": [1]}, {"data": [{}] * 11}, {"data": [{"x": "y" * 5000}]}):
        assert call("mimecast_policy_read", {"path": NEW_POLICY[0], "body": b}).is_error
    assert not calls


def test_debug_config_lists_full_whitelist():
    d = data(call("debug_config"))
    for p in NEW_POLICY + ["/api/message-finder/search", "/api/gateway/get-rejections"]:
        assert p in d["methods"]["POST"]
    assert len(d["methods"]["POST"]) == 14
