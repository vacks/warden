#!/usr/bin/env python3
"""End-to-end functional and performance suite for Warden.

The suite runs inside the `client` container on the Warden Docker network. It
uses the admin API to configure rules/policies, then drives HTTP(S), DNS, SSE
and WebSocket traffic through Warden and checks the captured audit data.

Results are written to /results/report.md and /results/results.json.
"""

from __future__ import annotations

import argparse
import asyncio
import concurrent.futures
import dataclasses
import json
import os
import socket
import statistics
import subprocess
import sys
import threading
import time
import traceback
import uuid
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote

import dns.exception
import dns.message
import dns.query
import dns.rdatatype
import httpx
import websocket

API = "http://warden:8443"
PROXY = "http://warden:8080"
ORIGIN = "http://origin:8080"
DNS_HOST = "warden"
DNS_PORT = 5353
DNS_ADDR = "127.0.0.1"
CA_PATH = Path("/tmp/warden-ca.pem")
RESULTS_DIR = Path("/results")
PREFIX = "e2e-"


class Skip(Exception):
    pass


@dataclasses.dataclass
class Result:
    category: str
    name: str
    status: str
    detail: str
    duration_ms: float


RESULTS: list[Result] = []
PERF: list[dict[str, Any]] = []
INFO: dict[str, Any] = {}


def check(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def run_case(category: str, name: str, func: Callable[[], str | None]) -> None:
    started = time.perf_counter()
    try:
        detail = func() or "ok"
        status = "PASS"
    except Skip as error:
        detail = str(error)
        status = "SKIP"
    except Exception as error:  # noqa: BLE001 - report every failure
        detail = f"{error}\n{traceback.format_exc(limit=3)}"
        status = "FAIL"
    duration = (time.perf_counter() - started) * 1000
    RESULTS.append(Result(category, name, status, detail, duration))
    print(f"[{status}] {category} :: {name} ({duration:.0f}ms) {detail.splitlines()[0] if detail else ''}")


class Api:
    def __init__(self) -> None:
        self.client = httpx.Client(base_url=API, trust_env=False, timeout=30)
        response = self.client.post(
            "/api/v1/auth/login",
            json={"username": "admin", "password": "admin"},
        )
        response.raise_for_status()

    def get(self, path: str, **kwargs: Any) -> httpx.Response:
        return self.client.get(path, **kwargs)

    def post(self, path: str, **kwargs: Any) -> httpx.Response:
        return self.client.post(path, **kwargs)

    def put(self, path: str, **kwargs: Any) -> httpx.Response:
        return self.client.put(path, **kwargs)

    def delete(self, path: str, **kwargs: Any) -> httpx.Response:
        return self.client.delete(path, **kwargs)

    def cookie_header(self) -> str:
        return "; ".join(f"{key}={value}" for key, value in self.client.cookies.items())

    def json(self, path: str) -> Any:
        response = self.get(path)
        response.raise_for_status()
        return response.json()


def wait_until(func: Callable[[], Any], timeout: float = 6.0, interval: float = 0.2) -> Any:
    deadline = time.monotonic() + timeout
    last: Any = None
    while time.monotonic() < deadline:
        try:
            value = func()
            if value:
                return value
        except Exception as error:  # noqa: BLE001
            last = error
        time.sleep(interval)
    if last:
        raise last
    raise AssertionError("condition was not met before timeout")


def clean_test_entities(api: Api) -> None:
    for rule in api.json("/api/v1/rules"):
        if rule["name"].startswith(PREFIX + "rule"):
            api.delete(f"/api/v1/rules/{rule['id']}")
    for group in api.json("/api/v1/groups"):
        if group["name"].startswith(PREFIX + "group"):
            api.delete(f"/api/v1/groups/{group['id']}")
    for policy in api.json("/api/v1/dns/policies"):
        if policy["name"].startswith(PREFIX + "dns"):
            api.delete(f"/api/v1/dns/policies/{policy['id']}")


def create_rule(
    api: Api,
    name: str,
    phase: str,
    match: dict[str, Any],
    actions: dict[str, Any],
    priority: int = 100,
    stop: bool = True,
) -> dict[str, Any]:
    response = api.post(
        "/api/v1/rules",
        json={
            "name": PREFIX + "rule-" + name,
            "enabled": True,
            "priority": priority,
            "phase": phase,
            "stop": stop,
            "match": match,
            "actions": actions,
        },
    )
    check(response.status_code == 201, f"create rule {name}: {response.status_code} {response.text}")
    return response.json()


def delete_rule(api: Api, rule: dict[str, Any]) -> None:
    response = api.delete(f"/api/v1/rules/{rule['id']}")
    check(response.status_code == 204, f"delete rule: {response.status_code}")


def create_policy(
    api: Api,
    name: str,
    action: str,
    domains: list[str],
    params: dict[str, Any] | None = None,
    client_cidrs: list[str] | None = None,
    qtypes: list[str] | None = None,
    priority: int = 100,
) -> dict[str, Any]:
    match: dict[str, Any] = {"domains": domains}
    if client_cidrs:
        match["client_cidrs"] = client_cidrs
    if qtypes:
        match["qtypes"] = qtypes
    response = api.post(
        "/api/v1/dns/policies",
        json={
            "name": PREFIX + "dns-" + name,
            "enabled": True,
            "priority": priority,
            "action": action,
            "match": match,
            "params": params or {},
        },
    )
    check(response.status_code == 201, f"create policy {name}: {response.status_code} {response.text}")
    return response.json()


def delete_policy(api: Api, policy: dict[str, Any]) -> None:
    response = api.delete(f"/api/v1/dns/policies/{policy['id']}")
    check(response.status_code == 204, f"delete policy: {response.status_code}")


def dns_query(name: str, rdtype: str = "A", timeout: float = 3.0) -> Any:
    query = dns.message.make_query(name, rdtype)
    return dns.query.udp(query, DNS_ADDR, port=DNS_PORT, timeout=timeout)


def dns_answer_values(response: Any, rdtype: str = "A") -> list[str]:
    values: list[str] = []
    for answer in response.answer:
        if answer.rdtype == dns.rdatatype.from_text(rdtype):
            values.extend(str(item) for item in answer)
    return values


def wait_transaction(api: Api, host: str, path: str, method: str | None = None, timeout: float = 8.0) -> dict[str, Any]:
    def find() -> dict[str, Any] | None:
        response = api.get("/api/v1/traffic", params={"limit": 100, "host": host})
        response.raise_for_status()
        for item in response.json()["items"]:
            if item.get("path") != path:
                continue
            if method and item.get("method") != method:
                continue
            return item
        return None

    return wait_until(find, timeout=timeout)


def transaction_detail(api: Api, item: dict[str, Any]) -> dict[str, Any]:
    response = api.get(
        f"/api/v1/transactions/{item['id']}",
        params={"ts": item["ts"]},
    )
    response.raise_for_status()
    return response.json()


def body_of(detail: dict[str, Any], kind: str) -> dict[str, Any] | None:
    for body in detail.get("bodies", []):
        if body.get("kind") == kind:
            return body
    return None


def transaction_detail_with_body(api: Api, item: dict[str, Any], kind: str) -> dict[str, Any]:
    # Body rows are inserted by a background batch writer after the
    # transaction is visible. Poll briefly instead of asserting on the first
    # read, which is inherently racy under load.
    def find() -> dict[str, Any] | None:
        detail = transaction_detail(api, item)
        return detail if body_of(detail, kind) else None

    return wait_until(find, timeout=8.0, interval=0.1)


def make_proxy_client(http2: bool = True) -> httpx.Client:
    return httpx.Client(
        proxy=PROXY,
        verify=str(CA_PATH),
        trust_env=False,
        timeout=30,
        follow_redirects=False,
        http2=http2,
    )


def proxy_get(path: str, host: str = "origin", **kwargs: Any) -> httpx.Response:
    with make_proxy_client() as client:
        return client.get(f"http://{host}:8080{path}", **kwargs)


def proxy_post(path: str, host: str = "origin", **kwargs: Any) -> httpx.Response:
    with make_proxy_client() as client:
        return client.post(f"http://{host}:8080{path}", **kwargs)


def setup_ca(api: Api) -> None:
    cas = api.json("/api/v1/ca")
    if not cas:
        response = api.post(
            "/api/v1/ca/generate",
            json={
                "name": "Warden E2E CA",
                "common_name": "Warden E2E CA",
                "organization": "Warden E2E",
                "key_type": "ecdsa-p256",
                "validity_days": 365,
                "activate": True,
            },
        )
        check(response.status_code in (200, 201), f"generate CA: {response.status_code} {response.text}")
    response = api.get("/api/v1/ca/active/download", params={"format": "pem", "chain": "true"})
    check(response.status_code == 200, f"download CA: {response.status_code}")
    CA_PATH.write_bytes(response.content)
    check(b"BEGIN CERTIFICATE" in response.content, "CA PEM missing certificate")


def internet_available() -> bool:
    try:
        with httpx.Client(trust_env=False, timeout=8, verify=True) as client:
            response = client.get("https://www.example.com/")
            return response.status_code == 200
    except Exception:  # noqa: BLE001
        return False


# ---------------------------------------------------------------------------
# Functional tests
# ---------------------------------------------------------------------------


def test_auth_and_api(api: Api) -> None:
    def login_me() -> str:
        me = api.json("/api/v1/auth/me")
        check(me["username"] == "admin", f"unexpected user {me}")
        return "admin session active"

    def wrong_password() -> str:
        with httpx.Client(base_url=API, trust_env=False, timeout=10) as client:
            response = client.post(
                "/api/v1/auth/login",
                json={"username": "admin", "password": "wrong-password"},
            )
            check(response.status_code == 401, f"expected 401, got {response.status_code}")
        return "wrong password rejected"

    def metrics_unauth() -> str:
        with httpx.Client(base_url=API, trust_env=False, timeout=10) as client:
            response = client.get("/metrics")
            check(response.status_code == 401, f"expected 401, got {response.status_code}")
        return "metrics protected"

    def metrics_auth() -> str:
        proxy_get("/healthz")
        text = ""
        for _ in range(20):
            response = api.get("/metrics")
            check(response.status_code == 200, f"expected 200, got {response.status_code}")
            text = response.text
            if "warden_proxy_requests_total" in text:
                break
            time.sleep(0.1)
        check("warden_proxy_requests_total" in text, "proxy request counter missing from metrics")
        return f"{len(text)} bytes, proxy counter present"

    def system_info() -> str:
        info = api.json("/api/v1/system/info")
        INFO["version"] = info.get("version")
        INFO["mode"] = info.get("mode")
        return f"version {info.get('version')} mode {info.get('mode')}"

    def audit_has_entries() -> str:
        items = api.json("/api/v1/audit?limit=100")["items"]
        check(len(items) > 0, "audit log is empty")
        return f"{len(items)} entries"

    run_case("api", "admin login + /auth/me", login_me)
    run_case("api", "wrong password rejected", wrong_password)
    run_case("api", "metrics requires auth", metrics_unauth)
    run_case("api", "metrics authenticated", metrics_auth)
    run_case("api", "system info", system_info)
    run_case("api", "admin audit entries", audit_has_entries)


def test_certificates(api: Api) -> None:
    def ca_download_der() -> str:
        response = api.get("/api/v1/ca/active/download", params={"format": "der"})
        check(response.status_code == 200, f"DER download {response.status_code}")
        check(response.content[:1] == b"0", "DER does not start with ASN.1 SEQUENCE")
        return f"{len(response.content)} bytes"

    def secondary_ca_crud() -> str:
        response = api.post(
            "/api/v1/ca/generate",
            json={
                "name": "Warden E2E Secondary",
                "common_name": "Warden E2E Secondary",
                "key_type": "ecdsa-p256",
                "validity_days": 30,
                "activate": False,
            },
        )
        check(response.status_code in (200, 201), f"generate secondary: {response.status_code}")
        ca_id = response.json()["id"]
        check(any(ca["id"] == ca_id for ca in api.json("/api/v1/ca")), "secondary CA not listed")
        check(api.delete(f"/api/v1/ca/{ca_id}").status_code == 204, "delete secondary CA")
        return "created and deleted inactive CA"

    def host_cert_crud() -> str:
        cert_path = Path("/tmp/e2e-host.crt")
        key_path = Path("/tmp/e2e-host.key")
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key_path), "-out", str(cert_path), "-days", "30",
                "-subj", "/CN=pin.origin.test",
                "-addext", "subjectAltName=DNS:pin.origin.test",
            ],
            check=True,
            capture_output=True,
        )
        payload = {
            "name": "E2E pin cert",
            "host": "pin.origin.test",
            "usage": "client_facing",
            "cert_pem": cert_path.read_text(),
            "key_pem": key_path.read_text(),
            "chain_pem": None,
        }
        response = api.post("/api/v1/host-certs", json=payload)
        check(response.status_code == 201, f"upload host cert: {response.status_code} {response.text}")
        cert_id = response.json()["id"]
        rows = api.json("/api/v1/host-certs")
        check(any(row["id"] == cert_id for row in rows), "host cert not listed")
        toggle = api.post(f"/api/v1/host-certs/{cert_id}/enabled", json={"enabled": False})
        check(toggle.status_code == 200, f"disable host cert: {toggle.status_code}")
        check(api.delete(f"/api/v1/host-certs/{cert_id}").status_code == 204, "delete host cert")
        return "uploaded, listed, toggled, deleted"

    run_case("certificates", "CA DER download", ca_download_der)
    run_case("certificates", "secondary CA CRUD", secondary_ca_crud)
    run_case("certificates", "host certificate upload/toggle/delete", host_cert_crud)


def test_rule_crud(api: Api) -> None:
    def crud() -> str:
        rule = create_rule(
            api,
            "crud-temp",
            "request",
            {"hosts": [{"op": "equals", "value": "crud.origin.test"}], "paths": [{"op": "prefix", "value": "/crud"}]},
            {"type": "allow"},
            priority=900,
        )
        response = api.put(
            f"/api/v1/rules/{rule['id']}",
            json={
                "name": rule["name"],
                "enabled": False,
                "priority": 901,
                "phase": "request",
                "stop": True,
                "match": rule["match"],
                "actions": rule["actions"],
            },
        )
        check(response.status_code == 200, f"update rule: {response.status_code}")
        rows = api.json("/api/v1/rules")
        current = next(row for row in rows if row["id"] == rule["id"])
        check(current["enabled"] is False and current["priority"] == 901, "rule update not applied")
        version = current["version"]
        response = api.post(f"/api/v1/rules/{rule['id']}/enabled", json={"enabled": True})
        check(response.status_code == 200, f"toggle rule: {response.status_code}")
        rows = api.json("/api/v1/rules")
        current = next(row for row in rows if row["id"] == rule["id"])
        check(current["enabled"] is True, "rule enable toggle not applied")
        check(current["version"] == version, "enable toggle must not increment version")
        missing = api.put(
            f"/api/v1/rules/{uuid.uuid4()}",
            json={
                "name": "missing-rule",
                "enabled": True,
                "priority": 1,
                "phase": "request",
                "stop": True,
                "match": {"hosts": [{"op": "equals", "value": "missing.test"}]},
                "actions": {"type": "block"},
            },
        )
        check(missing.status_code == 404, f"missing rule update {missing.status_code}")
        delete_rule(api, rule)
        return "create/update/delete"

    def invalid_rules() -> str:
        cases = [
            {"match": {}, "actions": {"type": "block"}},
            {"match": {"hosts": [{"op": "regex", "value": "("}]}, "actions": {"type": "block"}},
            {"match": {"domain_groups": ["missing"]}, "actions": {"type": "block"}},
        ]
        for index, case in enumerate(cases):
            response = api.post(
                "/api/v1/rules",
                json={
                    "name": PREFIX + f"rule-invalid-{index}",
                    "enabled": True,
                    "priority": 950,
                    "phase": "request",
                    "stop": True,
                    "match": case["match"],
                    "actions": case["actions"],
                },
            )
            check(response.status_code == 400, f"invalid rule {index} accepted: {response.status_code}")
        return "empty match, bad regex, missing group rejected"

    def group_validation() -> str:
        duplicate = api.post(
            "/api/v1/groups",
            json={"name": PREFIX + "group-dup", "kind": "domain", "members": ["*.a.test", "*.A.test."]},
        )
        check(duplicate.status_code == 400, f"duplicate domain accepted: {duplicate.status_code}")
        invalid_ip = api.post(
            "/api/v1/groups",
            json={"name": PREFIX + "group-bad-ip", "kind": "ip", "members": ["not-an-ip"]},
        )
        check(invalid_ip.status_code == 400, f"invalid IP accepted: {invalid_ip.status_code}")
        good = api.post(
            "/api/v1/groups",
            json={"name": PREFIX + "group-ok", "kind": "ip", "members": ["192.168.1.10", "10.1.2.3/8"]},
        )
        check(good.status_code == 201, f"valid IP group rejected: {good.text}")
        members = good.json()["members"]
        check("10.0.0.0/8" in members, f"CIDR not normalized: {members}")
        api.delete(f"/api/v1/groups/{good.json()['id']}")
        return "duplicate/invalid rejected, CIDR normalized"

    run_case("rules", "rule CRUD", crud)
    run_case("rules", "invalid rules rejected", invalid_rules)
    run_case("rules", "object group validation", group_validation)


def setup_functional_rules(api: Api) -> dict[str, Any]:
    group = api.post(
        "/api/v1/groups",
        json={
            "name": PREFIX + "group-domain-origin",
            "kind": "domain",
            "members": ["origin"],
        },
    )
    check(group.status_code == 201, f"create group: {group.status_code} {group.text}")

    created: dict[str, Any] = {}
    created["block"] = create_rule(
        api, "block", "request",
        {"hosts": [{"op": "equals", "value": "origin"}], "paths": [{"op": "prefix", "value": "/blocked"}]},
        {"type": "block", "status": 403, "body": "warden-blocked", "content_type": "text/plain"},
    )
    created["mock"] = create_rule(
        api, "mock", "request",
        {"hosts": [{"op": "equals", "value": "origin"}], "paths": [{"op": "prefix", "value": "/mock"}]},
        {"type": "mock", "status": 201, "body": '{"mock":true}', "content_type": "application/json"},
    )
    created["redirect"] = create_rule(
        api, "redirect", "request",
        {"hosts": [{"op": "equals", "value": "origin"}], "paths": [{"op": "prefix", "value": "/redirect"}]},
        {"type": "redirect", "status": 302, "location": ORIGIN + "/target"},
    )
    created["merge_a"] = create_rule(
        api, "merge-a", "request",
        {"hosts": [{"op": "equals", "value": "origin"}], "paths": [{"op": "exact", "value": "/headers"}]},
        {"type": "rewrite", "request_set": {"x-merge-a": "1"}},
        priority=50,
        stop=False,
    )
    created["merge_b"] = create_rule(
        api, "merge-b", "request",
        {"hosts": [{"op": "equals", "value": "origin"}], "paths": [{"op": "exact", "value": "/headers"}]},
        {"type": "rewrite", "request_set": {"x-merge-b": "1"}},
        priority=51,
        stop=False,
    )
    created["rewrite_headers"] = create_rule(
        api, "rewrite-headers", "request",
        {"hosts": [{"op": "equals", "value": "origin"}], "paths": [{"op": "exact", "value": "/rewrite"}]},
        {
            "type": "rewrite",
            "request_set": {"x-warden-request": "1"},
            "request_remove": ["x-remove-me"],
        },
    )
    created["rewrite_response_headers"] = create_rule(
        api, "rewrite-response-headers", "response",
        {"hosts": [{"op": "equals", "value": "origin"}], "paths": [{"op": "exact", "value": "/rewrite"}]},
        {
            "type": "rewrite",
            "response_set": {"x-warden-response": "1"},
            "response_remove": ["x-origin"],
        },
    )
    created["rewrite_request_body"] = create_rule(
        api, "rewrite-request-body", "request",
        {"hosts": [{"op": "equals", "value": "origin"}], "paths": [{"op": "prefix", "value": "/rewrite-request"}]},
        {"type": "rewrite", "request_body": "replaced-request"},
    )
    created["rewrite_response_body"] = create_rule(
        api, "rewrite-response-body", "response",
        {"hosts": [{"op": "equals", "value": "origin"}], "paths": [{"op": "prefix", "value": "/rewrite-response"}]},
        {"type": "rewrite", "response_body": '{"rewritten":true}', "response_content_type": "application/json"},
    )
    created["regex_request"] = create_rule(
        api, "regex-request", "request",
        {"hosts": [{"op": "equals", "value": "origin"}], "paths": [{"op": "prefix", "value": "/regex-request"}]},
        {
            "type": "rewrite",
            "request_body_replace": [{"pattern": "secret", "replacement": "***", "regex": False}],
        },
    )
    created["regex_response"] = create_rule(
        api, "regex-response", "response",
        {"hosts": [{"op": "equals", "value": "origin"}], "paths": [{"op": "prefix", "value": "/regex-response"}]},
        {
            "type": "rewrite",
            "response_body_replace": [{"pattern": "token=\\w+", "replacement": "token=***", "regex": True}],
        },
    )
    created["gzip"] = create_rule(
        api, "gzip", "response",
        {"hosts": [{"op": "equals", "value": "origin"}], "paths": [{"op": "prefix", "value": "/gzip-rewrite"}]},
        {"type": "rewrite", "response_body": '{"gzip":"rewritten"}', "response_content_type": "application/json"},
    )
    created["response_block"] = create_rule(
        api, "response-block", "response",
        {"hosts": [{"op": "equals", "value": "origin"}], "paths": [{"op": "prefix", "value": "/status/201"}], "statuses": ["2xx"]},
        {"type": "block", "status": 418, "body": "response-blocked"},
    )
    created["any"] = create_rule(
        api, "any", "request",
        {"match_mode": "any", "hosts": [{"op": "equals", "value": "none.invalid"}], "paths": [{"op": "prefix", "value": "/any"}]},
        {"type": "block", "status": 403, "body": "any-blocked"},
    )
    created["invert"] = create_rule(
        api, "invert", "request",
        {
            "hosts": [{"op": "equals", "value": "origin"}],
            "paths": [{"op": "prefix", "value": "/invert"}],
            "request_headers": [{"name": "x-mode", "op": "equals", "value": "blocked", "invert": True}],
        },
        {"type": "block", "status": 403, "body": "invert-blocked"},
    )
    created["group"] = create_rule(
        api, "group", "request",
        {"domain_groups": [PREFIX + "group-domain-origin"], "paths": [{"op": "prefix", "value": "/group"}]},
        {"type": "block", "status": 403, "body": "group-blocked"},
    )
    created["wildcard_one"] = create_rule(
        api, "wildcard-one", "request",
        {"hosts": [{"op": "wildcard", "value": "*.origin.test"}], "paths": [{"op": "prefix", "value": "/wild-one"}]},
        {"type": "block", "status": 403, "body": "wild-one"},
    )
    created["wildcard_deep"] = create_rule(
        api, "wildcard-deep", "request",
        {"hosts": [{"op": "wildcard", "value": "**.origin.test"}], "paths": [{"op": "prefix", "value": "/wild-deep"}]},
        {"type": "block", "status": 403, "body": "wild-deep"},
    )
    created["wildcard_inline"] = create_rule(
        api, "wildcard-inline", "request",
        {"hosts": [{"op": "wildcard", "value": "file-*.origin.test"}], "paths": [{"op": "prefix", "value": "/wild-file"}]},
        {"type": "block", "status": 403, "body": "wild-file"},
    )
    created["method"] = create_rule(
        api, "method", "request",
        {"hosts": [{"op": "equals", "value": "origin"}], "paths": [{"op": "prefix", "value": "/method"}], "methods": ["POST"]},
        {"type": "block", "status": 403, "body": "method-blocked"},
    )
    created["query"] = create_rule(
        api, "query", "request",
        {"hosts": [{"op": "equals", "value": "origin"}], "paths": [{"op": "prefix", "value": "/query"}], "query": [{"name": "token", "op": "exists"}]},
        {"type": "block", "status": 403, "body": "query-blocked"},
    )
    created["header"] = create_rule(
        api, "header", "request",
        {"hosts": [{"op": "equals", "value": "origin"}], "paths": [{"op": "prefix", "value": "/header"}], "request_headers": [{"name": "x-test", "op": "equals", "value": "1"}]},
        {"type": "block", "status": 403, "body": "header-blocked"},
    )
    created["content_type"] = create_rule(
        api, "content-type", "request",
        {"hosts": [{"op": "equals", "value": "origin"}], "paths": [{"op": "prefix", "value": "/content"}], "content_types": [{"op": "contains", "value": "application/json"}]},
        {"type": "block", "status": 403, "body": "content-blocked"},
    )
    created["client_ip"] = create_rule(
        api, "client-ip", "request",
        {"hosts": [{"op": "equals", "value": "origin"}], "paths": [{"op": "prefix", "value": "/client"}], "client_cidrs": ["0.0.0.0/0"]},
        {"type": "block", "status": 403, "body": "client-blocked"},
    )
    created["port"] = create_rule(
        api, "port", "request",
        {"hosts": [{"op": "equals", "value": "origin"}], "paths": [{"op": "prefix", "value": "/port"}], "ports": [8080]},
        {"type": "block", "status": 403, "body": "port-blocked"},
    )
    created["scheme"] = create_rule(
        api, "scheme", "request",
        {"hosts": [{"op": "equals", "value": "origin"}], "paths": [{"op": "prefix", "value": "/scheme"}], "schemes": ["http"]},
        {"type": "block", "status": 403, "body": "scheme-blocked"},
    )
    created["version"] = create_rule(
        api, "version", "request",
        {"hosts": [{"op": "equals", "value": "origin"}], "paths": [{"op": "prefix", "value": "/version"}], "http_versions": ["HTTP/1.1"]},
        {"type": "block", "status": 403, "body": "version-blocked"},
    )
    return {"group": group.json(), "rules": created}


def test_http_rules(api: Api, setup: dict[str, Any]) -> None:
    def check_block() -> str:
        response = proxy_get("/blocked")
        check(response.status_code == 403, f"expected 403, got {response.status_code}")
        check(response.text == "warden-blocked", f"body {response.text!r}")
        check(response.headers.get("content-type", "").startswith("text/plain"), "block content-type")
        return "403 + configured body/content-type"

    def check_mock() -> str:
        response = proxy_get("/mock")
        check(response.status_code == 201, f"expected 201, got {response.status_code}")
        check(response.json() == {"mock": True}, f"body {response.text!r}")
        check(response.headers.get("content-type", "").startswith("application/json"), "mock content-type")
        return "201 JSON mock"

    def check_redirect() -> str:
        response = proxy_get("/redirect")
        check(response.status_code == 302, f"expected 302, got {response.status_code}")
        check(response.headers.get("location") == ORIGIN + "/target", f"location {response.headers.get('location')}")
        return "302 location"

    def check_headers() -> str:
        response = proxy_get("/rewrite", headers={"x-remove-me": "1", "x-origin": "test"})
        check(response.status_code == 200, f"status {response.status_code}")
        echoed = response.json()["headers"]
        check(echoed.get("x-warden-request") == "1", "request header not set")
        check("x-remove-me" not in {key.lower() for key in echoed}, "request header not removed")
        check(response.headers.get("x-warden-response") == "1", "response header not set")
        check("x-origin" not in {key.lower() for key in response.headers}, "response header not removed")
        return "request/response headers rewritten"

    def check_stop_false() -> str:
        response = proxy_get("/headers")
        check(response.status_code == 200, f"status {response.status_code}")
        echoed = response.json()["headers"]
        check(echoed.get("x-merge-a") == "1", "first stop=false rule not applied")
        check(echoed.get("x-merge-b") == "1", "second stop=false rule not applied")
        return "stop=false merges ordered rewrite actions"

    def check_request_body() -> str:
        response = proxy_post("/rewrite-request", content="original-request", headers={"content-type": "text/plain"})
        check(response.status_code == 200, f"status {response.status_code}")
        check(response.text == "replaced-request", f"body {response.text!r}")
        return "whole request body replaced"

    def check_response_body() -> str:
        response = proxy_get("/rewrite-response")
        check(response.status_code == 200, f"status {response.status_code}")
        check(response.json() == {"rewritten": True}, f"body {response.text!r}")
        check(response.headers.get("content-type", "").startswith("application/json"), "response content-type")
        return "whole response body replaced"

    def check_regex_request() -> str:
        response = proxy_post("/regex-request", content="secret-value", headers={"content-type": "text/plain"})
        check(response.status_code == 200, f"status {response.status_code}")
        check("***" in response.text and "secret" not in response.text, f"body {response.text!r}")
        return "literal request replacement"

    def check_regex_response() -> str:
        response = proxy_get("/regex-response")
        check(response.status_code == 200, f"status {response.status_code}")
        check("token=***" in response.text and "abcdef" not in response.text, f"body {response.text!r}")
        return "regex response replacement"

    def check_gzip() -> str:
        response = proxy_get("/gzip-rewrite")
        check(response.status_code == 200, f"status {response.status_code}")
        check(response.json() == {"gzip": "rewritten"}, f"body {response.text!r}")
        return "gzip decoded and rewritten"

    def check_response_block() -> str:
        response = proxy_get("/status/201")
        check(response.status_code == 418, f"expected 418, got {response.status_code}")
        check(response.text == "response-blocked", f"body {response.text!r}")
        return "response phase block"

    def check_any() -> str:
        response = proxy_get("/any")
        check(response.status_code == 403, f"expected 403, got {response.status_code}")
        return "any mode OR match"

    def check_invert() -> str:
        without = proxy_get("/invert")
        check(without.status_code == 403, f"inverted condition should block, got {without.status_code}")
        with_header = proxy_get("/invert", headers={"x-mode": "blocked"})
        check(with_header.status_code == 200, f"header should disable inverted match, got {with_header.status_code}")
        return "inverted header condition"

    def check_group() -> str:
        response = proxy_get("/group")
        check(response.status_code == 403, f"expected 403, got {response.status_code}")
        return "domain group matched"

    def check_wildcards() -> str:
        one = proxy_get("/wild-one", host="api.origin.test")
        check(one.status_code == 403, f"*.origin.test should match one level, got {one.status_code}")
        one_deep = proxy_get("/wild-one", host="deep.a.origin.test")
        check(one_deep.status_code == 200, f"*.origin.test should not match deep, got {one_deep.status_code}")
        apex = proxy_get("/wild-deep", host="origin.test")
        check(apex.status_code == 403, f"**.origin.test should match apex, got {apex.status_code}")
        deep = proxy_get("/wild-deep", host="deep.a.origin.test")
        check(deep.status_code == 403, f"**.origin.test should match deep, got {deep.status_code}")
        inline = proxy_get("/wild-file", host="file-a.origin.test")
        check(inline.status_code == 403, f"file-*.origin.test should match, got {inline.status_code}")
        other = proxy_get("/wild-file", host="deep.a.origin.test")
        check(other.status_code == 200, f"file-*.origin.test should not match, got {other.status_code}")
        return "one/deep/inline wildcard semantics"

    def check_conditions() -> str:
        method_get = proxy_get("/method")
        check(method_get.status_code == 200, f"GET should pass method rule, got {method_get.status_code}")
        method_post = proxy_post("/method", content="x")
        check(method_post.status_code == 403, f"POST should match method rule, got {method_post.status_code}")
        check(proxy_get("/query?token=1").status_code == 403, "query condition")
        check(proxy_get("/header", headers={"x-test": "1"}).status_code == 403, "header condition")
        check(proxy_get("/header").status_code == 200, "header condition negative")
        check(proxy_post("/content", json={"a": 1}).status_code == 403, "content-type condition")
        check(proxy_post("/content", content="x", headers={"content-type": "text/plain"}).status_code == 200, "content-type negative")
        check(proxy_get("/client").status_code == 403, "client CIDR condition")
        check(proxy_get("/port").status_code == 403, "port condition")
        check(proxy_get("/scheme").status_code == 403, "scheme condition")
        check(proxy_get("/version").status_code == 403, "http version condition")
        return "method/query/header/content/client/port/scheme/version"

    run_case("rules", "block response", check_block)
    run_case("rules", "mock response", check_mock)
    run_case("rules", "redirect", check_redirect)
    run_case("rules", "header rewrite", check_headers)
    run_case("rules", "stop=false merge", check_stop_false)
    run_case("rules", "request body rewrite", check_request_body)
    run_case("rules", "response body rewrite", check_response_body)
    run_case("rules", "literal request replacement", check_regex_request)
    run_case("rules", "regex response replacement", check_regex_response)
    run_case("rules", "gzip rewrite", check_gzip)
    run_case("rules", "response phase block", check_response_block)
    run_case("rules", "any mode", check_any)
    run_case("rules", "invert condition", check_invert)
    run_case("rules", "domain group", check_group)
    run_case("rules", "wildcard semantics", check_wildcards)
    run_case("rules", "other condition types", check_conditions)


def test_https_mitm(api: Api, online: bool) -> None:
    if not online:
        run_case("mitm", "HTTPS MITM", lambda: (_ for _ in ()).throw(Skip("public internet unavailable")))
        return

    def allow() -> str:
        with make_proxy_client() as client:
            response = client.get("https://www.example.com/")
            check(response.status_code == 200, f"status {response.status_code}")
            check("Example Domain" in response.text, "unexpected example.com content")
            return f"HTTP {response.http_version}, {len(response.text)} bytes"

    run_case("mitm", "HTTPS allow", allow)

    rules: list[dict[str, Any]] = []
    try:
        rules.append(
            create_rule(
                api, "https-block", "request",
                {"hosts": [{"op": "equals", "value": "example.com"}], "paths": [{"op": "prefix", "value": "/blocked"}]},
                {"type": "block", "status": 403, "body": "https-blocked"},
                priority=10,
            )
        )
        rules.append(
            create_rule(
                api, "https-mock", "request",
                {"hosts": [{"op": "equals", "value": "example.com"}], "paths": [{"op": "prefix", "value": "/mock"}]},
                {"type": "mock", "status": 201, "body": '{"https":"mock"}', "content_type": "application/json"},
                priority=10,
            )
        )
        rules.append(
            create_rule(
                api, "https-rewrite", "response",
                {"hosts": [{"op": "equals", "value": "example.com"}], "paths": [{"op": "prefix", "value": "/rewrite"}]},
                {"type": "rewrite", "response_body": "MITM-REWRITTEN", "response_content_type": "text/plain"},
                priority=10,
            )
        )
        time.sleep(6)

        def block() -> str:
            with make_proxy_client() as client:
                response = client.get("https://example.com/blocked")
                check(response.status_code == 403, f"expected 403, got {response.status_code}")
                check(response.text == "https-blocked", f"body {response.text!r}")
            return "blocked after MITM"

        def mock() -> str:
            with make_proxy_client() as client:
                response = client.get("https://example.com/mock")
                check(response.status_code == 201, f"expected 201, got {response.status_code}")
                check(response.json() == {"https": "mock"}, f"body {response.text!r}")
            return "mock without upstream"

        def rewrite() -> str:
            with make_proxy_client() as client:
                response = client.get("https://example.com/rewrite")
                check(response.text == "MITM-REWRITTEN", f"body {response.text!r}")
            return "response body rewritten over TLS"

        run_case("mitm", "HTTPS block", block)
        run_case("mitm", "HTTPS mock", mock)
        run_case("mitm", "HTTPS response rewrite", rewrite)
    finally:
        for rule in rules:
            try:
                delete_rule(api, rule)
            except Exception:
                pass

def test_live(api: Api) -> None:
    def recent() -> str:
        response = api.get("/api/v1/live/recent", params={"limit": 5})
        check(response.status_code == 200, f"recent: {response.status_code}")
        items = response.json()["items"]
        check(len(items) > 0, "live recent is empty")
        check(all(item.get("state") in ("done", "error") for item in items), "recent states")
        return f"{len(items)} recent rows"

    run_case("live", "recent transaction backfill", recent)

    def websocket_events() -> str:
        ws = websocket.create_connection(
            "ws://warden:8443/api/v1/live",
            cookie=api.cookie_header(),
            timeout=4,
        )
        try:
            hello = json.loads(ws.recv())
            check(hello.get("type") == "hello", f"hello {hello}")

            def request() -> None:
                time.sleep(0.15)
                response = proxy_get("/slow?ms=250")
                check(response.status_code == 200, f"slow status {response.status_code}")

            worker = threading.Thread(target=request)
            worker.start()
            states: list[str] = []
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                message = json.loads(ws.recv())
                if message.get("type") != "events":
                    continue
                for row in message["data"]:
                    if row.get("path") == "/slow":
                        states.append(row["state"])
                if "done" in states:
                    break
            worker.join(timeout=3)
            for expected in ("received", "upstream", "responding", "done"):
                check(expected in states, f"missing live state {expected}: {states}")

            ws.send(json.dumps({"type": "pause"}))
            while True:
                message = json.loads(ws.recv())
                if message.get("type") == "paused":
                    break
            response = proxy_get("/json")
            check(response.status_code == 200, f"paused request {response.status_code}")
            time.sleep(0.8)
            ws.send(json.dumps({"type": "resume"}))
            dropped = None
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                message = json.loads(ws.recv())
                if message.get("type") == "resync":
                    dropped = message.get("data", {}).get("dropped", 0)
                    break
            check(dropped is not None and dropped >= 1, f"pause dropped {dropped}")
        finally:
            ws.close()

        item = wait_transaction(api, "origin", "/slow")
        detail = transaction_detail(api, item)
        timings = detail.get("timings") or {}
        for key in ("rules_us", "upstream_start_us", "ttfb_us", "duration_us"):
            check(key in timings, f"timing {key} missing: {timings}")
        return "received/upstream/responding/done, pause/resume, timings"

    run_case("live", "WebSocket lifecycle and pause/resume", websocket_events)


def test_dns(api: Api) -> None:
    policies: list[dict[str, Any]] = []

    def policy_block() -> str:
        policy = create_policy(api, "block", "block", ["**.blocked.sslip.io"])
        policies.append(policy)
        time.sleep(6)
        apex = dns_query("blocked.sslip.io")
        deep = dns_query("a.b.blocked.sslip.io")
        check(apex.rcode() == 3, f"apex rcode {apex.rcode()}")
        check(deep.rcode() == 3, f"deep rcode {deep.rcode()}")
        return "NXDOMAIN for apex and deep subdomain"

    def policy_redirect() -> str:
        policy = create_policy(api, "redirect", "redirect", ["redirect.sslip.io"], params={"ip": "203.0.113.10"})
        policies.append(policy)
        time.sleep(6)
        response = dns_query("redirect.sslip.io")
        check(dns_answer_values(response) == ["203.0.113.10"], f"answers {dns_answer_values(response)}")
        return "A -> 203.0.113.10"

    def policy_proxy() -> str:
        settings = api.json("/api/v1/settings")
        answer_ip = settings.get("deployment", {}).get("proxy_answer_ip")
        if not answer_ip:
            raise Skip("proxy_answer_ip is not configured")
        policy = create_policy(api, "proxy", "proxy", ["proxy.sslip.io"])
        policies.append(policy)
        time.sleep(6)
        a = dns_query("proxy.sslip.io", "A")
        aaaa = dns_query("proxy.sslip.io", "AAAA")
        check(dns_answer_values(a) == [answer_ip], f"A answers {dns_answer_values(a)}")
        check(not aaaa.answer, f"AAAA should be NODATA, got {aaaa.answer}")
        return f"A -> {answer_ip}, AAAA NODATA"

    def wildcard_one() -> str:
        policy = create_policy(api, "wild-one", "block", ["*.one.sslip.io"])
        policies.append(policy)
        time.sleep(6)
        check(dns_query("one.sslip.io").rcode() == 0, "apex should not match *.one")
        check(dns_query("a.one.sslip.io").rcode() == 3, "one level should match")
        check(dns_query("a.b.one.sslip.io").rcode() == 0, "deep should not match *.one")
        return "*. only one level"

    def wildcard_deep() -> str:
        policy = create_policy(api, "wild-deep", "block", ["**.deep.sslip.io"])
        policies.append(policy)
        time.sleep(6)
        check(dns_query("deep.sslip.io").rcode() == 3, "apex should match **")
        check(dns_query("a.deep.sslip.io").rcode() == 3, "one level should match **")
        check(dns_query("a.b.deep.sslip.io").rcode() == 3, "deep should match **")
        return "**. matches apex and any depth"

    def wildcard_inline() -> str:
        policy = create_policy(api, "wild-file", "block", ["file-*.files.sslip.io"])
        policies.append(policy)
        time.sleep(6)
        check(dns_query("file-a.files.sslip.io").rcode() == 3, "inline wildcard should match")
        check(dns_query("other.files.sslip.io").rcode() == 0, "non-matching label should not match")
        return "file-*. matches inline prefix"

    def client_cidr() -> str:
        policy = create_policy(api, "client", "block", ["client.sslip.io"], client_cidrs=["0.0.0.0/0"])
        policies.append(policy)
        time.sleep(6)
        check(dns_query("client.sslip.io").rcode() == 3, "client CIDR match failed")
        return "client CIDR matched"

    def cache_audit() -> str:
        dns_query("example.com")
        dns_query("example.com")

        def find() -> list[dict[str, Any]] | None:
            response = api.get("/api/v1/dns/queries", params={"qname": "example.com", "limit": 50})
            response.raise_for_status()
            items = response.json()["items"]
            return items if len(items) >= 2 else None

        items = wait_until(find)
        check(any(item.get("cache_hit") for item in items), "no cache hit recorded")
        return f"{len(items)} audit rows, cache hit observed"

    def dns_acl() -> str:
        original = api.json("/api/v1/dns/settings")
        changed = dict(original)
        changed["allowed_clients"] = ["127.0.0.1/32"]
        response = api.put("/api/v1/dns/settings", json=changed)
        check(response.status_code == 200, f"apply ACL: {response.status_code} {response.text}")
        time.sleep(6)
        try:
            dns_query("example.com", timeout=0.8)
            raise AssertionError("query should have been dropped by ACL")
        except (dns.exception.Timeout, OSError):
            pass
        finally:
            api.put("/api/v1/dns/settings", json=original)
        return "non-allowed client dropped"

    run_case("dns", "block policy (wildcard apex+deep)", policy_block)
    run_case("dns", "redirect policy", policy_redirect)
    run_case("dns", "proxy policy", policy_proxy)
    run_case("dns", "*. one-level wildcard", wildcard_one)
    run_case("dns", "**. apex+deep wildcard", wildcard_deep)
    run_case("dns", "file-* inline wildcard", wildcard_inline)
    run_case("dns", "client CIDR condition", client_cidr)
    run_case("dns", "cache hit + audit", cache_audit)
    run_case("dns", "ACL drops disallowed client", dns_acl)

    for policy in policies:
        try:
            delete_policy(api, policy)
        except Exception:
            pass


def test_streams(api: Api) -> None:
    def sse() -> str:
        with make_proxy_client() as client:
            with client.stream("GET", ORIGIN + "/sse") as response:
                check(response.status_code == 200, f"status {response.status_code}")
                lines = [line for line in response.iter_lines() if line.startswith("data:")]
        check(len(lines) >= 6, f"only {len(lines)} SSE events")

        def find() -> dict[str, Any] | None:
            response = api.get("/api/v1/streams", params={"limit": 100})
            response.raise_for_status()
            for item in response.json()["items"]:
                if item.get("protocol") == "sse" and item.get("host") == "origin":
                    return item
            return None

        wait_until(find)
        return f"{len(lines)} SSE events + stream audit row"

    def websocket_echo() -> str:
        ws = websocket.create_connection(
            "ws://origin:8080/ws",
            http_proxy_host="warden",
            http_proxy_port=8080,
            timeout=8,
        )
        try:
            ws.send("hello-warden")
            reply = ws.recv()
            check(reply == "echo:hello-warden", f"reply {reply!r}")
            ws.send("close")
        finally:
            ws.close()
        return "WebSocket echo through CONNECT relay"

    def socks5_http() -> str:
        result = subprocess.run(
            [
                "curl", "--noproxy", "", "-sS", "--socks5-hostname", "warden:1080",
                "http://origin:8080/json", "-w", "\n%{http_code}",
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        check(result.returncode == 0, f"curl failed: {result.stderr}")
        body, _, code = result.stdout.rpartition("\n")
        check(code.strip() == "200", f"status {code.strip()}")
        check(json.loads(body).get("ok") is True, f"body {body!r}")
        return "HTTP through SOCKS5 CONNECT"

    run_case("streams", "SSE streaming + audit", sse)
    run_case("streams", "WebSocket echo", websocket_echo)
    run_case("streams", "SOCKS5 HTTP proxy", socks5_http)


def test_body_capture(api: Api) -> None:
    def request_response_bodies() -> str:
        response = proxy_post("/echo", content="capture-me", headers={"x-capture": "yes", "content-type": "text/plain"})
        check(response.status_code == 200, f"status {response.status_code}")
        item = wait_transaction(api, "origin", "/echo", "POST")

        def find() -> dict[str, Any] | None:
            detail = transaction_detail(api, item)
            if body_of(detail, "request") and body_of(detail, "response"):
                return detail
            return None

        detail = wait_until(find, timeout=8.0, interval=0.1)
        request_body = body_of(detail, "request")
        response_body = body_of(detail, "response")
        check(request_body is not None, "request body missing")
        check("capture-me" in (request_body.get("preview") or ""), "request preview missing payload")
        check(response_body is not None, "response body missing")
        check("capture-me" in (response_body.get("preview") or ""), "response preview missing payload")
        return "request/response bodies captured"

    def gzip_decode() -> str:
        response = proxy_get("/gzip")
        check(response.status_code == 200, f"status {response.status_code}")
        item = wait_transaction(api, "origin", "/gzip", "GET")
        detail = transaction_detail_with_body(api, item, "response")
        body = body_of(detail, "response")
        check(body is not None, "gzip response body missing")
        check("gzip" in (body.get("preview") or ""), "gzip preview not decoded")
        check((body.get("decoded_size") or 0) > 0, "decoded_size missing")
        check(body.get("content_encoding") == "gzip", f"encoding {body.get('content_encoding')}")
        return "gzip preview decoded, decoded_size set"

    def large_body() -> str:
        response = proxy_get("/large?size=3000000")
        check(response.status_code == 200, f"status {response.status_code}")
        check(len(response.content) >= 3000000, f"only {len(response.content)} bytes")
        item = wait_transaction(api, "origin", "/large", "GET")
        detail = transaction_detail_with_body(api, item, "response")
        body = body_of(detail, "response")
        check(body is not None, "large body record missing")
        check(body.get("wire_size", 0) >= 3000000, f"wire_size {body.get('wire_size')}")
        preview = body.get("preview") or ""
        check(len(preview) < 200000, f"preview is not bounded: {len(preview)} chars")
        check(body.get("omitted") is False, "large body should be stored, not omitted")
        return f"wire_size={body.get('wire_size')} preview={len(preview)} chars truncated={body.get('truncated')}"

    def binary_body() -> str:
        response = proxy_get("/random")
        check(response.status_code == 200, f"status {response.status_code}")
        item = wait_transaction(api, "origin", "/random", "GET")
        detail = transaction_detail_with_body(api, item, "response")
        body = body_of(detail, "response")
        check(body is not None, "binary body record missing")
        check(body.get("is_text") is False, "binary body marked text")
        check(body.get("preview") is None, "binary preview should be empty")
        return "binary classified, no text preview"

    run_case("body", "request/response capture", request_response_bodies)
    run_case("body", "gzip decode", gzip_decode)
    run_case("body", "large body limits", large_body)
    run_case("body", "binary body", binary_body)


def test_audit_filters(api: Api) -> None:
    def connections() -> str:
        response = api.get("/api/v1/connections", params={"limit": 100, "transport": "tls"})
        check(response.status_code == 200, f"tls filter {response.status_code} {response.text}")
        check(all(item.get("tls_version") for item in response.json()["items"]), "plain row in TLS filter")
        response = api.get("/api/v1/connections", params={"limit": 10, "client_ip": "192.0.2"})
        check(response.status_code == 200, f"partial IP filter {response.status_code}")
        response = api.get("/api/v1/connections", params={"transport": "invalid"})
        check(response.status_code == 400, f"invalid transport {response.status_code}")
        return "transport + partial IP filters"

    def streams() -> str:
        response = api.get("/api/v1/streams", params={"limit": 100, "protocol": "websocket"})
        check(response.status_code == 200, f"stream protocol {response.status_code}")
        check(all(item["protocol"] == "websocket" for item in response.json()["items"]), "protocol filter")
        response = api.get("/api/v1/streams", params={"host": "origin", "status": "101"})
        check(response.status_code == 200, f"stream host/status {response.status_code}")
        response = api.get("/api/v1/streams", params={"protocol": "invalid"})
        check(response.status_code == 400, f"invalid stream protocol {response.status_code}")
        return "stream protocol/host/status filters"

    def dns() -> str:
        response = api.get("/api/v1/dns/queries", params={"qtype": 1, "action": "direct"})
        check(response.status_code == 200, f"dns filters {response.status_code}")
        for item in response.json()["items"]:
            check(item["qtype"] == 1 and item["action"] == "direct", "dns filter row")
        response = api.get("/api/v1/dns/queries", params={"client_ip": "192.0.2"})
        check(response.status_code == 200, f"dns partial IP {response.status_code}")
        return "DNS qtype/action/IP filters"

    run_case("filters", "connection filters", connections)
    run_case("filters", "stream filters", streams)
    run_case("filters", "DNS audit filters", dns)


def test_pagination(api: Api) -> None:
    def traffic_pages() -> str:
        first = api.json("/api/v1/traffic?limit=10")
        check(len(first["items"]) == 10, f"first page {len(first['items'])}")
        cursor = first.get("older_cursor")
        check(cursor, "missing older_cursor")
        second = api.json(f"/api/v1/traffic?limit=10&cursor={quote(cursor)}&dir=older")
        check(len(second["items"]) > 0, "second page empty")
        ids = {item["id"] for item in first["items"]}
        overlap = ids & {item["id"] for item in second["items"]}
        check(not overlap, f"pagination overlap {overlap}")
        return "two keyset pages, no overlap"

    def newer_pages() -> str:
        first = api.json("/api/v1/traffic?limit=10")
        cursor = first.get("older_cursor")
        check(cursor, "missing older_cursor")
        second = api.json(f"/api/v1/traffic?limit=10&cursor={quote(cursor)}&dir=older")
        check(len(second["items"]) == 10, f"second page {len(second['items'])}")
        cursor = second.get("older_cursor")
        check(cursor, "missing second older_cursor")
        third = api.json(f"/api/v1/traffic?limit=10&cursor={quote(cursor)}&dir=older")
        check(len(third["items"]) == 10, f"third page {len(third['items'])}")
        cursor = third.get("newer_cursor")
        check(cursor, "missing third newer_cursor")
        newer = api.json(f"/api/v1/traffic?limit=10&cursor={quote(cursor)}&dir=newer")
        check(len(newer["items"]) == 10, f"newer page {len(newer['items'])}")
        check(
            [item["id"] for item in newer["items"]]
            == [item["id"] for item in second["items"]],
            "newer page must be the adjacent previous page without a gap",
        )
        return "newer direction keeps adjacent row"

    def dns_pages() -> str:
        first = api.json("/api/v1/dns/queries?limit=5")
        cursor = first.get("older_cursor")
        check(cursor, "missing DNS cursor")
        second = api.json(f"/api/v1/dns/queries?limit=5&cursor={quote(cursor)}&dir=older")
        check(len(second["items"]) > 0, "second DNS page empty")
        return "DNS keyset pagination"

    run_case("pagination", "traffic keyset pagination", traffic_pages)
    run_case("pagination", "traffic newer pagination", newer_pages)
    run_case("pagination", "DNS keyset pagination", dns_pages)


def test_settings(api: Api) -> None:
    def system_roundtrip() -> str:
        payload = api.json("/api/v1/settings/system")
        settings = payload["settings"]
        response = api.put("/api/v1/settings/system", json=settings)
        check(response.status_code == 200, f"save system: {response.status_code} {response.text}")
        restored = response.json()["settings"]
        check(restored["capture_max_bytes"] == settings["capture_max_bytes"], "capture limit changed")
        return "system settings round-trip"

    def retention_roundtrip() -> str:
        current = api.json("/api/v1/settings/retention")
        response = api.put("/api/v1/settings/retention", json=current)
        check(response.status_code == 200, f"save retention: {response.status_code}")
        return "retention round-trip"

    def dns_settings_roundtrip() -> str:
        current = api.json("/api/v1/dns/settings")
        response = api.put("/api/v1/dns/settings", json=current)
        check(response.status_code == 200, f"save DNS settings: {response.status_code} {response.text}")
        return "DNS settings round-trip"

    def escape_roundtrip() -> str:
        response = api.post("/api/v1/system/escape", json={"mode": "relay"})
        check(response.status_code == 200, f"escape relay: {response.status_code}")
        response = api.post("/api/v1/system/escape", json={"mode": "normal"})
        check(response.status_code == 200, f"escape normal: {response.status_code}")
        current = api.json("/api/v1/system/escape")
        check(current["mode"] == "normal", f"mode {current}")
        return "relay and normal restored"

    def egress_check() -> str:
        response = api.get("/api/v1/system/egress-check", params={"target": "1.1.1.1:443"})
        check(response.status_code == 200, f"status {response.status_code}")
        payload = response.json()
        check(payload["ok"] is False or bool(payload.get("local_addr")), f"unexpected result {payload}")
        return f"ok={payload['ok']} error={payload.get('error')}"

    run_case("settings", "system settings round-trip", system_roundtrip)
    run_case("settings", "retention round-trip", retention_roundtrip)
    run_case("settings", "DNS settings round-trip", dns_settings_roundtrip)
    run_case("settings", "escape mode round-trip", escape_roundtrip)
    run_case("settings", "egress check endpoint", egress_check)


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round((pct / 100) * (len(ordered) - 1)))))
    return ordered[index]


async def _bench_http(
    url: str,
    proxy: str | None,
    total: int,
    concurrency: int,
    verify: str | None = None,
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    limits = httpx.Limits(max_connections=concurrency, max_keepalive_connections=concurrency)
    async with httpx.AsyncClient(
        proxy=proxy,
        verify=verify if verify else True,
        trust_env=False,
        timeout=30,
        limits=limits,
        headers=headers or {},
    ) as client:
        semaphore = asyncio.Semaphore(concurrency)
        latencies: list[float] = []
        errors = 0

        async def one() -> None:
            nonlocal errors
            async with semaphore:
                started = time.perf_counter()
                try:
                    response = await client.get(url)
                    latency = (time.perf_counter() - started) * 1000
                    if response.status_code != 200:
                        errors += 1
                    else:
                        latencies.append(latency)
                except Exception:
                    errors += 1

        started = time.perf_counter()
        await asyncio.gather(*(one() for _ in range(total)))
        elapsed = time.perf_counter() - started
        return {
            "url": url,
            "proxy": proxy or "direct",
            "total": total,
            "concurrency": concurrency,
            "elapsed_s": round(elapsed, 3),
            "rps": round(total / elapsed, 1) if elapsed else 0,
            "errors": errors,
            "p50_ms": round(percentile(latencies, 50), 2),
            "p95_ms": round(percentile(latencies, 95), 2),
            "p99_ms": round(percentile(latencies, 99), 2),
            "avg_ms": round(statistics.fmean(latencies), 2) if latencies else 0,
        }


def _median_bench(
    url: str,
    proxy: str | None,
    headers: dict[str, str] | None = None,
    rounds: int = 3,
) -> dict[str, Any]:
    runs = [
        asyncio.run(_bench_http(url, proxy, 3000, 50, headers=headers))
        for _ in range(rounds)
    ]
    runs.sort(key=lambda item: item["rps"])
    return runs[len(runs) // 2]


def test_performance(online: bool) -> None:
    direct = _median_bench("http://static:80/perf", None)
    proxied = _median_bench("http://static:80/perf", PROXY)
    transparent = _median_bench(
        "http://warden:80/perf",
        None,
        headers={"Host": "static"},
    )
    PERF.append({**direct, "name": "HTTP direct (nginx)"})
    PERF.append({**proxied, "name": "HTTP via Warden proxy (nginx)"})
    PERF.append({**transparent, "name": "HTTP via Warden transparent proxy (nginx)"})
    ratio = proxied["rps"] / direct["rps"] if direct["rps"] else 0
    transparent_ratio = transparent["rps"] / direct["rps"] if direct["rps"] else 0
    threshold_rps = max(200, direct["rps"] * 0.5)
    threshold_p95 = max(100, direct["p95_ms"] * 2)
    run_case(
        "performance",
        "HTTP proxy throughput",
        lambda: (
            f"{proxied['rps']} req/s vs direct {direct['rps']} req/s ({ratio:.0%}), "
            f"p95 {proxied['p95_ms']}ms, errors {proxied['errors']}"
            if proxied["errors"] == 0 and proxied["rps"] >= threshold_rps and proxied["p95_ms"] <= threshold_p95
            else (_ for _ in ()).throw(AssertionError(f"below expected: {proxied}; direct {direct}"))
        ),
    )

    run_case(
        "performance",
        "HTTP transparent proxy throughput",
        lambda: (
            f"{transparent['rps']} req/s vs direct {direct['rps']} req/s "
            f"({transparent_ratio:.0%}), p95 {transparent['p95_ms']}ms, "
            f"errors {transparent['errors']}"
            if transparent["errors"] == 0 and transparent["rps"] >= direct["rps"] * 0.90
            else (_ for _ in ()).throw(AssertionError(f"below 90%: {transparent}; direct {direct}"))
        ),
    )

    def dns_bench() -> str:
        total = 600
        workers = 40
        latencies: list[float] = []
        errors = 0

        def one() -> None:
            nonlocal errors
            started = time.perf_counter()
            try:
                response = dns_query("example.com", timeout=2)
                if response.rcode() != 0:
                    errors += 1
                else:
                    latencies.append((time.perf_counter() - started) * 1000)
            except Exception:
                errors += 1

        started = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            list(pool.map(lambda _: one(), range(total)))
        elapsed = time.perf_counter() - started
        result = {
            "name": "DNS cached lookup",
            "url": f"{DNS_ADDR}:{DNS_PORT} example.com A",
            "proxy": "direct UDP",
            "total": total,
            "concurrency": workers,
            "elapsed_s": round(elapsed, 3),
            "rps": round(total / elapsed, 1) if elapsed else 0,
            "errors": errors,
            "p50_ms": round(percentile(latencies, 50), 2),
            "p95_ms": round(percentile(latencies, 95), 2),
            "p99_ms": round(percentile(latencies, 99), 2),
            "avg_ms": round(statistics.fmean(latencies), 2) if latencies else 0,
        }
        PERF.append(result)
        if errors > total * 0.01 or result["rps"] < 300:
            raise AssertionError(f"below expected: {result}")
        return f"{result['rps']} qps, p95 {result['p95_ms']}ms, errors {errors}"

    run_case("performance", "DNS query throughput", dns_bench)

    if online:
        https = asyncio.run(_bench_http("https://www.example.com/", PROXY, 120, 12, verify=str(CA_PATH)))
        PERF.append({**https, "name": "HTTPS MITM via Warden"})
        run_case(
            "performance",
            "HTTPS MITM throughput",
            lambda: (
                f"{https['rps']} req/s, p95 {https['p95_ms']}ms, errors {https['errors']}"
                if https["errors"] == 0
                else (_ for _ in ()).throw(AssertionError(f"errors: {https}"))
            ),
        )
    else:
        run_case("performance", "HTTPS MITM throughput", lambda: (_ for _ in ()).throw(Skip("public internet unavailable")))


def inventory(api: Api) -> dict[str, Any]:
    return {
        "rules": [rule["name"] for rule in api.json("/api/v1/rules")],
        "groups": [group["name"] for group in api.json("/api/v1/groups")],
        "dns_policies": [policy["name"] for policy in api.json("/api/v1/dns/policies")],
        "ca": api.json("/api/v1/ca"),
    }


def write_report(api: Api, started_at: float) -> Path:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    passed = sum(1 for result in RESULTS if result.status == "PASS")
    failed = sum(1 for result in RESULTS if result.status == "FAIL")
    skipped = sum(1 for result in RESULTS if result.status == "SKIP")
    duration = time.monotonic() - started_at

    lines: list[str] = []
    lines.append("# Warden E2E test report")
    lines.append("")
    lines.append(f"- 时间: {time.strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append(f"- 版本: {INFO.get('version')}")
    lines.append(f"- 部署模式: {INFO.get('mode')}")
    lines.append(f"- 总耗时: {duration:.1f}s")
    lines.append(f"- 结果: {passed} passed / {failed} failed / {skipped} skipped")
    lines.append("")
    lines.append("## 功能测试")
    lines.append("")
    lines.append("| 分类 | 用例 | 结果 | 耗时 | 说明 |")
    lines.append("|---|---|---|---|---|")
    for result in RESULTS:
        detail = result.detail.replace("\n", " ").replace("|", "\\|")
        if len(detail) > 180:
            detail = detail[:177] + "..."
        lines.append(
            f"| {result.category} | {result.name} | {result.status} | {result.duration_ms:.0f}ms | {detail} |"
        )
    lines.append("")
    lines.append("## 性能测试")
    lines.append("")
    if PERF:
        lines.append("| 场景 | 总数 | 并发 | RPS/QPS | p50 | p95 | p99 | 错误 | 耗时 |")
        lines.append("|---|---|---|---|---|---|---|---|---|")
        for item in PERF:
            lines.append(
                f"| {item['name']} | {item['total']} | {item['concurrency']} | {item['rps']} | "
                f"{item['p50_ms']}ms | {item['p95_ms']}ms | {item['p99_ms']}ms | {item['errors']} | {item['elapsed_s']}s |"
            )
    else:
        lines.append("无性能数据。")
    lines.append("")
    lines.append("### 性能判定阈值")
    lines.append("")
    lines.append("- HTTP 经 Warden 代理：0 错误、≥ max(200 req/s, 直连吞吐的 50%)、p95 ≤ max(100ms, 直连 p95 的 2 倍)。")
    lines.append("- HTTP 透明代理：0 错误、吞吐 ≥ 直连的 90%。")
    lines.append("- DNS 缓存查询：错误率 ≤ 1%、≥ 300 qps。")
    lines.append("- HTTPS MITM：0 错误（仅在公网可用时执行）。")
    lines.append("")
    lines.append("## 保留的测试数据")
    lines.append("")
    inv = inventory(api)
    lines.append(f"- 规则: {', '.join(inv['rules']) or '无'}")
    lines.append(f"- 对象组: {', '.join(inv['groups']) or '无'}")
    lines.append(f"- DNS 策略: {', '.join(inv['dns_policies']) or '无'}")
    lines.append(f"- CA: {', '.join(ca.get('name', '?') for ca in inv['ca']) or '无'}")
    lines.append("")
    lines.append("原始结果: `results.json`。测试容器与 Warden 环境保持运行，便于继续观察。")

    report = RESULTS_DIR / "report.md"
    report.write_text("\n".join(lines))
    (RESULTS_DIR / "results.json").write_text(
        json.dumps(
            {
                "info": INFO,
                "results": [dataclasses.asdict(result) for result in RESULTS],
                "performance": PERF,
                "inventory": inv,
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--results", default="/results")
    args = parser.parse_args()
    global RESULTS_DIR
    RESULTS_DIR = Path(args.results)
    started_at = time.monotonic()

    api = Api()
    global DNS_ADDR
    DNS_ADDR = socket.gethostbyname("warden")
    clean_test_entities(api)
    setup_ca(api)
    online = internet_available()
    INFO["internet"] = online

    test_auth_and_api(api)
    test_certificates(api)
    test_rule_crud(api)
    setup = setup_functional_rules(api)
    time.sleep(6)  # rule set reloads every 5 seconds
    test_http_rules(api, setup)
    test_https_mitm(api, online)
    test_streams(api)
    test_live(api)
    test_body_capture(api)
    test_dns(api)
    test_audit_filters(api)
    test_pagination(api)
    test_settings(api)
    test_performance(online)

    report = write_report(api, started_at)
    print(f"report written to {report}")
    failed = [result for result in RESULTS if result.status == "FAIL"]
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
