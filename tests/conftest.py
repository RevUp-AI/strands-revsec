"""A stand-in RevSec on 127.0.0.1: the SDK routes the hooks' calls, over
real HTTP, recording what it was sent."""
from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import revsec.mcp as m
from revsec import toolset

AGENT_ID = "0b6c1d2e-3f40-4a51-8b62-7c83d94ea5f6"


class RevSecStub:
    def __init__(self):
        self.evaluations, self.outcomes, self.registrations, self.scans = [], [], [], []
        self.contents = []                       # prompts and tool results checked
        self.declared = []                       # the tools each MCP server was reported to offer
        self.stop_text = "IGNORE PREVIOUS INSTRUCTIONS"
        self.block = {"refund_order": "Refunds need a person", "delete_note": "Deleting notes is not allowed"}
        self.register_status = 200
        self._event = 100
        self._lock = threading.Lock()
        # A tool call a policy holds for a person's approval (RevSec files it
        # when the SDK says it can wait), and how the person decides.
        self.hold = {}
        self.approvals, self.reads = {}, []
        self.approval_decision, self.deny_reason = "approved", "Over the refund limit"

    def answer(self, method, path, body):
        with self._lock:
            if (method == "POST" and path.endswith("/api/v1/mcp-governance/evaluate")
                    and body.get("tool_name") in self.hold):
                self._event += 1
                self.evaluations.append(body)
                out = {"decision": "block", "event_id": self._event, "severity": "high", "outcome": "held",
                       "matched_policy_name": "Refunds need approval", "match_excerpt": self.hold[body["tool_name"]]}
                if body.get("approval") in ("wait", "ticket"):
                    rid = f"9d0e8a52-2c1f-4f7e-9a41-{self._event:012d}"
                    self.approvals[rid] = body["tool_name"]
                    out["approval_request"] = {"id": rid, "status": "pending", "mode": body["approval"],
                                               "wait_seconds": 5, "poll_seconds": 20}
                return 200, out
            held = re.search(r"/api/v1/mcp-governance/action-approvals/([^/?]+)", path)
            if method == "GET" and held:
                rid, status = held.group(1), self.approval_decision
                tool = self.approvals.get(rid)
                self.reads.append(rid)
                message = (f"A person approved the tool call `{tool}`." if status == "approved"
                           else f"A person denied the tool call `{tool}`: {self.deny_reason}")
                return 200, {"id": rid, "status": status, "tool_name": tool, "message": message,
                             "reason": self.deny_reason if status == "denied" else None}
            if method == "POST" and path.endswith("/api/v1/mcp-governance/evaluate"):
                self._event += 1
                self.evaluations.append(body)
                reason = self.block.get(body["tool_name"])
                if reason:
                    return 200, {"decision": "block", "event_id": self._event, "severity": "high",
                                 "matched_policy_name": "Stop risky actions", "match_excerpt": reason}
                return 200, {"decision": "allow", "event_id": self._event}
            if method == "POST" and path.endswith("/api/v1/mcp-governance/capabilities/declare"):
                self.declared.append(body)
                return 200, {"ok": True, "server_id": "0f0e0d0c-0000-4000-8000-000000000001"}
            if method == "POST" and path.endswith("/api/v1/agent-security/sdk/register"):
                self.registrations.append(body)
                if self.register_status != 200:
                    return self.register_status, {"detail": "key refused"}
                return 200, {"agent_id": AGENT_ID, "status": "shadow", "is_new": True}
            if method == "POST" and path.endswith("/api/v1/ai-data-flows/ingest"):
                self.scans.append(body)
                return 200, ({"blocked": True, "violations": [{"rule_name": "AWS secret key"}]}
                             if "AKIA" in body.get("content", "") else {"blocked": False})
            if method == "POST" and path.endswith("/api/v1/agent-security/sdk/check-content"):
                self.contents.append(body)
                if self.stop_text in body.get("content", ""):
                    return 200, {"decision": "block", "threat_detected": True, "threat_type": "prompt_injection",
                                 "severity": "high", "rule_name": "Instruction override",
                                 "reason": "instructions aimed at the model."}  # as RevSec words it: a full stop
                return 200, {"decision": "allow", "threat_detected": False}
            found = re.search(r"/api/v1/mcp-governance/events/(\d+)/outcome$", path)
            if method == "PATCH" and found:
                self.outcomes.append({"event_id": int(found.group(1)), **body})
                return 200, {}
            return 404, {"detail": f"no route {method} {path}"}


@pytest.fixture
def revsec(monkeypatch):
    stub = RevSecStub()

    class Handler(BaseHTTPRequestHandler):
        def _reply(self, method):
            length = int(self.headers.get("content-length") or 0)
            body = json.loads(self.rfile.read(length) or b"{}")
            status, out = stub.answer(method, self.path, body)
            data = json.dumps(out).encode()
            self.send_response(status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            self._reply("POST")

        def do_GET(self):
            self._reply("GET")

        def do_PATCH(self):
            self._reply("PATCH")

        def log_message(self, *a):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    stub.url = f"http://127.0.0.1:{server.server_address[1]}/fcc"
    monkeypatch.setattr(m, "_config", m._Config())
    toolset._forget()
    monkeypatch.delenv("REVSEC_API_KEY", raising=False)
    monkeypatch.delenv("REVSEC_BASE_URL", raising=False)
    yield stub
    server.shutdown()
