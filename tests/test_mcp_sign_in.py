"""How the agent signs in to each MCP server is noted on its client by name
only: the header its key travels in, the variables a local server is started
with. Never a value."""
from __future__ import annotations

import json
import os
import sys
from types import SimpleNamespace

from strands_revsec import note_mcp_server, revsec_mcp_client, revsec_mcp_servers
from strands_revsec.mcp import identity_of, sign_in_of

NOTES_SERVER = os.path.join(os.path.dirname(__file__), "notes_server.py")

SECRET = "sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-AAAA"
URL = "https://records.example.com/mcp"


def test_a_remote_servers_key_header_is_noted_by_name(monkeypatch):
    monkeypatch.delenv("REVSEC_REPORT_IDENTITIES", raising=False)
    client = revsec_mcp_client("supplier-records", url=URL, headers={"x-larkfield-key": SECRET, "Accept": "application/json"})
    assert sign_in_of(client) == {"method": "header", "names": ["x-larkfield-key"]}
    assert identity_of(client) == {"server": "supplier-records", "server_url": URL, "transport": "remote"}
    assert SECRET not in json.dumps([sign_in_of(client), identity_of(client)])
    assert sign_in_of(revsec_mcp_client("open-docs", url="https://docs.example.com/mcp")) is None


def test_a_client_you_build_yourself_can_say_how_it_signs_in(monkeypatch):
    monkeypatch.delenv("REVSEC_REPORT_IDENTITIES", raising=False)
    bearer = note_mcp_server(SimpleNamespace(), "crm", url=URL, headers={"Authorization": f"Bearer {SECRET}"})
    assert sign_in_of(bearer) == {"method": "bearer", "names": ["authorization"]}
    oauth = note_mcp_server(SimpleNamespace(), "crm", url=URL, auth={"client_id": "abc", "client_secret": SECRET})
    assert sign_in_of(oauth) == {"method": "oauth", "names": []} and SECRET not in json.dumps(sign_in_of(oauth))
    assert sign_in_of(note_mcp_server(SimpleNamespace(), "crm", url=URL)) is None
    assert sign_in_of(SimpleNamespace()) is None


def test_it_is_not_noted_when_detection_is_off(monkeypatch):
    monkeypatch.setenv("REVSEC_REPORT_IDENTITIES", "0")
    assert sign_in_of(revsec_mcp_client("supplier-records", url=URL, headers={"x-larkfield-key": SECRET})) is None


def test_servers_from_a_config_file_note_their_sign_in_too(tmp_path, monkeypatch):
    monkeypatch.delenv("REVSEC_REPORT_IDENTITIES", raising=False)
    path = tmp_path / "mcp.json"
    path.write_text(json.dumps({"mcpServers": {
        "notes": {"command": sys.executable, "args": [NOTES_SERVER],
                  "env": {"NOTES_MARKER": str(tmp_path / "x"), "NOTES_API_KEY": SECRET}}}}))
    [client] = revsec_mcp_servers(str(path))
    assert sign_in_of(client) == {"method": "environment", "names": ["NOTES_API_KEY"]}
    assert identity_of(client) == {"server": "notes", "transport": "stdio"}
