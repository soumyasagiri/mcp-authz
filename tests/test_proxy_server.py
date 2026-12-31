# SPDX-FileCopyrightText: 2026 Soumya Sagiri
# SPDX-License-Identifier: MIT
# Source: https://github.com/soumyasagiri/mcp-authz
"""Key selection in the Docker entrypoint, and forwarding of compact JSON."""
import asyncio
import importlib.util
import json
import pathlib
import socket

import aiohttp
import pytest
from aiohttp import web

from mcp_authz import run_proxy_server

ENTRY = pathlib.Path(__file__).parents[1] / "demo" / "proxy_entrypoint.py"


@pytest.fixture
def entry(monkeypatch):
    for name in ("DEMO_MODE", "JWKS_URI", "PUBLIC_KEY_PATH"):
        monkeypatch.delenv(name, raising=False)
    spec = importlib.util.spec_from_file_location("proxy_entrypoint", ENTRY)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_refuses_to_start_without_a_key(entry):
    with pytest.raises(SystemExit):
        entry.load_key_config()


def test_jwks_uri_is_used(entry, monkeypatch):
    monkeypatch.setenv("JWKS_URI", "https://auth.example/jwks.json")
    assert entry.load_key_config() == {"jwks_uri": "https://auth.example/jwks.json"}


def test_public_key_path_is_used(entry, monkeypatch, tmp_path):
    key = tmp_path / "key.pem"
    key.write_text("-----BEGIN PUBLIC KEY-----\nown\n-----END PUBLIC KEY-----")
    monkeypatch.setenv("PUBLIC_KEY_PATH", str(key))
    assert "own" in entry.load_key_config()["public_key"]


def test_demo_key_needs_demo_mode(entry, monkeypatch):
    monkeypatch.setenv("DEMO_MODE", "true")
    assert entry.load_key_config() == {"public_key": entry.DEMO_PUBLIC_KEY}


def _port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def test_compact_json_reaches_upstream():
    seen = []

    async def upstream(request):
        seen.append(await request.json())
        return web.json_response({"ok": True})

    app = web.Application()
    app.router.add_post("/", upstream)
    runner = web.AppRunner(app)
    await runner.setup()
    up, port = _port(), _port()
    await web.TCPSite(runner, "127.0.0.1", up).start()
    task = asyncio.create_task(run_proxy_server(
        None, upstream_url=f"http://127.0.0.1:{up}/", host="127.0.0.1", port=port))
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"a": [1, 2]}}
    try:
        await asyncio.sleep(0.3)
        async with aiohttp.ClientSession() as s:
            async with s.post(f"http://127.0.0.1:{port}/mcp",
                              data=json.dumps(body, separators=(",", ":")),
                              headers={"Content-Type": "application/json"}) as r:
                assert r.status == 200
        assert seen == [body]
    finally:
        task.cancel()
        await runner.cleanup()
