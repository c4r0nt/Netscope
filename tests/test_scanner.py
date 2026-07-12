"""Tests de NetScope. Se levantan servidores locales reales (127.0.0.1)
para no depender de red externa ni escanear a nadie."""

import asyncio

import pytest

from netscope.scanner import parse_ports, scan_ports
from netscope.services import fingerprint, service_for_port
from netscope import report


# --- tests unitarios sin red -----------------------------------------

def test_parse_ports_simple():
    assert parse_ports("22,80,443") == [22, 80, 443]


def test_parse_ports_range():
    assert parse_ports("8000-8003") == [8000, 8001, 8002, 8003]


def test_parse_ports_dedup_and_sort():
    assert parse_ports("80,22,80,443") == [22, 80, 443]


def test_parse_ports_invalid_range():
    with pytest.raises(ValueError):
        parse_ports("100-50")


def test_parse_ports_out_of_bounds():
    with pytest.raises(ValueError):
        parse_ports("70000")


def test_service_for_port():
    assert service_for_port(22) == "ssh"
    assert service_for_port(9999) == "unknown"


def test_fingerprint_prioritises_banner():
    # aunque el puerto sea 9999 (desconocido), el banner manda
    assert fingerprint(9999, "SSH-2.0-OpenSSH_9.2") == "ssh"


def test_report_json_roundtrip():
    from netscope.scanner import PortResult
    results = [PortResult(host="127.0.0.1", port=22, is_open=True, service="ssh")]
    out = report.to_json("127.0.0.1", results)
    assert '"port": 22' in out
    assert '"service": "ssh"' in out


# --- tests de integración con servidor local -------------------------

@pytest.mark.asyncio
async def test_scan_detects_open_port():
    server = await asyncio.start_server(
        lambda r, w: w.close(), "127.0.0.1", 0
    )
    port = server.sockets[0].getsockname()[1]
    async with server:
        results = await scan_ports(
            "127.0.0.1", [port], timeout=1.0, grab_banner=False
        )
    assert len(results) == 1
    assert results[0].port == port
    assert results[0].is_open is True


@pytest.mark.asyncio
async def test_scan_reports_closed_port():
    # puerto casi con seguridad cerrado
    results = await scan_ports(
        "127.0.0.1", [1], timeout=0.5, open_only=False
    )
    assert results[0].is_open is False


@pytest.mark.asyncio
async def test_scan_grabs_banner():
    async def handler(reader, writer):
        writer.write(b"SSH-2.0-TestServer\r\n")
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        results = await scan_ports("127.0.0.1", [port], timeout=1.0)
    assert results[0].banner is not None
    assert "SSH-2.0" in results[0].banner
    assert results[0].service == "ssh"
