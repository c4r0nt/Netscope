"""Formateo de resultados: tabla de consola, JSON y CSV."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone

from .scanner import PortResult


def to_console(host: str, results: list[PortResult]) -> str:
    """Tabla legible para terminal."""
    if not results:
        return f"[{host}] Sin puertos abiertos en el rango escaneado."

    header = f"Resultados para {host}  ({len(results)} puerto(s) abierto(s))"
    lines = [header, "=" * len(header), ""]
    lines.append(f"{'PUERTO':<8}{'ESTADO':<9}{'SERVICIO':<20}BANNER")
    lines.append(f"{'-' * 6:<8}{'-' * 6:<9}{'-' * 8:<20}{'-' * 6}")

    for r in results:
        banner = (r.banner or "").splitlines()[0] if r.banner else ""
        if len(banner) > 40:
            banner = banner[:37] + "..."
        lines.append(
            f"{r.port:<8}{'open':<9}{(r.service or 'unknown'):<20}{banner}"
        )
    return "\n".join(lines)


def _serialize(results: list[PortResult]) -> list[dict]:
    return [
        {
            "host": r.host,
            "port": r.port,
            "state": "open" if r.is_open else "closed",
            "service": r.service,
            "banner": r.banner,
        }
        for r in results
    ]


def to_json(host: str, results: list[PortResult]) -> str:
    """Informe JSON con metadatos, apto para pipelines o SIEM."""
    payload = {
        "target": host,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "open_ports": len(results),
        "results": _serialize(results),
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def to_csv(host: str, results: list[PortResult]) -> str:
    """Informe CSV (útil para abrir en hoja de cálculo)."""
    buffer = io.StringIO()
    writer = csv.DictWriter(
        buffer, fieldnames=["host", "port", "state", "service", "banner"]
    )
    writer.writeheader()
    for row in _serialize(results):
        writer.writerow(row)
    return buffer.getvalue()


FORMATTERS = {
    "console": to_console,
    "json": to_json,
    "csv": to_csv,
}


def render(host: str, results: list[PortResult], fmt: str = "console") -> str:
    """Punto de entrada único para renderizar en el formato pedido."""
    try:
        return FORMATTERS[fmt](host, results)
    except KeyError:
        raise ValueError(f"Formato no soportado: {fmt}") from None
