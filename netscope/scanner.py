"""Escaneo de puertos TCP asíncrono con captura de banner best-effort."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Iterable, Sequence

from .services import DEFAULT_TOP_PORTS, fingerprint

# Sondas que provocan que ciertos servicios "hablen" primero.
_PROBES: dict[int, bytes] = {
    80: b"HEAD / HTTP/1.0\r\n\r\n",
    8080: b"HEAD / HTTP/1.0\r\n\r\n",
    8000: b"HEAD / HTTP/1.0\r\n\r\n",
}


@dataclass(frozen=True)
class PortResult:
    """Resultado del sondeo de un único puerto."""

    host: str
    port: int
    is_open: bool
    service: str | None = None
    banner: str | None = None

    def __str__(self) -> str:  # representación compacta para logs
        state = "open" if self.is_open else "closed"
        extra = f" [{self.service}]" if self.service else ""
        return f"{self.host}:{self.port} {state}{extra}"


async def _read_banner(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    port: int,
    timeout: float,
) -> str | None:
    """Intenta leer un banner. Si el servicio calla, envía una sonda.

    Es best-effort: muchos servicios (o TLS en 443) no devolverán texto
    útil, y eso es correcto: devolvemos None sin romper el escaneo.
    """
    try:
        # Servicios "habladores" (SSH, FTP, SMTP) mandan banner al conectar.
        data = await asyncio.wait_for(reader.read(256), timeout=timeout)
        if not data and port in _PROBES:
            writer.write(_PROBES[port])
            await writer.drain()
            data = await asyncio.wait_for(reader.read(256), timeout=timeout)
        text = data.decode("utf-8", errors="replace").strip()
        return text or None
    except (asyncio.TimeoutError, OSError):
        return None


async def _probe_port(
    host: str,
    port: int,
    timeout: float,
    semaphore: asyncio.Semaphore,
    grab_banner: bool,
) -> PortResult:
    """Sondea un puerto concreto respetando el límite de concurrencia."""
    async with semaphore:
        try:
            conn = asyncio.open_connection(host, port)
            reader, writer = await asyncio.wait_for(conn, timeout=timeout)
        except (asyncio.TimeoutError, OSError):
            return PortResult(host=host, port=port, is_open=False)

        banner = None
        if grab_banner:
            banner = await _read_banner(reader, writer, port, timeout)

        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass

        return PortResult(
            host=host,
            port=port,
            is_open=True,
            service=fingerprint(port, banner),
            banner=banner,
        )


async def scan_ports(
    host: str,
    ports: Iterable[int] | None = None,
    *,
    concurrency: int = 200,
    timeout: float = 1.0,
    grab_banner: bool = True,
    open_only: bool = True,
) -> list[PortResult]:
    """Escanea un conjunto de puertos de un host de forma concurrente.

    Args:
        host: IP o nombre del objetivo (¡autorizado!).
        ports: iterable de puertos; por defecto, los "top" habituales.
        concurrency: nº máximo de conexiones simultáneas.
        timeout: segundos de espera por conexión/lectura.
        grab_banner: si captura banner de los puertos abiertos.
        open_only: si True, devuelve solo los puertos abiertos.

    Returns:
        Lista de PortResult ordenada por número de puerto.
    """
    port_list: Sequence[int] = list(ports) if ports is not None else list(DEFAULT_TOP_PORTS)
    semaphore = asyncio.Semaphore(concurrency)

    tasks = [
        _probe_port(host, port, timeout, semaphore, grab_banner)
        for port in port_list
    ]
    results = await asyncio.gather(*tasks)

    if open_only:
        results = [r for r in results if r.is_open]
    return sorted(results, key=lambda r: r.port)


def parse_ports(spec: str) -> list[int]:
    """Convierte un spec tipo '22,80,8000-8010' en una lista de puertos.

    Lanza ValueError si el formato o el rango no son válidos.
    """
    ports: set[int] = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start_s, end_s = chunk.split("-", 1)
            start, end = int(start_s), int(end_s)
            if start > end:
                raise ValueError(f"Rango invertido: {chunk}")
            ports.update(range(start, end + 1))
        else:
            ports.add(int(chunk))

    if not ports:
        raise ValueError("No se ha especificado ningún puerto")
    if any(p < 1 or p > 65535 for p in ports):
        raise ValueError("Los puertos deben estar entre 1 y 65535")
    return sorted(ports)
