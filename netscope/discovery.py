"""Host discovery: barrido de una red para detectar hosts vivos.

Se usa un "ping TCP": se intenta conectar a unos pocos puertos habituales.
- Si el puerto acepta la conexión  -> host vivo (servicio abierto).
- Si el puerto RECHAZA (RST)        -> host vivo (pila TCP responde).
- Si hay timeout en todos           -> se asume host caído/filtrado.

Ventaja frente a ICMP: no requiere privilegios de root.
"""

from __future__ import annotations

import asyncio
import ipaddress
from dataclasses import dataclass

# Puertos de tanteo: si alguno responde (aunque sea con RST), el host existe.
_DISCOVERY_PORTS: tuple[int, ...] = (80, 443, 22, 445, 3389)


@dataclass(frozen=True)
class HostResult:
    """Estado de un host tras el barrido."""

    host: str
    is_alive: bool


async def _tcp_ping(host: str, timeout: float, semaphore: asyncio.Semaphore) -> HostResult:
    async with semaphore:
        for port in _DISCOVERY_PORTS:
            try:
                conn = asyncio.open_connection(host, port)
                _, writer = await asyncio.wait_for(conn, timeout=timeout)
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass
                return HostResult(host=host, is_alive=True)  # aceptó -> vivo
            except asyncio.TimeoutError:
                continue  # filtrado: probamos el siguiente puerto
            except ConnectionRefusedError:
                return HostResult(host=host, is_alive=True)  # RST -> vivo
            except OSError:
                continue
        return HostResult(host=host, is_alive=False)


def expand_targets(target: str) -> list[str]:
    """Expande un objetivo a una lista de IPs.

    Acepta:
      - IP suelta:        '192.168.1.10'
      - CIDR:             '192.168.1.0/24'  (excluye red y broadcast)
      - Nombre de host:   'ejemplo.local'   (se devuelve tal cual)
    """
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        return [target]  # es un hostname, lo resolverá el sistema

    if net.num_addresses == 1:
        return [str(net.network_address)]
    return [str(ip) for ip in net.hosts()]


async def discover_hosts(
    target: str,
    *,
    concurrency: int = 256,
    timeout: float = 1.0,
    alive_only: bool = True,
) -> list[HostResult]:
    """Barre una red/CIDR y devuelve qué hosts están vivos."""
    hosts = expand_targets(target)
    semaphore = asyncio.Semaphore(concurrency)

    tasks = [_tcp_ping(h, timeout, semaphore) for h in hosts]
    results = await asyncio.gather(*tasks)

    if alive_only:
        results = [r for r in results if r.is_alive]
    return results
