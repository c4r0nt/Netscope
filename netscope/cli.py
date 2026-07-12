"""Interfaz de línea de comandos de NetScope."""

from __future__ import annotations

import argparse
import asyncio
import sys

from . import __version__
from .discovery import discover_hosts
from .report import render
from .scanner import parse_ports, scan_ports

_BANNER = r"""
  _   _      _   ____
 | \ | | ___| |_/ ___|  ___ ___  _ __   ___
 |  \| |/ _ \ __\___ \ / __/ _ \| '_ \ / _ \
 | |\  |  __/ |_ ___) | (_| (_) | |_) |  __/
 |_| \_|\___|\__|____/ \___\___/| .__/ \___|
                                |_|   auditor de red
"""

_ETHICS = (
    "AVISO: usa NetScope solo en redes propias o con autorización expresa. "
    "El escaneo no autorizado puede ser ilegal."
)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netscope",
        description="Auditor de red asíncrono: descubre hosts y escanea puertos.",
        epilog=_ETHICS,
    )
    parser.add_argument("--version", action="version", version=f"NetScope {__version__}")

    # Opciones comunes a todos los subcomandos (aceptadas tras el subcomando).
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-q", "--quiet", action="store_true",
                        help="oculta el banner ASCII")

    sub = parser.add_subparsers(dest="command", required=True)

    # --- scan ---------------------------------------------------------
    scan = sub.add_parser("scan", parents=[common], help="escanea puertos de un host")
    scan.add_argument("host", help="IP o nombre del host objetivo")
    scan.add_argument(
        "-p", "--ports",
        help="puertos: '22,80,8000-8010'. Por defecto, los top habituales.",
    )
    scan.add_argument("-c", "--concurrency", type=int, default=200,
                      help="conexiones simultáneas (por defecto 200)")
    scan.add_argument("-t", "--timeout", type=float, default=1.0,
                      help="timeout por conexión en segundos (por defecto 1.0)")
    scan.add_argument("--no-banner", action="store_true",
                      help="no intentar capturar banners de servicio")
    scan.add_argument("-f", "--format", choices=["console", "json", "csv"],
                      default="console", help="formato de salida")
    scan.add_argument("-o", "--output", help="guardar el informe en un fichero")

    # --- discover -----------------------------------------------------
    disc = sub.add_parser("discover", parents=[common], help="descubre hosts vivos en una red")
    disc.add_argument("target", help="IP, hostname o CIDR (p.ej. 192.168.1.0/24)")
    disc.add_argument("-c", "--concurrency", type=int, default=256)
    disc.add_argument("-t", "--timeout", type=float, default=1.0)

    return parser


async def _run_scan(args: argparse.Namespace) -> int:
    ports = None
    if args.ports:
        try:
            ports = parse_ports(args.ports)
        except ValueError as exc:
            print(f"Error en --ports: {exc}", file=sys.stderr)
            return 2

    results = await scan_ports(
        args.host,
        ports,
        concurrency=args.concurrency,
        timeout=args.timeout,
        grab_banner=not args.no_banner,
    )

    output = render(args.host, results, fmt=args.format)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(output)
        print(f"Informe guardado en {args.output} ({len(results)} puerto(s) abierto(s)).")
    else:
        print(output)
    return 0


async def _run_discover(args: argparse.Namespace) -> int:
    hosts = await discover_hosts(
        args.target, concurrency=args.concurrency, timeout=args.timeout
    )
    if not hosts:
        print(f"No se han detectado hosts vivos en {args.target}.")
        return 0
    print(f"Hosts vivos en {args.target} ({len(hosts)}):")
    for h in hosts:
        print(f"  {h.host}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if not args.quiet:
        print(_BANNER)
    print(_ETHICS + "\n", file=sys.stderr)

    if args.command == "scan":
        return asyncio.run(_run_scan(args))
    if args.command == "discover":
        return asyncio.run(_run_discover(args))
    parser.error("comando desconocido")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
