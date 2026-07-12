"""Identificación de servicios: puerto conocido + fingerprint por banner."""

from __future__ import annotations

import re

# Subconjunto pragmático de /etc/services (los puertos que más aparecen
# en una auditoría). Suficiente para dar contexto sin depender de sistema.
COMMON_PORTS: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    111: "rpcbind",
    135: "msrpc",
    139: "netbios-ssn",
    143: "imap",
    443: "https",
    445: "microsoft-ds",
    993: "imaps",
    995: "pop3s",
    1433: "mssql",
    1521: "oracle",
    2049: "nfs",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    5900: "vnc",
    6379: "redis",
    8080: "http-proxy",
    8443: "https-alt",
    9200: "elasticsearch",
    27017: "mongodb",
}

# Los puertos "top" que se escanean por defecto si el usuario no indica rango.
DEFAULT_TOP_PORTS: tuple[int, ...] = (
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
    993, 995, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443,
)

# Reglas simples de fingerprint a partir del banner recibido.
_BANNER_SIGNATURES: tuple[tuple[str, str], ...] = (
    (r"SSH-\d", "ssh"),
    (r"220.*(FTP|FileZilla|vsFTPd|ProFTPD)", "ftp"),
    (r"220.*SMTP|ESMTP", "smtp"),
    (r"HTTP/\d\.\d", "http"),
    (r"Server:\s*Apache", "http (Apache)"),
    (r"Server:\s*nginx", "http (nginx)"),
    (r"-ERR|(\+OK)", "pop3/redis"),
    (r"IMAP", "imap"),
    (r"mysql_native_password|MariaDB", "mysql"),
)


def service_for_port(port: int) -> str:
    """Devuelve el nombre de servicio típico para un puerto conocido."""
    return COMMON_PORTS.get(port, "unknown")


def fingerprint(port: int, banner: str | None) -> str:
    """Identifica el servicio combinando el puerto y, si hay, el banner.

    El banner tiene prioridad porque es evidencia real de lo que responde
    el host; el puerto es solo una convención.
    """
    if banner:
        for pattern, name in _BANNER_SIGNATURES:
            if re.search(pattern, banner, re.IGNORECASE):
                return name
    return service_for_port(port)
