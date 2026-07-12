"""NetScope: auditor de red asíncrono (host discovery + escaneo de puertos).

Uso ético
---------
NetScope es una herramienta de AUDITORÍA. Escanea únicamente:
  - Redes de tu propiedad.
  - Sistemas para los que dispongas de autorización explícita y por escrito.

Escanear infraestructura ajena sin permiso puede ser ilegal en tu jurisdicción
(en España, art. 197 bis y ss. del Código Penal). El autor no se hace
responsable de un uso indebido de esta herramienta.
"""

__version__ = "0.1.0"
__author__ = "c4r0nt"

from .scanner import PortResult, scan_ports
from .discovery import HostResult, discover_hosts

__all__ = [
    "PortResult",
    "scan_ports",
    "HostResult",
    "discover_hosts",
    "__version__",
]
