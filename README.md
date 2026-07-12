# NetScope 🔎

**Auditor de red asíncrono en Python**: descubre hosts vivos y escanea puertos
identificando servicios por *fingerprint* de banner. Rápido gracias a `asyncio`,
con salida en **consola, JSON y CSV** lista para integrar en pipelines o un SIEM.

> Tercer proyecto de la serie de seguridad de **c4r0nt**, en la línea *blue team /
> auditoría* junto a **PhishCheck** (análisis de phishing/DFIR).

---

## ⚠️ Uso ético

NetScope es una herramienta de **auditoría**. Úsala **solo** en:

- Redes de tu propiedad.
- Sistemas con **autorización explícita y por escrito**.

Escanear infraestructura ajena sin permiso puede constituir delito (en España,
arts. 197 bis y ss. del Código Penal). El uso indebido es responsabilidad de
quien lo ejecuta.

---

## ✨ Características

- **Escaneo de puertos TCP asíncrono** con concurrencia configurable.
- **Descubrimiento de hosts** por *TCP ping* (sin necesidad de `root`, a
  diferencia de ICMP), soporta notación **CIDR** (`192.168.1.0/24`).
- **Fingerprint de servicios**: combina puerto conocido + banner real
  (el banner tiene prioridad como evidencia).
- **Tres formatos de salida**: tabla de consola, JSON con metadatos y CSV.
- **CLI limpia** con subcomandos, empaquetada e instalable.
- **Suite de tests** (unitarios + integración con servidores locales reales).

---

## 🚀 Instalación

```bash
git clone https://github.com/c4r0nt/netscope.git
cd netscope
pip install -e ".[dev]"   # -e para desarrollo; [dev] añade pytest
```

Requiere **Python 3.10+**. El núcleo usa solo la librería estándar.

---

## 🛠️ Uso

### Escanear puertos de un host

```bash
# Puertos "top" por defecto
netscope scan 192.168.1.10

# Rango y puertos concretos
netscope scan 192.168.1.10 -p 22,80,443,8000-8100

# Salida JSON a fichero, más rápido y sin banners
netscope scan 192.168.1.10 -p 1-1024 --no-banner -c 500 -f json -o informe.json
```

### Descubrir hosts vivos en una red

```bash
netscope discover 192.168.1.0/24
```

### Opciones principales

| Opción | Descripción | Por defecto |
|--------|-------------|-------------|
| `-p, --ports` | Puertos: `22,80,8000-8010` | top habituales |
| `-c, --concurrency` | Conexiones simultáneas | `200` |
| `-t, --timeout` | Timeout por conexión (s) | `1.0` |
| `--no-banner` | No capturar banners | (captura) |
| `-f, --format` | `console` \| `json` \| `csv` | `console` |
| `-o, --output` | Guardar informe en fichero | stdout |

---

## 🧩 Uso como librería

```python
import asyncio
from netscope import scan_ports

async def main():
    results = await scan_ports("192.168.1.10", [22, 80, 443])
    for r in results:
        print(r.port, r.service, r.banner)

asyncio.run(main())
```

---

## 🧪 Tests

```bash
pytest -q
```

Los tests de integración levantan servidores TCP reales en `127.0.0.1`, así que
**no escanean nada externo**.

---

## 🏗️ Arquitectura

```
netscope/
├── scanner.py      # escaneo de puertos asíncrono + captura de banner
├── discovery.py    # barrido de red (TCP ping) + expansión de CIDR
├── services.py     # puerto→servicio y fingerprint por banner
├── report.py       # formatos de salida (console / json / csv)
├── cli.py          # interfaz de línea de comandos
└── __main__.py     # `python -m netscope`
```

**Decisiones de diseño destacables:**

- *TCP ping* en vez de ICMP para funcionar sin privilegios.
- `asyncio.Semaphore` para acotar la concurrencia y no saturar el objetivo.
- El *fingerprint* prioriza el banner sobre el número de puerto (evidencia > convención).
- Salida desacoplada del escaneo → fácil añadir formatos (XML, Markdown...).

---

## 🗺️ Roadmap

- [ ] Detección de versión más fina (más firmas de banner).
- [ ] Exportación a formato compatible con nmap / Greenbone.
- [ ] Escaneo UDP básico.
- [ ] Modo `--rate-limit` para escaneos sigilosos.

---

## 📄 Licencia

MIT © c4r0nt
