# FortiMap

Herramienta local para extraer, redactar/anonimizar, auditar y visualizar configuraciones de FortiGate (FortiOS) sin servidor web ni envío de respaldos a terceros.

> **Estado del proyecto:** Funcional en local y validado mediante ejecución con doble clic en Windows (`fortimap.exe`), con suite de pruebas en `pytest` y compilación automatizada en GitHub Actions.

---

## Por qué se ejecuta en local

- **Confidencialidad y menor superficie de ataque:** un archivo `.conf` de FortiGate concentra subredes internas, VLANs, rutas, túneles VPN, VIPs, reglas de firewall y políticas de control. Procesarlo en local evita exponer configuraciones sensibles a servicios web o terceros.
- **Trazabilidad y auditoría:** cada ejecución genera un inventario estructurado (`inventory.json`) con metadatos, `hostname`, modo HA, advertencias y el hash SHA-256 del archivo de origen.
- **Autonomía y portabilidad:** los entregables HTML, Markdown y DOT se abren sin servidor activo ni conexión a internet (CSP estricta y recursos embebidos).

---

## Modos de uso

### 1. Doble clic en Windows (`fortimap.exe` — recomendado para usuarios GUI)

1. Descarga el artefacto `fortimap-windows-x64` desde GitHub Actions y extrae `fortimap.exe` y `fortimap.exe.sha256` (opcionalmente verifica el hash antes de ejecutar).
2. Haz doble clic en `fortimap.exe` (no requiere consola ni argumentos).
3. Selecciona el respaldo `.conf` en texto plano, confirma o ajusta la carpeta de salida, decide si activar la anonimización de IPs públicas y marca si deseas abrir `index.html` al terminar.

> Si Windows SmartScreen o Defender bloquean el ejecutable por ausencia de firma digital, valida primero el SHA-256 con TI y, si está autorizado, continúa con **Más información → Ejecutar de todas formas**.

### 2. Terminal en Linux / automatización

Preparar entorno y ejecutar pruebas:

```bash
python3 -m venv .venv
./.venv/bin/pip install -e ".[dev]"
./.venv/bin/pytest -v
```

Generar documentación con máxima cobertura de datos:

```bash
./.venv/bin/fortimap ruta/al/respaldo.conf -o ./out --dot-include-policies --max-mb 200
```

Opciones principales:
- Sin argumentos (`./.venv/bin/fortimap`): abre la ventana GUI (`tkinter`).
- `--anonymize-public-ips`: reemplaza IPs públicas por rangos de documentación de forma determinista (preservando adyacencia de subredes IPv4 y cubriendo IPv6).
- `--dot-include-policies`: incluye las aristas de políticas de firewall en `network_map.dot`.
- `--max-mb <N>`: ajusta el límite de lectura del archivo `.conf` (por defecto `50`).

---

## Qué extrae y audita

- **Sistema y resiliencia (`extractor.py`, `lexer.py`):** `hostname`, versión de FortiOS, modo VDOM, modo HA, `secondaryip`, switches/agregados, `vdom-link`, DHCP e `ippool`, con soporte para BOM UTF-8 y fallback de codificación.
- **Enrutamiento y borde:** rutas estáticas e IPv6 (incluyendo `dstaddr`, ISDB y `blackhole`), BGP/OSPF, PBR (`router policy`), SD-WAN, VPN IPsec y SSL-VPN, `vip`/`vip6`/`vipgrp`, `central-snat-map` y `firewall local-in-policy`.
- **Objetos, servicios y perfiles:** direcciones/grupos (incluyendo `geography`, `wildcard-fqdn`, `iprange`, `fqdn`, `mac`, `wildcard`, `dynamic` y `negate`), servicios personalizados/grupos y perfiles UTM (IPS, WebFilter, DNSFilter, AppControl, AntiVirus, SSL-SSH, EmailFilter, FileFilter, DLP).
- **Auditoría e higiene (`auditor.py`):** detección de gestión administrativa expuesta en WAN, enlaces WAN caídos, reglas `ACCEPT` abiertas (`Any-Any-ALL`), ausencia de perfiles UTM, `logtraffic` deshabilitado, políticas inactivas y objetos/pools sin referencia aparente.
- **Privacidad y saneamiento (`sanitizer.py`):** redacción de secretos, PSKs, certificados/PEM y credenciales sensibles antes de exportar.

---

## Salidas generadas

- `index.html`: portada local con KPIs, alerta de hallazgos de severidad alta y accesos directos.
- `network_map.html`: mapa interactivo SVG por VDOM con capas filtrables, enfoque de vecinos, arrastre, búsqueda y exportación SVG.
- `inventory_charts.html`: explorador modular por pestañas (*Auditoría e Higiene*, *Políticas de Firewall*, *Interfaces, DHCP y Pools IP*, *Rutas, PBR y SD-WAN*, *VPNs, VIPs y SNAT*, *Objetos, Servicios y Perfiles*) con filtro por VDOM y paginación.
- `report.md`: reporte Markdown con resumen ejecutivo, hallazgos, diagramas Mermaid y tablas.
- `inventory.json`: inventario completo, hallazgos, advertencias y grafo serializado.
- `network_map.dot`: grafo en formato Graphviz DOT.

---

## Compilación en GitHub Actions

El workflow `.github/workflows/build-windows-exe.yml` ejecuta `pytest -v` en `windows-latest`, compila `fortimap.exe` en un solo archivo con PyInstaller (`--windowed`), calcula `fortimap.exe.sha256` y publica el artefacto `fortimap-windows-x64` (por `workflow_dispatch` o tags `v*`).

---

## Seguridad en Git y buenas prácticas

- No subas archivos `.conf` reales, respaldos ni carpetas `out/` con datos de producción.
- Mantén excluidos en `.gitignore` directorios como `.venv/`, `build/`, `dist/`, `*.egg-info/`, `__pycache__/` y `out/`.
- Contrasta los hallazgos `HIGH` de auditoría estática (por ejemplo `Any-Any-ALL` o exposiciones) en `inventory.json` o en el equipo antes de aplicar cambios.