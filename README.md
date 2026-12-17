# FortiMap

Herramienta CLI de ejecución local para extraer, anonimizar/redactar y documentar topologías y configuraciones de FortiGate (FortiOS) de forma modular, sin depender de servicios web externos ni enviar configuraciones a terceros.

> **Estado del proyecto:** En desarrollo activo y colaborativo. La base de extracción, exportación local y exploración visual ya funciona, y quedan módulos, refinamientos y empaquetado por completar.

---

## Por qué se ejecuta en local

- **Confidencialidad y menor superficie de ataque:** un archivo `.conf` de FortiGate concentra subredes internas, VLANs, rutas, túneles VPN, VIPs y reglas de firewall. Procesarlo localmente evita exponer configuraciones sensibles en aplicaciones web o servicios de red.
- **Trazabilidad y auditoría:** cada ejecución genera un inventario estructurado (`inventory.json`) con metadatos y el hash SHA-256 del archivo de origen.
- **Autonomía y portabilidad:** los reportes y vistas HTML/Markdown generados en disco pueden abrirse sin servidor activo ni conexión a internet.

---

## Características actuales

- **Extracción modular (`src/fortimap/extractor.py`):**
  - Interfaces físicas, agregadas, VLANs (con ID de VLAN e interfaz padre), zonas, servidores DHCP y pools IP.
  - Rutas estáticas/dinámicas y miembros SD-WAN.
  - Túneles VPN y VIPs (DNAT).
  - Objetos y grupos de dirección con resolución de membresías/rangos en políticas.
  - Políticas de firewall (`ACCEPT` / `DENY`, interfaces origen/destino, servicios y estado de `NAT`).
- **Saneamiento y privacidad:**
  - Redacción de secretos, PSKs, certificados y credenciales sensibles.
  - Opción `--anonymize-public-ips` para ofuscar direcciones IP públicas de forma determinista.
- **Artefactos locales generados (`src/fortimap/exporters.py` y `src/fortimap/cli.py`):**
  - `inventory_charts.html`: explorador modular por pestañas (*Políticas de Firewall*, *Interfaces, DHCP y Pools IP*, *Rutas y SD-WAN*, *VPNs y VIPs*, *Objetos y Grupos de Dirección*), con gráficos de barras SVG, chips de filtro rápido, búsqueda en tiempo real y tarjetas compactas desplegables al clic.
  - `network_map.html`: mapa interactivo de topología por VDOM con capas filtrables, búsqueda, paneo/zoom, exportación a SVG e inspector lateral.
  - `inventory.json`: inventario completo y grafo serializado con metadatos y advertencias.
  - `network_map.dot`: grafo exportado en formato Graphviz DOT.
  - `report.md`: reporte Markdown con resumen ejecutivo, diagramas top-down en Mermaid (`flowchart TB`) y tablas por categoría.

---

## Instalación y uso local

### 1. Preparar entorno virtual y ejecutar pruebas

```bash
python3 -m venv .venv
./.venv/bin/pip install -e .
./.venv/bin/pytest -v
```

### 2. Generar documentación a partir de un `.conf`

```bash
./.venv/bin/fortimap ruta/al/respaldo.conf -o ./out --anonymize-public-ips
```

> **Seguridad en Git:** No subas archivos `.conf` reales, respaldos ni la carpeta `./out` con datos de infraestructura. Asegúrate de incluir `.venv/`, `out/` y `*.conf` en `.gitignore`.

---

## Flujo de trabajo colaborativo en Git

```bash
git status
git add .
git commit -m "chore: initial collaborative baseline for fortimap"
git branch -M main
git remote add origin https://github.com/<TU_USUARIO>/<TU_REPO>.git
git push -u origin main
```

Para trabajar en paralelo con tu compañero, creen ramas por tarea a partir de `main` (por ejemplo `feat/report-topdown`, `feat/unused-objects-audit` o `fix/map-search`) y abran Pull Requests revisables.

---

## Hoja de ruta / Tareas pendientes

- [ ] Mejorar legibilidad y jerarquía de los diagramas top-down en `report.md` para configuraciones grandes.
- [ ] Ampliar reglas de saneamiento y depuración (detección de objetos o políticas sin uso, duplicidades o referencias faltantes).
- [ ] Refinar filtros, resaltado y navegación en `network_map.html` e `inventory_charts.html`.
- [ ] Ampliar la suite de pruebas en `tests/test_fortimap.py` para cubrir más casos de FortiOS y VDOMs.
- [ ] Automatizar compilación de binarios/releases para ejecutar la herramienta sin instalar Python en la máquina destino.