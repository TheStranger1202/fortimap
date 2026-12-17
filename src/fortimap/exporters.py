"""Exportadores gráficos y estructurados endurecidos: JSON, Graphviz DOT y HTML/SVG modular."""

from collections.abc import Mapping
from datetime import datetime, timezone
import json
from typing import Any
from fortimap import __version__
from fortimap.types_model import GraphModel, TopologyModel


def _json_default(obj: Any) -> Any:
    if isinstance(obj, Mapping):
        return dict(obj)
    if isinstance(obj, (set, frozenset)):
        return sorted(obj)
    raise TypeError(f"Tipo no serializable: {type(obj)!r}")


def safe_json_for_html_script(payload: Any) -> str:
    """Escapa secuencias peligrosas al incrustar JSON dentro de etiquetas <script>."""
    raw = json.dumps(payload, ensure_ascii=False, default=_json_default)
    return (
        raw.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _count_occurrences(values: list[str], limit: int | None = None) -> list[tuple[str, int]]:
    counts: dict[str, int] = {}
    for item in values:
        label = item.strip() or "(sin dato)"
        counts[label] = counts.get(label, 0) + 1
    ordered = sorted(counts.items(), key=lambda pair: (-pair[1], pair[0]))
    return ordered[:limit] if limit is not None else ordered


def render_inventory_json(topology: TopologyModel, graph: GraphModel) -> str:
    """Genera un documento JSON trazable con el inventario completo y el grafo."""
    payload = {
        "metadata": {
            "tool": "fortimap",
            "tool_version": __version__,
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "source_sha256": topology.meta.sha256,
            "fortios_version": topology.meta.fortios_version,
            "vdom_mode": topology.meta.vdom_mode,
            "stats": dict(graph.stats),
        },
        "warnings": list(topology.warnings),
        "vdoms": list(topology.vdoms),
        "interfaces": [i._asdict() for i in topology.interfaces],
        "zones": [z._asdict() for z in topology.zones],
        "dhcp_servers": [d._asdict() for d in topology.dhcp_servers],
        "ip_pools": [p._asdict() for p in topology.ip_pools],
        "routes": [r._asdict() for r in topology.routes],
        "sdwan_members": [s._asdict() for s in topology.sdwan_members],
        "vpns": [v._asdict() for v in topology.vpns],
        "vips": [v._asdict() for v in topology.vips],
        "addresses": [a._asdict() for a in topology.addresses],
        "policies": [p._asdict() for p in topology.policies],
        "graph": {
            "nodes": [n._asdict() for n in graph.nodes],
            "edges": [e._asdict() for e in graph.edges],
        },
    }
    return json.dumps(payload, indent=2, ensure_ascii=False, default=_json_default)


def escape_dot_string(text: str) -> str:
    """Escapa caracteres especiales y controles para prevenir inyección en Graphviz DOT."""
    cleaned = "".join(ch for ch in text if ch >= " " or ch == "\n")
    return cleaned.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def render_graphviz_dot(graph: GraphModel, *, include_policies: bool = False) -> str:
    """Exporta el grafo en formato Graphviz DOT agrupado por VDOM."""
    kind_colors = {
        "vdom": "#dc2626",
        "wan_interface": "#d97706",
        "interface": "#0284c7",
        "vlan": "#0d9488",
        "zone": "#4f46e5",
        "subnet": "#334155",
        "route_target": "#b45309",
        "vpn_tunnel": "#7c3aed",
        "vpn_peer": "#6d28d9",
        "vip": "#059669",
        "vip_target": "#047857",
        "sdwan": "#ea580c",
    }
    edge_styles = {
        "topology": 'color="#64748b", style="solid"',
        "routing": 'color="#d97706", style="dashed"',
        "vpn": 'color="#7c3aed", style="bold"',
        "vip": 'color="#059669", style="solid"',
        "policy": 'color="#16a34a", style="dotted"',
    }

    lines = [
        "digraph FortiMap {",
        '  rankdir="LR";',
        '  fontname="Helvetica";',
        '  node [shape="box", style="rounded,filled", fontname="Helvetica", fontcolor="#ffffff", fontsize=10];',
        '  edge [fontname="Helvetica", fontsize=8];',
    ]

    for idx, vdom in enumerate(graph.vdoms):
        lines.append(f"  subgraph cluster_{idx} {{")
        lines.append(f'    label="VDOM: {escape_dot_string(vdom)}";')
        lines.append('    color="#cbd5e1";')
        for node in graph.nodes:
            if node.vdom != vdom:
                continue
            fill = kind_colors.get(node.kind, "#475569")
            lbl = escape_dot_string(
                f"{node.label}\n{node.sublabel}" if node.sublabel else node.label
            )
            nid = escape_dot_string(node.id)
            lines.append(f'    "{nid}" [label="{lbl}", fillcolor="{fill}"];')
        lines.append("  }")

    for edge in graph.edges:
        if edge.layer == "policy" and not include_policies:
            continue
        style = edge_styles.get(edge.layer, 'color="#94a3b8"')
        src = escape_dot_string(edge.source)
        dst = escape_dot_string(edge.target)
        elbl = escape_dot_string(edge.label)
        lines.append(f'  "{src}" -> "{dst}" [label="{elbl}", {style}];')

    lines.append("}")
    return "\n".join(lines) + "\n"


def render_inventory_charts_html(topology: TopologyModel, graph: GraphModel) -> str:
    """Genera un visor gráfico modular por pestañas con tarjetas compactas y desplegables."""
    all_services = [svc for p in topology.policies for svc in p.services]
    all_src_intfs = [intf for p in topology.policies for intf in p.src_intfs]
    all_dst_intfs = [intf for p in topology.policies for intf in p.dst_intfs]

    payload = {
        "meta": {
            "fortios_version": topology.meta.fortios_version,
            "vdom_mode": topology.meta.vdom_mode,
            "sha256": topology.meta.sha256[:16],
            "stats": dict(graph.stats),
        },
        "modules": {
            "policies": {
                "title": "Políticas de Firewall",
                "quick_filters": [
                    {"id": "all", "label": "Todas"},
                    {"id": "accept", "label": "ACCEPT"},
                    {"id": "deny", "label": "DENY"},
                    {"id": "nat_on", "label": "NAT enable"},
                    {"id": "nat_off", "label": "NAT disable"},
                ],
                "charts": [
                    ("Acción (accept/deny)", _count_occurrences([p.action for p in topology.policies])),
                    ("NAT habilitado/deshabilitado", _count_occurrences([p.nat for p in topology.policies])),
                    ("Top interfaces origen", _count_occurrences(all_src_intfs, limit=10)),
                    ("Top interfaces destino", _count_occurrences(all_dst_intfs, limit=10)),
                    ("Top servicios", _count_occurrences(all_services, limit=12)),
                ],
                "items": [
                    {
                        "badge": p.action.upper(),
                        "ok": p.action.lower() == "accept",
                        "tags": [p.action.lower(), "nat_on" if p.nat.lower() == "enable" else "nat_off"],
                        "title": f"#{p.policy_id} {p.name or '(sin nombre)'}",
                        "fields": [
                            {"label": "Interfaces", "values": [f"{', '.join(p.src_intfs) or '-'} -> {', '.join(p.dst_intfs) or '-'}"]},
                            {"label": "Origen (resuelto)", "values": list(p.resolved_src) or ["-"]},
                            {"label": "Destino (resuelto)", "values": list(p.resolved_dst) or ["-"]},
                            {"label": "Servicios", "values": list(p.services) or ["-"]},
                            {"label": "NAT / Estado", "values": [f"NAT: {p.nat}", f"Estado: {p.status}"]},
                        ],
                    }
                    for p in topology.policies
                ],
            },
            "network": {
                "title": "Interfaces, DHCP y Pools IP",
                "quick_filters": [
                    {"id": "all", "label": "Todo"},
                    {"id": "INTF", "label": "Interfaces"},
                    {"id": "VLAN", "label": "VLANs"},
                    {"id": "DHCP", "label": "DHCP"},
                    {"id": "POOL", "label": "IP Pools"},
                ],
                "charts": [
                    ("Interfaces por tipo", _count_occurrences([i.iface_type for i in topology.interfaces])),
                    ("Interfaces por rol", _count_occurrences([i.role for i in topology.interfaces])),
                    ("Interfaces por zona", _count_occurrences([i.zone or "(sin zona)" for i in topology.interfaces])),
                ],
                "items": [
                    {
                        "badge": "VLAN" if (i.iface_type == "vlan" or i.vlan_id) else "INTF",
                        "ok": i.status != "down",
                        "tags": ["all", "INTF"] + (["VLAN"] if (i.iface_type == "vlan" or i.vlan_id) else []),
                        "title": f"{i.name}{f' ({i.alias})' if i.alias else ''}",
                        "fields": [
                            {"label": "Direccionamiento", "values": [f"IP: {i.ip_cidr or 'sin IP'}", f"Red: {i.network_cidr or '-'}"]},
                            {"label": "Tipo / VLAN", "values": [f"Tipo: {i.iface_type}", f"VLAN ID: {i.vlan_id or '-'}", f"Padre: {i.parent_iface or '-'}"]},
                            {"label": "Rol / Zona", "values": [f"Rol: {i.role}", f"Zona: {i.zone or '-'}", f"Estado: {i.status}"]},
                        ],
                    }
                    for i in topology.interfaces
                ]
                + [
                    {
                        "badge": "DHCP",
                        "ok": True,
                        "tags": ["all", "DHCP"],
                        "title": f"DHCP #{d.server_id} ({d.interface or '-'})",
                        "fields": [
                            {"label": "Gateway / Máscara", "values": [f"GW: {d.gateway or '-'}", f"Mask: {d.netmask or '-'}"]},
                            {"label": "Rangos", "values": list(d.ranges) or ["-"]},
                        ],
                    }
                    for d in topology.dhcp_servers
                ]
                + [
                    {
                        "badge": "POOL",
                        "ok": True,
                        "tags": ["all", "POOL"],
                        "title": f"Pool {p.name}",
                        "fields": [
                            {"label": "Tipo", "values": [p.pool_type]},
                            {"label": "Rango IP", "values": [f"{p.start_ip or '-'} - {p.end_ip or '-'}"]},
                        ],
                    }
                    for p in topology.ip_pools
                ],
            },
            "routing": {
                "title": "Rutas y SD-WAN",
                "quick_filters": [
                    {"id": "all", "label": "Todo"},
                    {"id": "RUTA", "label": "Rutas"},
                    {"id": "SDWAN", "label": "SD-WAN"},
                ],
                "charts": [
                    ("Rutas por protocolo", _count_occurrences([r.protocol for r in topology.routes])),
                    ("Top destinos CIDR", _count_occurrences([r.dst_cidr for r in topology.routes], limit=12)),
                ],
                "items": [
                    {
                        "badge": "RUTA",
                        "ok": r.status != "disable",
                        "tags": ["all", "RUTA"],
                        "title": f"#{r.seq_id} -> {r.dst_cidr} ({r.protocol})",
                        "fields": [
                            {"label": "Siguiente salto / Dev", "values": [f"GW: {r.gateway or '-'}", f"Dev: {r.device or '-'}"]},
                            {"label": "Métricas", "values": [f"Distancia: {r.distance}", f"Estado: {r.status}"]},
                        ],
                    }
                    for r in topology.routes
                ]
                + [
                    {
                        "badge": "SDWAN",
                        "ok": True,
                        "tags": ["all", "SDWAN"],
                        "title": f"Miembro #{m.seq_id} ({m.interface or '-'})",
                        "fields": [
                            {"label": "Zona / GW", "values": [f"Zona: {m.zone or '-'}", f"GW: {m.gateway or '-'}"]},
                        ],
                    }
                    for m in topology.sdwan_members
                ],
            },
            "edge": {
                "title": "VPNs y VIPs",
                "quick_filters": [
                    {"id": "all", "label": "Todo"},
                    {"id": "VPN", "label": "VPNs"},
                    {"id": "VIP", "label": "VIPs"},
                ],
                "charts": [
                    (
                        "Elementos de borde",
                        _count_occurrences(
                            [f"VIP:{v.name}" for v in topology.vips] + [f"VPN:{t.name}" for t in topology.vpns],
                            limit=20,
                        ),
                    ),
                ],
                "items": [
                    {
                        "badge": "VPN",
                        "ok": True,
                        "tags": ["all", "VPN"],
                        "title": f"Túnel {t.name}",
                        "fields": [
                            {"label": "Interfaz / Remoto", "values": [f"Intf: {t.interface or '-'}", f"GW/Remoto: {t.remote_gw or '-'}"]},
                            {"label": "Selectores Phase 2", "values": list(t.phase2_selectors) or ["ninguno"]},
                        ],
                    }
                    for t in topology.vpns
                ]
                + [
                    {
                        "badge": "VIP",
                        "ok": True,
                        "tags": ["all", "VIP"],
                        "title": f"VIP {v.name}",
                        "fields": [
                            {"label": "Externo", "values": [f"{v.ext_ip or '-'}{f':{v.ext_port}' if v.ext_port else ''} ({v.ext_intf})"]},
                            {"label": "Mapeado", "values": [f"{', '.join(v.mapped_ips) or '-'}{f':{v.mapped_port}' if v.mapped_port else ''}"]},
                        ],
                    }
                    for v in topology.vips
                ],
            },
            "addresses": {
                "title": "Objetos y Grupos de Dirección",
                "quick_filters": [
                    {"id": "all", "label": "Todos"},
                    {"id": "group", "label": "Grupos"},
                    {"id": "ipmask", "label": "Subredes/IPs"},
                    {"id": "fqdn", "label": "FQDN"},
                ],
                "charts": [
                    ("Tipos de objeto/grupo", _count_occurrences([a.kind for a in topology.addresses])),
                ],
                "items": [
                    {
                        "badge": a.kind.upper(),
                        "ok": True,
                        "tags": ["all", a.kind.lower()],
                        "title": a.name,
                        "fields": [
                            {
                                "label": "Valor" if a.kind != "group" else "Miembros",
                                "values": [a.value] if a.kind != "group" else (list(a.members) or ["-"]),
                            }
                        ],
                    }
                    for a in topology.addresses
                ],
            },
        },
    }
    embedded = safe_json_for_html_script(payload)

    template = """<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline';">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>FortiMap - Explorador Modular por Modulo</title>
  <style>
    body{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#f1f5f9;margin:0;padding:20px;}
    header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;margin-bottom:14px;padding-bottom:12px;border-bottom:1px solid #334155;}
    h1{font-size:18px;color:#38bdf8;margin:0;}
    h2{font-size:13px;margin:0 0 8px 0;color:#e2e8f0;}
    .meta{font-size:12px;color:#94a3b8;}
    .tabs{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:12px;align-items:center;}
    .tab{background:#1e293b;color:#cbd5e1;border:1px solid #334155;border-radius:7px;padding:7px 12px;font-size:12px;font-weight:600;cursor:pointer;}
    .tab.active{background:#0284c7;color:#ffffff;border-color:#38bdf8;}
    .toolbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:14px;}
    .chip{background:#111827;color:#cbd5e1;border:1px solid #334155;border-radius:999px;padding:4px 10px;font-size:11px;font-weight:600;cursor:pointer;}
    .chip.active{background:#1e3a8a;color:#e0f2fe;border-color:#38bdf8;}
    input[type=search]{background:#1e293b;color:#f1f5f9;border:1px solid #334155;border-radius:7px;padding:6px 10px;font-size:12px;min-width:240px;}
    .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(360px,1fr));gap:12px;margin-bottom:18px;}
    .card{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:12px;}
    .item-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(320px,1fr));gap:10px;align-items:start;}
    .item{background:#111827;border:1px solid #334155;border-radius:8px;padding:11px;font-size:12px;}
    .item-head{display:flex;justify-content:space-between;align-items:flex-start;gap:8px;margin-bottom:6px;}
    .item .title{font-weight:700;color:#f8fafc;word-break:break-word;}
    .toggle-btn{background:#1e293b;color:#38bdf8;border:1px solid #334155;border-radius:5px;padding:2px 7px;font-size:10px;cursor:pointer;flex-shrink:0;}
    .toggle-btn:hover{border-color:#38bdf8;}
    .field-row{margin-top:4px;color:#cbd5e1;line-height:1.4;word-break:break-word;}
    .field-lbl{color:#94a3b8;font-weight:600;margin-right:4px;}
    .more-pill{display:inline-block;margin-left:4px;padding:0 5px;border-radius:4px;background:#1e293b;color:#38bdf8;font-size:10px;font-weight:700;}
    .badge{display:inline-block;padding:1px 6px;border-radius:4px;font-size:10px;font-weight:700;margin-right:6px;}
    .b-ok{background:#065f46;color:#a7f3d0;}
    .b-no{background:#7f1d1d;color:#fecaca;}
    svg{width:100%;height:auto;display:block;}
  </style>
</head>
<body>
  <header>
    <div>
      <h1>FortiMap - Vista Modular por Categoria</h1>
      <div id="meta-line" class="meta"></div>
    </div>
    <a href="network_map.html" style="color:#38bdf8;font-size:13px;text-decoration:none;">Ver Mapa de Topologia</a>
  </header>
  <div id="tabs" class="tabs"></div>
  <div id="toolbar" class="toolbar"></div>
  <div id="charts-grid" class="grid"></div>
  <div id="items-grid" class="item-grid"></div>
  <script id="charts-data" type="application/json">__EMBEDDED_JSON__</script>
  <script>
    (function () {
      "use strict";
      const PAYLOAD = JSON.parse(document.getElementById("charts-data").textContent);
      const NS = "http://www.w3.org/2000/svg";
      document.getElementById("meta-line").textContent =
        "FortiOS: " + PAYLOAD.meta.fortios_version + " | SHA256: " + PAYLOAD.meta.sha256;

      const tabsBox = document.getElementById("tabs");
      const toolbarBox = document.getElementById("toolbar");
      const chartsGrid = document.getElementById("charts-grid");
      const itemsGrid = document.getElementById("items-grid");

      const searchInput = document.createElement("input");
      searchInput.type = "search";
      searchInput.placeholder = "Filtrar por IP, VLAN, interfaz, servicio...";

      const countBadge = document.createElement("span");
      countBadge.className = "meta";

      const keys = Object.keys(PAYLOAD.modules);
      let activeKey = keys[0] || "policies";
      let activeChip = "all";
      const expandedCards = new Set();

      function drawBarChart(title, items) {
        const card = document.createElement("section");
        card.className = "card";
        const h2 = document.createElement("h2");
        h2.textContent = title;
        card.appendChild(h2);

        if (!items || items.length === 0) {
          const p = document.createElement("div");
          p.className = "meta";
          p.textContent = "Sin registros.";
          card.appendChild(p);
          return card;
        }

        const maxVal = Math.max(...items.map(x => x[1]), 1);
        const rowH = 25;
        const svgH = items.length * rowH + 8;
        const svg = document.createElementNS(NS, "svg");
        svg.setAttribute("viewBox", "0 0 520 " + svgH);

        items.forEach(([label, count], idx) => {
          const y = idx * rowH + 4;
          const lbl = document.createElementNS(NS, "text");
          lbl.setAttribute("x", "0");
          lbl.setAttribute("y", String(y + 13));
          lbl.setAttribute("fill", "#cbd5e1");
          lbl.setAttribute("font-size", "11");
          const sLbl = String(label);
          lbl.textContent = sLbl.length > 25 ? sLbl.slice(0, 24) + "…" : sLbl;
          svg.appendChild(lbl);

          const barX = 175;
          const maxBarW = 285;
          const barW = Math.max((count / maxVal) * maxBarW, 4);

          const rect = document.createElementNS(NS, "rect");
          rect.setAttribute("x", String(barX));
          rect.setAttribute("y", String(y + 2));
          rect.setAttribute("width", String(barW));
          rect.setAttribute("height", "14");
          rect.setAttribute("rx", "4");
          rect.setAttribute("fill", "#38bdf8");
          svg.appendChild(rect);

          const valTxt = document.createElementNS(NS, "text");
          valTxt.setAttribute("x", String(barX + barW + 8));
          valTxt.setAttribute("y", String(y + 13));
          valTxt.setAttribute("fill", "#f8fafc");
          valTxt.setAttribute("font-size", "11");
          valTxt.textContent = String(count);
          svg.appendChild(valTxt);
        });

        card.appendChild(svg);
        return card;
      }

      const chipsWrap = document.createElement("div");
      chipsWrap.style.display = "flex";
      chipsWrap.style.flexWrap = "wrap";
      chipsWrap.style.gap = "6px";
      toolbarBox.appendChild(chipsWrap);
      toolbarBox.appendChild(searchInput);
      toolbarBox.appendChild(countBadge);

      function renderChips(mod) {
        chipsWrap.textContent = "";
        (mod.quick_filters || []).forEach(qf => {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "chip" + (activeChip === qf.id ? " active" : "");
          btn.textContent = qf.label;
          btn.addEventListener("click", () => {
            activeChip = qf.id;
            renderModule();
          });
          chipsWrap.appendChild(btn);
        });
      }

      function renderModule() {
        Array.from(tabsBox.querySelectorAll("button.tab")).forEach(b =>
          b.classList.toggle("active", b.dataset.key === activeKey)
        );
        chartsGrid.textContent = "";
        itemsGrid.textContent = "";

        const mod = PAYLOAD.modules[activeKey];
        if (!mod) return;

        renderChips(mod);
        (mod.charts || []).forEach(([t, pairs]) => chartsGrid.appendChild(drawBarChart(t, pairs)));

        const q = searchInput.value.trim().toLowerCase();
        const tokens = q ? q.split(/\\s+/).filter(Boolean) : [];
        const allItems = mod.items || [];
        const filtered = allItems.filter(it => {
          const chipOk = activeChip === "all" || (it.tags || []).includes(activeChip);
          if (!chipOk) return false;
          if (tokens.length === 0) return true;
          const blob = (
            (it.badge || "") + " " +
            (it.title || "") + " " +
            (it.fields || []).map(f => (f.label || "") + " " + (f.values || []).join(" ")).join(" ")
          ).toLowerCase();
          return tokens.every(tok => blob.includes(tok));
        });

        countBadge.textContent = "Mostrando " + filtered.length + " de " + allItems.length;

        if (filtered.length === 0) {
          const empty = document.createElement("div");
          empty.className = "card";
          empty.textContent = "No hay elementos que coincidan con el filtro o la búsqueda actual.";
          itemsGrid.appendChild(empty);
          return;
        }

        filtered.forEach((it, idx) => {
          const cardKey = activeKey + "::" + idx + "::" + it.title;
          const hasMany = (it.fields || []).some(f => (f.values || []).length > 5);
          const isExpanded = expandedCards.has(cardKey) || (q && hasMany);

          const el = document.createElement("div");
          el.className = "item";

          const head = document.createElement("div");
          head.className = "item-head";

          const t = document.createElement("div");
          t.className = "title";
          const b = document.createElement("span");
          b.className = "badge " + (it.ok ? "b-ok" : "b-no");
          b.textContent = it.badge;
          t.appendChild(b);
          t.appendChild(document.createTextNode(it.title));
          head.appendChild(t);

          if (hasMany) {
            const btn = document.createElement("button");
            btn.type = "button";
            btn.className = "toggle-btn";
            btn.textContent = isExpanded ? "Contraer" : "Ver todo";
            btn.addEventListener("click", () => {
              if (expandedCards.has(cardKey)) expandedCards.delete(cardKey);
              else expandedCards.add(cardKey);
              renderModule();
            });
            head.appendChild(btn);
          }

          el.appendChild(head);

          (it.fields || []).forEach(f => {
            const vals = f.values || [];
            const row = document.createElement("div");
            row.className = "field-row";

            const lbl = document.createElement("span");
            lbl.className = "field-lbl";
            lbl.textContent = f.label + ":";
            row.appendChild(lbl);

            const shown = isExpanded ? vals : vals.slice(0, 5);
            row.appendChild(document.createTextNode(" " + shown.join(", ")));

            if (!isExpanded && vals.length > 5) {
              const pill = document.createElement("span");
              pill.className = "more-pill";
              pill.textContent = "+" + (vals.length - 5) + " más";
              row.appendChild(pill);
            }

            el.appendChild(row);
          });

          itemsGrid.appendChild(el);
        });
      }

      keys.forEach(k => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "tab";
        btn.dataset.key = k;
        const count = (PAYLOAD.modules[k].items || []).length;
        btn.textContent = PAYLOAD.modules[k].title + " (" + count + ")";
        btn.addEventListener("click", () => {
          activeKey = k;
          activeChip = "all";
          renderModule();
        });
        tabsBox.appendChild(btn);
      });

      searchInput.addEventListener("input", () => renderModule());
      renderModule();
    })();
  </script>
</body>
</html>"""
    return template.replace("__EMBEDDED_JSON__", embedded)


def render_interactive_html(topology: TopologyModel, graph: GraphModel) -> str:
    """Genera un mapa gráfico HTML/SVG autónomo con CSP estricta."""
    embedded_data = safe_json_for_html_script(
        {
            "meta": {
                "fortios_version": topology.meta.fortios_version,
                "vdom_mode": topology.meta.vdom_mode,
                "sha256": topology.meta.sha256[:16],
                "stats": dict(graph.stats),
            },
            "vdoms": list(graph.vdoms),
            "nodes": [n._asdict() for n in graph.nodes],
            "edges": [e._asdict() for e in graph.edges],
            "warnings": list(topology.warnings),
        }
    )

    return f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>FortiMap — Mapa de Infraestructura Declarada</title>
  <style>
    :root {{
      --bg: #0f172a;
      --panel: #1e293b;
      --border: #334155;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --accent: #38bdf8;
    }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      font-family: system-ui, -apple-system, sans-serif;
      background: var(--bg);
      color: var(--text);
      height: 100vh;
      display: flex;
      flex-direction: column;
      overflow: hidden;
    }}
    header {{
      background: var(--panel);
      border-bottom: 1px solid var(--border);
      padding: 10px 16px;
      display: flex;
      flex-wrap: wrap;
      gap: 12px;
      align-items: center;
      justify-content: space-between;
    }}
    .brand {{ font-weight: 700; font-size: 15px; color: var(--accent); }}
    .meta-badge {{ font-size: 12px; color: var(--muted); margin-left: 8px; }}
    .nav-link {{ color: var(--accent); font-size: 12px; text-decoration: none; margin-left: 12px; }}
    .controls {{ display: flex; flex-wrap: wrap; gap: 10px; align-items: center; font-size: 13px; }}
    select, input[type="search"], button {{
      background: #0b1120;
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 5px 9px;
      font-size: 12px;
    }}
    button {{ cursor: pointer; }}
    button:hover {{ border-color: var(--accent); }}
    label.chk {{ display: inline-flex; align-items: center; gap: 4px; cursor: pointer; color: #cbd5e1; }}
    main {{ flex: 1; display: flex; position: relative; overflow: hidden; }}
    #canvas-wrap {{ flex: 1; position: relative; overflow: hidden; cursor: grab; }}
    #canvas-wrap.grabbing {{ cursor: grabbing; }}
    svg#map-svg {{ width: 100%; height: 100%; display: block; }}
    aside#inspector {{
      width: 340px;
      background: var(--panel);
      border-left: 1px solid var(--border);
      padding: 14px;
      overflow-y: auto;
      font-size: 12px;
    }}
    aside h2 {{ font-size: 14px; margin-bottom: 6px; color: var(--accent); }}
    .kv {{ margin: 6px 0; padding-bottom: 6px; border-bottom: 1px solid #263349; word-break: break-word; }}
    .kv strong {{ color: #cbd5e1; display: block; margin-bottom: 2px; }}
    .legend {{
      position: absolute;
      bottom: 12px;
      left: 12px;
      background: rgba(15, 23, 42, 0.9);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 8px 12px;
      font-size: 11px;
      display: flex;
      gap: 12px;
      flex-wrap: wrap;
    }}
    .dot {{ width: 10px; height: 10px; border-radius: 50%; display: inline-block; margin-right: 4px; vertical-align: middle; }}
  </style>
</head>
<body>
  <header>
    <div>
      <span class="brand">FortiMap</span>
      <span id="meta-info" class="meta-badge"></span>
      <a class="nav-link" href="inventory_charts.html">Vista Modular por Modulo</a>
    </div>
    <div class="controls">
      <select id="vdom-select" aria-label="Filtrar VDOM"></select>
      <input type="search" id="search-box" placeholder="Buscar IP, VLAN, interfaz, VIP...">
      <label class="chk"><input type="checkbox" id="layer-topology" checked> Topología</label>
      <label class="chk"><input type="checkbox" id="layer-routing" checked> Rutas</label>
      <label class="chk"><input type="checkbox" id="layer-vpnvip" checked> VPN/VIP</label>
      <label class="chk"><input type="checkbox" id="layer-policy"> Políticas</label>
      <button type="button" id="btn-reset">Centrar</button>
      <button type="button" id="btn-svg">Descargar SVG</button>
    </div>
  </header>
  <main>
    <div id="canvas-wrap">
      <svg id="map-svg" xmlns="http://www.w3.org/2000/svg"></svg>
      <div class="legend">
        <span><i class="dot" style="background:#dc2626"></i>VDOM FortiGate</span>
        <span><i class="dot" style="background:#d97706"></i>WAN / SD-WAN / Ruta</span>
        <span><i class="dot" style="background:#0284c7"></i>Interfaz / VLAN</span>
        <span><i class="dot" style="background:#4f46e5"></i>Zona</span>
        <span><i class="dot" style="background:#7c3aed"></i>VPN / SSL-VPN</span>
        <span><i class="dot" style="background:#059669"></i>VIP (DNAT)</span>
        <span><i class="dot" style="background:#334155"></i>Subred</span>
      </div>
    </div>
    <aside id="inspector">
      <h2>Inspector de Infraestructura</h2>
      <div id="inspector-body"></div>
    </aside>
  </main>
  <script id="fortimap-data" type="application/json">{embedded_data}</script>
  <script>
    (function () {{
      "use strict";
      const DATA = JSON.parse(document.getElementById("fortimap-data").textContent);
      const NS = "http://www.w3.org/2000/svg";
      const svg = document.getElementById("map-svg");
      const wrap = document.getElementById("canvas-wrap");
      const inspectorBody = document.getElementById("inspector-body");
      const vdomSelect = document.getElementById("vdom-select");
      const searchBox = document.getElementById("search-box");
      const chkTopology = document.getElementById("layer-topology");
      const chkRouting = document.getElementById("layer-routing");
      const chkVpnVip = document.getElementById("layer-vpnvip");
      const chkPolicy = document.getElementById("layer-policy");

      const policyEdgeCount = DATA.edges.filter(e => e.layer === "policy").length;
      if (policyEdgeCount > 0 && policyEdgeCount <= 35) {{
        chkPolicy.checked = true;
      }}

      const COLORS = {{
        vdom: "#dc2626",
        wan_interface: "#d97706",
        sdwan: "#ea580c",
        interface: "#0284c7",
        vlan: "#0d9488",
        zone: "#4f46e5",
        subnet: "#334155",
        route_target: "#b45309",
        vpn_tunnel: "#7c3aed",
        vpn_peer: "#6d28d9",
        vip: "#059669",
        vip_target: "#047857"
      }};

      const EDGE_COLORS = {{
        topology: "#64748b",
        routing: "#f59e0b",
        vpn: "#a78bfa",
        vip: "#34d399",
        policy: "#22c55e"
      }};

      document.getElementById("meta-info").textContent =
        "FortiOS: " + DATA.meta.fortios_version +
        " | SHA256: " + DATA.meta.sha256 +
        " | Nodos: " + DATA.meta.stats.graph_nodes +
        " | Políticas: " + DATA.meta.stats.policies;

      const optAll = document.createElement("option");
      optAll.value = "__ALL__";
      optAll.textContent = "Todos los VDOMs (" + DATA.vdoms.length + ")";
      vdomSelect.appendChild(optAll);
      DATA.vdoms.forEach(v => {{
        const opt = document.createElement("option");
        opt.value = v;
        opt.textContent = "VDOM: " + v;
        vdomSelect.appendChild(opt);
      }});

      let panX = 40, panY = 40, scale = 1;
      const positions = new Map();
      const NODE_W = 190, NODE_H = 52;

      function computeLayout(nodes) {{
        positions.clear();
        const colBuckets = new Map();
        nodes.forEach(n => {{
          const key = n.vdom + "::" + n.column;
          if (!colBuckets.has(key)) colBuckets.set(key, []);
          colBuckets.get(key).push(n);
        }});

        let vdomOffsetY = 20;
        const activeVdoms = vdomSelect.value === "__ALL__" ? DATA.vdoms : [vdomSelect.value];
        activeVdoms.forEach(vdom => {{
          let maxRows = 1;
          for (let c = 0; c <= 5; c++) {{
            const list = colBuckets.get(vdom + "::" + c) || [];
            if (list.length > maxRows) maxRows = list.length;
          }}
          const blockHeight = Math.max(maxRows * 76, 160);
          for (let c = 0; c <= 5; c++) {{
            const list = colBuckets.get(vdom + "::" + c) || [];
            const step = blockHeight / (list.length + 1);
            list.forEach((n, idx) => {{
              positions.set(n.id, {{
                x: 40 + c * 265,
                y: vdomOffsetY + step * (idx + 1) - NODE_H / 2
              }});
            }});
          }}
          vdomOffsetY += blockHeight + 60;
        }});
      }}

      function showSummary() {{
        inspectorBody.textContent = "";
        const stats = DATA.meta.stats;
        Object.keys(stats).forEach(k => {{
          const row = document.createElement("div");
          row.className = "kv";
          const st = document.createElement("strong");
          st.textContent = k;
          const sp = document.createElement("span");
          sp.textContent = String(stats[k]);
          row.appendChild(st);
          row.appendChild(sp);
          inspectorBody.appendChild(row);
        }});
        if (DATA.warnings.length > 0) {{
          const wRow = document.createElement("div");
          wRow.className = "kv";
          const st = document.createElement("strong");
          st.textContent = "Advertencias (" + DATA.warnings.length + ")";
          const sp = document.createElement("span");
          sp.textContent = DATA.warnings.slice(0, 10).join(" | ");
          wRow.appendChild(st);
          wRow.appendChild(sp);
          inspectorBody.appendChild(wRow);
        }}
      }}

      function showDetails(title, obj) {{
        inspectorBody.textContent = "";
        const h = document.createElement("div");
        h.className = "kv";
        const hStrong = document.createElement("strong");
        hStrong.textContent = title;
        h.appendChild(hStrong);
        inspectorBody.appendChild(h);

        Object.entries(obj).forEach(([k, val]) => {{
          const row = document.createElement("div");
          row.className = "kv";
          const st = document.createElement("strong");
          st.textContent = k;
          const sp = document.createElement("span");
          sp.textContent = typeof val === "object" ? JSON.stringify(val, null, 2) : String(val);
          if (typeof val === "object") sp.style.whiteSpace = "pre-wrap";
          row.appendChild(st);
          row.appendChild(sp);
          inspectorBody.appendChild(row);
        }});
      }}

      function visibleNodesAndEdges() {{
        const vFilter = vdomSelect.value;
        const nodes = DATA.nodes.filter(n => vFilter === "__ALL__" || n.vdom === vFilter);
        const nodeSet = new Set(nodes.map(n => n.id));
        const edges = DATA.edges.filter(e => {{
          if (!nodeSet.has(e.source) || !nodeSet.has(e.target)) return false;
          if (e.layer === "topology" && !chkTopology.checked) return false;
          if (e.layer === "routing" && !chkRouting.checked) return false;
          if ((e.layer === "vpn" || e.layer === "vip") && !chkVpnVip.checked) return false;
          if (e.layer === "policy" && !chkPolicy.checked) return false;
          return true;
        }});
        return {{ nodes, edges }};
      }}

      let currentData = visibleNodesAndEdges();
      computeLayout(currentData.nodes);
      showSummary();

      function render() {{
        while (svg.firstChild) svg.removeChild(svg.firstChild);

        const defs = document.createElementNS(NS, "defs");
        Object.entries(EDGE_COLORS).forEach(([layer, color]) => {{
          const marker = document.createElementNS(NS, "marker");
          marker.setAttribute("id", "arrow-" + layer);
          marker.setAttribute("viewBox", "0 0 10 10");
          marker.setAttribute("refX", "9");
          marker.setAttribute("refY", "5");
          marker.setAttribute("markerWidth", "6");
          marker.setAttribute("markerHeight", "6");
          marker.setAttribute("orient", "auto-start-reverse");
          const path = document.createElementNS(NS, "path");
          path.setAttribute("d", "M 0 1 L 10 5 L 0 9 z");
          path.setAttribute("fill", color);
          marker.appendChild(path);
          defs.appendChild(marker);
        }});
        svg.appendChild(defs);

        const gRoot = document.createElementNS(NS, "g");
        gRoot.setAttribute("transform", "translate(" + panX + "," + panY + ") scale(" + scale + ")");
        svg.appendChild(gRoot);

        const query = searchBox.value.trim().toLowerCase();

        currentData.edges.forEach(e => {{
          const p1 = positions.get(e.source);
          const p2 = positions.get(e.target);
          if (!p1 || !p2) return;
          const leftToRight = p1.x <= p2.x;
          const x1 = leftToRight ? p1.x + NODE_W : p1.x;
          const y1 = p1.y + NODE_H / 2;
          const x2 = leftToRight ? p2.x : p2.x + NODE_W;
          const y2 = p2.y + NODE_H / 2;
          const dx = Math.max(Math.abs(x2 - x1) * 0.45, 45);
          const cx1 = leftToRight ? x1 + dx : x1 - dx;
          const cx2 = leftToRight ? x2 - dx : x2 + dx;

          const path = document.createElementNS(NS, "path");
          path.setAttribute("d", "M " + x1 + " " + y1 + " C " + cx1 + " " + y1 + ", " + cx2 + " " + y2 + ", " + x2 + " " + y2);
          path.setAttribute("fill", "none");
          path.setAttribute("stroke", EDGE_COLORS[e.layer] || "#94a3b8");
          path.setAttribute("stroke-width", e.layer === "policy" ? "1.8" : "1.5");
          if (e.layer === "routing") path.setAttribute("stroke-dasharray", "5,4");
          if (e.layer === "policy") path.setAttribute("stroke-dasharray", "3,3");
          path.setAttribute("marker-end", "url(#arrow-" + e.layer + ")");
          path.style.cursor = "pointer";
          path.addEventListener("click", ev => {{
            ev.stopPropagation();
            showDetails("Enlace [" + e.layer + "]: " + e.label, e.details);
          }});
          gRoot.appendChild(path);
        }});

        currentData.nodes.forEach(n => {{
          const pos = positions.get(n.id);
          if (!pos) return;
          const hay = (n.label + " " + n.sublabel + " " + JSON.stringify(n.details)).toLowerCase();
          const matched = query && hay.includes(query);

          const g = document.createElementNS(NS, "g");
          g.setAttribute("transform", "translate(" + pos.x + "," + pos.y + ")");
          g.style.cursor = "pointer";

          const rect = document.createElementNS(NS, "rect");
          rect.setAttribute("width", String(NODE_W));
          rect.setAttribute("height", String(NODE_H));
          rect.setAttribute("rx", "8");
          rect.setAttribute("fill", COLORS[n.kind] || "#334155");
          rect.setAttribute("stroke", matched ? "#facc15" : "#0f172a");
          rect.setAttribute("stroke-width", matched ? "3" : "1.5");
          if (query && !matched) rect.setAttribute("opacity", "0.35");
          g.appendChild(rect);

          const t1 = document.createElementNS(NS, "text");
          t1.setAttribute("x", "10");
          t1.setAttribute("y", "21");
          t1.setAttribute("fill", "#ffffff");
          t1.setAttribute("font-size", "12");
          t1.setAttribute("font-weight", "600");
          t1.textContent = n.label.length > 25 ? n.label.slice(0, 24) + "…" : n.label;
          g.appendChild(t1);

          const t2 = document.createElementNS(NS, "text");
          t2.setAttribute("x", "10");
          t2.setAttribute("y", "38");
          t2.setAttribute("fill", "#e2e8f0");
          t2.setAttribute("font-size", "10");
          t2.textContent = n.sublabel.length > 30 ? n.sublabel.slice(0, 29) + "…" : n.sublabel;
          g.appendChild(t2);

          let dragging = false, startX = 0, startY = 0;
          g.addEventListener("mousedown", ev => {{
            ev.stopPropagation();
            dragging = true;
            startX = ev.clientX;
            startY = ev.clientY;
          }});
          window.addEventListener("mousemove", ev => {{
            if (!dragging) return;
            pos.x += (ev.clientX - startX) / scale;
            pos.y += (ev.clientY - startY) / scale;
            startX = ev.clientX;
            startY = ev.clientY;
            render();
          }});
          window.addEventListener("mouseup", () => {{ dragging = false; }});

          g.addEventListener("click", ev => {{
            ev.stopPropagation();
            showDetails(n.label + " (" + n.kind + ")", n.details);
          }});

          gRoot.appendChild(g);
        }});
      }}

      let panning = false, pStartX = 0, pStartY = 0;
      wrap.addEventListener("mousedown", ev => {{
        panning = true;
        wrap.classList.add("grabbing");
        pStartX = ev.clientX - panX;
        pStartY = ev.clientY - panY;
      }});
      window.addEventListener("mousemove", ev => {{
        if (!panning) return;
        panX = ev.clientX - pStartX;
        panY = ev.clientY - pStartY;
        render();
      }});
      window.addEventListener("mouseup", () => {{
        panning = false;
        wrap.classList.remove("grabbing");
      }});
      wrap.addEventListener("wheel", ev => {{
        ev.preventDefault();
        const factor = ev.deltaY < 0 ? 1.1 : 0.9;
        scale = Math.min(Math.max(scale * factor, 0.25), 3.0);
        render();
      }}, {{ passive: false }});

      svg.addEventListener("click", () => showSummary());

      function refreshView(recompute) {{
        currentData = visibleNodesAndEdges();
        if (recompute) computeLayout(currentData.nodes);
        render();
      }}

      vdomSelect.addEventListener("change", () => refreshView(true));
      chkTopology.addEventListener("change", () => refreshView(false));
      chkRouting.addEventListener("change", () => refreshView(false));
      chkVpnVip.addEventListener("change", () => refreshView(false));
      chkPolicy.addEventListener("change", () => refreshView(false));
      searchBox.addEventListener("input", () => render());

      document.getElementById("btn-reset").addEventListener("click", () => {{
        panX = 40; panY = 40; scale = 1;
        refreshView(true);
      }});

      document.getElementById("btn-svg").addEventListener("click", () => {{
        const serializer = new XMLSerializer();
        const svgBlob = new Blob([serializer.serializeToString(svg)], {{ type: "image/svg+xml;charset=utf-8" }});
        const url = URL.createObjectURL(svgBlob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "fortimap_network.svg";
        a.click();
        URL.revokeObjectURL(url);
      }});

      render();
    }})();
  </script>
</body>
</html>
"""

def _md_escape(text: str) -> str:
    cleaned = "".join(ch for ch in (text or "") if ch >= " ")
    return cleaned.replace("|", "\\|").replace('"', "'").strip()


def render_markdown_report(topology: TopologyModel, graph: GraphModel) -> str:
    st = graph.stats
    out = [
        "# Reporte de Arquitectura y Mapeo FortiGate",
        "",
        "## Resumen Ejecutivo",
        "",
        f"- **FortiOS:** `{_md_escape(topology.meta.fortios_version)}` | **VDOMs:** `{_md_escape(topology.meta.vdom_mode)}` | **SHA-256:** `{_md_escape(topology.meta.sha256[:16])}`",
        f"- **Totales:** VDOMs={st.get('vdoms', 0)}, Interfaces={st.get('interfaces', 0)}, Rutas={st.get('routes', 0)}, VPNs={st.get('vpns', 0)}, VIPs={st.get('vips', 0)}, Políticas={st.get('policies', 0)}",
        "",
        "## Mapeo Top-Down de Red y Borde",
        "",
        "```mermaid",
        "flowchart TB",
        '    INT["Internet / WAN"]',
        f'    EDGE["Borde: {len(topology.vpns)} VPNs · {len(topology.vips)} VIPs · {len(topology.sdwan_members)} SD-WAN"]',
        f'    CORE["Red Interna: {len(topology.interfaces)} Interfaces · {len(topology.routes)} Rutas"]',
        "    INT --> EDGE --> CORE",
    ]
    for i, v in enumerate(topology.vpns[:4]):
        out.append(f'    EDGE --> V_{i}["{_md_escape("VPN " + v.name)}"]')
    for i, vip in enumerate(topology.vips[:4]):
        out.append(f'    EDGE --> P_{i}["{_md_escape("VIP " + vip.name)}"]')
    out += [
        "```",
        "",
        "## Flujo Top-Down de Políticas (Primeras 8 Reglas)",
        "",
        "```mermaid",
        "flowchart TB",
    ]
    for i, pol in enumerate(topology.policies[:8]):
        s_if = _md_escape(", ".join(pol.src_intfs[:2]) or "any")
        d_if = _md_escape(", ".join(pol.dst_intfs[:2]) or "any")
        lbl = _md_escape(f"#{pol.policy_id} {pol.name or 'rule'} ({pol.action.upper()})")
        out.append(f'    S_{i}["{s_if}"] --> R_{i}["{lbl}"] --> D_{i}["{d_if}"]')
    out += [
        "```",
        "",
        "## Interfaces y VLANs",
        "",
        "| VDOM | Interfaz | Tipo | VLAN | Padre | IP / Red | Zona | Estado |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for iface in topology.interfaces:
        out.append(
            f"| {_md_escape(iface.vdom)} | {_md_escape(iface.name)} | {_md_escape(iface.iface_type)} | "
            f"{_md_escape(iface.vlan_id or '-')} | {_md_escape(iface.parent_iface or '-')} | "
            f"{_md_escape(iface.ip_cidr or iface.network_cidr or '-')} | {_md_escape(iface.zone or '-')} | {_md_escape(iface.status)} |"
        )
    out += [
        "",
        "## Rutas y SD-WAN",
        "",
        "| VDOM | ID | Protocolo | Destino | Gateway | Interfaz / Dev |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for r in topology.routes:
        out.append(
            f"| {_md_escape(r.vdom)} | {_md_escape(r.seq_id)} | {_md_escape(r.protocol)} | "
            f"{_md_escape(r.dst_cidr)} | {_md_escape(r.gateway or '-')} | {_md_escape(r.device or '-')} |"
        )
    for m in topology.sdwan_members:
        out.append(
            f"| {_md_escape(m.vdom)} | SDWAN #{_md_escape(m.seq_id)} | sdwan | "
            f"{_md_escape(m.zone)} | {_md_escape(m.gateway or '-')} | {_md_escape(m.interface or '-')} |"
        )
    out += [
        "",
        "## VPNs y VIPs",
        "",
        "| VDOM | Tipo | Nombre | Externo / Intf | Interno / GW | Detalle |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for v in topology.vpns:
        p2 = _md_escape(", ".join(v.phase2_selectors[:2]) or "-")
        out.append(
            f"| {_md_escape(v.vdom)} | VPN | {_md_escape(v.name)} | {_md_escape(v.interface or '-')} | "
            f"{_md_escape(v.remote_gw or '-')} | P2: {p2} |"
        )
    for vip in topology.vips:
        ep = f":{vip.ext_port}" if vip.ext_port else ""
        mp = f":{vip.mapped_port}" if vip.mapped_port else ""
        out.append(
            f"| {_md_escape(vip.vdom)} | VIP | {_md_escape(vip.name)} | "
            f"{_md_escape((vip.ext_ip or '-') + ep)} ({_md_escape(vip.ext_intf)}) | "
            f"{_md_escape((', '.join(vip.mapped_ips[:2]) or '-') + mp)} | proto={_md_escape(vip.protocol)} |"
        )
    out += [
        "",
        "## Políticas de Firewall",
        "",
        "| ID | Nombre | Src -> Dst Intf | Origen | Destino | Servicios | Acción | NAT |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for p in topology.policies:
        sp = ", ".join(p.resolved_src[:3]) + (f" (+{len(p.resolved_src)-3})" if len(p.resolved_src) > 3 else "")
        dp = ", ".join(p.resolved_dst[:3]) + (f" (+{len(p.resolved_dst)-3})" if len(p.resolved_dst) > 3 else "")
        out.append(
            f"| {_md_escape(p.policy_id)} | {_md_escape(p.name or '-')} | "
            f"{_md_escape(', '.join(p.src_intfs) or '-')} -> {_md_escape(', '.join(p.dst_intfs) or '-')} | "
            f"{_md_escape(sp or '-')} | {_md_escape(dp or '-')} | "
            f"{_md_escape(', '.join(p.services[:3]) or '-')} | {_md_escape(p.action.upper())} | {_md_escape(p.nat)} |"
        )
    out.append("")
    return "\n".join(out)
