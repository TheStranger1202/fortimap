"""Construcción funcional del grafo multicapa de la infraestructura declarada."""

from types import MappingProxyType
from typing import Any
from fortimap.types_model import GraphEdge, GraphModel, GraphNode, TopologyModel


def _node_id(vdom: str, kind: str, name: str) -> str:
    return f"{vdom}::{kind}::{name}"


def build_network_graph(topology: TopologyModel) -> GraphModel:
    """
    Transforma el TopologyModel en un grafo dirigido organizado en 6 columnas jerárquicas:
      Col 0: Gateways externos / Peers VPN / VIPs públicas
      Col 1: Interfaces WAN y túneles
      Col 2: Núcleo FortiGate VDOM
      Col 3: Zonas e interfaces internas / DMZ
      Col 4: Subinterfaces VLAN
      Col 5: Subredes conectadas, redes enrutadas internas y servidores publicados (VIP)
    """
    nodes_by_id: dict[str, GraphNode] = {}
    edges_by_id: dict[str, GraphEdge] = {}

    def _put_node(
        vdom: str,
        kind: str,
        key: str,
        label: str,
        sublabel: str,
        column: int,
        details: dict[str, Any],
    ) -> str:
        nid = _node_id(vdom, kind, key)
        if nid not in nodes_by_id:
            nodes_by_id[nid] = GraphNode(
                id=nid,
                vdom=vdom,
                kind=kind,
                label=label,
                sublabel=sublabel,
                column=column,
                details=MappingProxyType(details),
            )
        return nid

    def _put_edge(
        vdom: str,
        source: str,
        target: str,
        layer: str,
        label: str,
        details: dict[str, Any],
    ) -> None:
        eid = f"{vdom}::{layer}::{source}->{target}::{label}"
        if eid not in edges_by_id:
            edges_by_id[eid] = GraphEdge(
                id=eid,
                vdom=vdom,
                source=source,
                target=target,
                layer=layer,
                label=label,
                details=MappingProxyType(details),
            )

    default_exit_ifaces: set[tuple[str, str]] = set()
    for r in topology.routes:
        if r.dst_cidr in ("0.0.0.0/0", "::/0") and r.device:
            default_exit_ifaces.add((r.vdom, r.device))
    for m in topology.sdwan_members:
        if m.interface:
            default_exit_ifaces.add((m.vdom, m.interface))

    dhcp_by_iface: dict[tuple[str, str], list[str]] = {}
    for d in topology.dhcp_servers:
        dhcp_by_iface.setdefault((d.vdom, d.interface), []).extend(d.ranges)

    vdom_core_id: dict[str, str] = {}
    for vdom in topology.vdoms:
        vdom_core_id[vdom] = _put_node(
            vdom=vdom,
            kind="vdom",
            key=vdom,
            label=f"FortiGate [{vdom}]",
            sublabel=f"{topology.meta.hostname} · {topology.meta.fortios_version}",
            column=2,
            details={
                "vdom": vdom,
                "hostname": topology.meta.hostname,
                "ha_mode": topology.meta.ha_mode,
                "version": topology.meta.fortios_version,
            },
        )

    zone_node_lookup: dict[tuple[str, str], str] = {}
    for z in topology.zones:
        zid = _put_node(
            vdom=z.vdom,
            kind="zone",
            key=z.name,
            label=f"Zona: {z.name}",
            sublabel=f"{len(z.interfaces)} interfaz(es)",
            column=3,
            details={"zone": z.name, "members": list(z.interfaces)},
        )
        zone_node_lookup[(z.vdom, z.name)] = zid
        _put_edge(
            z.vdom,
            vdom_core_id[z.vdom],
            zid,
            "topology",
            "zone",
            {"members": list(z.interfaces)},
        )

    endpoint_lookup: dict[tuple[str, str], str] = {}
    iface_is_external: dict[tuple[str, str], bool] = {}
    pending_vlans: list[tuple[str, str, str]] = []
    pending_members: list[tuple[str, str, str]] = []

    for iface in topology.interfaces:
        is_ext = (
            iface.role == "wan"
            or iface.iface_type == "tunnel"
            or (iface.vdom, iface.name) in default_exit_ifaces
        )
        iface_is_external[(iface.vdom, iface.name)] = is_ext

        if iface.iface_type == "vlan" and not is_ext:
            col = 4
            kind = "vlan"
        elif is_ext:
            col = 1
            kind = "wan_interface"
        else:
            col = 3
            kind = "interface"

        dhcp_ranges = dhcp_by_iface.get((iface.vdom, iface.name), [])
        sub_parts = [
            p
            for p in (
                iface.ip_cidr or iface.ip_mode,
                f"VLAN {iface.vlan_id}" if iface.vlan_id else "",
            )
            if p
        ]
        nid = _put_node(
            vdom=iface.vdom,
            kind=kind,
            key=iface.name,
            label=f"{iface.name}" + (f" ({iface.alias})" if iface.alias else ""),
            sublabel=" | ".join(sub_parts) or iface.iface_type,
            column=col,
            details={
                "name": iface.name,
                "ip_cidr": iface.ip_cidr,
                "network_cidr": iface.network_cidr,
                "secondary_ips": list(iface.secondary_ips),
                "ip_mode": iface.ip_mode,
                "type": iface.iface_type,
                "vlan_id": iface.vlan_id,
                "parent": iface.parent_iface,
                "members": list(iface.members),
                "vdom_link_peer": iface.vdom_link_peer,
                "role": iface.role,
                "status": iface.status,
                "zone": iface.zone,
                "allowaccess": list(iface.allowaccess),
                "dhcp_ranges": dhcp_ranges,
                "description": iface.description,
            },
        )
        endpoint_lookup[(iface.vdom, iface.name)] = nid

        if iface.iface_type == "vlan" and iface.parent_iface:
            pending_vlans.append((iface.vdom, iface.parent_iface, nid))
        elif iface.zone and (iface.vdom, iface.zone) in zone_node_lookup:
            _put_edge(
                iface.vdom,
                zone_node_lookup[(iface.vdom, iface.zone)],
                nid,
                "topology",
                "member",
                {},
            )
        elif is_ext:
            _put_edge(
                iface.vdom,
                nid,
                vdom_core_id[iface.vdom],
                "topology",
                iface.role or "uplink",
                {},
            )
        else:
            _put_edge(
                iface.vdom,
                vdom_core_id[iface.vdom],
                nid,
                "topology",
                iface.iface_type,
                {},
            )

        for member_name in iface.members:
            pending_members.append((iface.vdom, nid, member_name))

        if iface.network_cidr:
            sub_col = 0 if is_ext else 5
            sub_id = _put_node(
                vdom=iface.vdom,
                kind="subnet",
                key=iface.network_cidr,
                label=iface.network_cidr,
                sublabel=f"Conectada a {iface.name}",
                column=sub_col,
                details={
                    "subnet": iface.network_cidr,
                    "interface": iface.name,
                    "dhcp_ranges": dhcp_ranges,
                },
            )
            if is_ext:
                _put_edge(iface.vdom, sub_id, nid, "topology", "connected", {})
            else:
                _put_edge(iface.vdom, nid, sub_id, "topology", "connected", {})

    for vdom, parent_name, vlan_nid in pending_vlans:
        parent_id = endpoint_lookup.get((vdom, parent_name), vdom_core_id[vdom])
        _put_edge(vdom, parent_id, vlan_nid, "topology", "802.1Q", {})

    for vdom, agg_nid, member_name in pending_members:
        member_id = endpoint_lookup.get((vdom, member_name))
        if member_id and member_id != agg_nid:
            _put_edge(vdom, agg_nid, member_id, "topology", "switch/agg", {})

    for (vdom, z_name), zid in zone_node_lookup.items():
        endpoint_lookup[(vdom, z_name)] = zid

    for m in topology.sdwan_members:
        sdwan_id = _put_node(
            vdom=m.vdom,
            kind="sdwan",
            key=m.zone,
            label=f"SD-WAN: {m.zone}",
            sublabel="Zona virtual WAN",
            column=1,
            details={"zone": m.zone},
        )
        endpoint_lookup[(m.vdom, m.zone)] = sdwan_id
        _put_edge(m.vdom, sdwan_id, vdom_core_id[m.vdom], "routing", "sd-wan", {})
        if m.interface and (m.vdom, m.interface) in endpoint_lookup:
            _put_edge(
                m.vdom,
                endpoint_lookup[(m.vdom, m.interface)],
                sdwan_id,
                "routing",
                f"member #{m.seq_id}",
                {"gateway": m.gateway, "cost": m.cost, "weight": m.weight},
            )

    for r in topology.routes:
        if r.status != "enable":
            continue
        dev_id = endpoint_lookup.get((r.vdom, r.device), vdom_core_id.get(r.vdom, ""))
        if not dev_id:
            continue
        is_ext_route = (
            r.dst_cidr in ("0.0.0.0/0", "::/0")
            or r.dst_cidr.startswith("peer:")
            or iface_is_external.get((r.vdom, r.device), False)
        )
        dst_col = 0 if is_ext_route else 5
        dst_label = (
            f"Internet ({r.dst_cidr})"
            if r.dst_cidr in ("0.0.0.0/0", "::/0")
            else r.dst_cidr
        )
        dst_id = _put_node(
            vdom=r.vdom,
            kind="route_target",
            key=f"{r.dst_cidr}@{r.gateway or r.device}",
            label=dst_label,
            sublabel=f"via {r.gateway or r.device} ({r.protocol})",
            column=dst_col,
            details={
                "destination": r.dst_cidr,
                "gateway": r.gateway,
                "device": r.device,
                "protocol": r.protocol,
                "distance": r.distance,
                "priority": r.priority,
                "blackhole": r.blackhole,
            },
        )
        if is_ext_route:
            _put_edge(
                r.vdom,
                dst_id,
                dev_id,
                "routing",
                f"{r.protocol} gw:{r.gateway or 'direct'}",
                {"seq_id": r.seq_id, "distance": r.distance, "priority": r.priority},
            )
        else:
            _put_edge(
                r.vdom,
                dev_id,
                dst_id,
                "routing",
                f"{r.protocol} gw:{r.gateway or 'direct'}",
                {"seq_id": r.seq_id, "distance": r.distance, "priority": r.priority},
            )

    for vpn in topology.vpns:
        tun_id = endpoint_lookup.get((vpn.vdom, vpn.name))
        if not tun_id:
            tun_id = _put_node(
                vdom=vpn.vdom,
                kind="vpn_tunnel",
                key=vpn.name,
                label=f"Túnel: {vpn.name}",
                sublabel=f"{vpn.vpn_type} · {vpn.interface}",
                column=1,
                details={
                    "tunnel": vpn.name,
                    "vpn_type": vpn.vpn_type,
                    "ike_version": vpn.ike_version,
                    "parent_interface": vpn.interface,
                    "remote_gw": vpn.remote_gw,
                    "phase2": list(vpn.phase2_selectors),
                },
            )
            endpoint_lookup[(vpn.vdom, vpn.name)] = tun_id
            parent_wan = endpoint_lookup.get(
                (vpn.vdom, vpn.interface), vdom_core_id[vpn.vdom]
            )
            _put_edge(vpn.vdom, tun_id, parent_wan, "vpn", "ipsec-bind", {})

        peer_id = _put_node(
            vdom=vpn.vdom,
            kind="vpn_peer",
            key=f"{vpn.name}:{vpn.remote_gw}",
            label=f"VPN Peer: {vpn.remote_gw}",
            sublabel=vpn.name,
            column=0,
            details={
                "remote_gw": vpn.remote_gw,
                "tunnel": vpn.name,
                "selectors": list(vpn.phase2_selectors),
            },
        )
        _put_edge(
            vpn.vdom,
            peer_id,
            tun_id,
            "vpn",
            f"VPN ({len(vpn.phase2_selectors)} P2)",
            {"selectors": list(vpn.phase2_selectors)},
        )

    for vip in topology.vips:
        if vip.kind in ("vipgrp", "vipgrp6"):
            continue
        port_info = (
            f"{vip.protocol}/{vip.ext_port}->{vip.mapped_port}"
            if vip.portforward == "enable"
            else "1:1 DNAT"
        )
        vip_ext_id = _put_node(
            vdom=vip.vdom,
            kind="vip",
            key=vip.name,
            label=f"VIP: {vip.name}",
            sublabel=f"{vip.ext_ip} ({port_info})",
            column=0,
            details={
                "name": vip.name,
                "kind": vip.kind,
                "ext_ip": vip.ext_ip,
                "mapped_ips": list(vip.mapped_ips),
                "ext_intf": vip.ext_intf,
                "port_info": port_info,
            },
        )
        anchor_id = endpoint_lookup.get(
            (vip.vdom, vip.ext_intf), vdom_core_id[vip.vdom]
        )
        _put_edge(
            vip.vdom, vip_ext_id, anchor_id, "vip", "ext-vip", {"port_info": port_info}
        )

        for mapped in vip.mapped_ips:
            host_id = _put_node(
                vdom=vip.vdom,
                kind="vip_target",
                key=f"{vip.name}->{mapped}",
                label=f"Host: {mapped}",
                sublabel=f"Publicado por {vip.name}",
                column=5,
                details={"mapped_ip": mapped, "vip": vip.name, "port_info": port_info},
            )
            _put_edge(
                vip.vdom,
                anchor_id,
                host_id,
                "vip",
                f"DNAT {port_info}",
                {"vip": vip.name},
            )

    flow_buckets: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for pol in topology.policies:
        if pol.status != "enable":
            continue
        for s_if in pol.src_intfs:
            for d_if in pol.dst_intfs:
                src_nid = endpoint_lookup.get((pol.vdom, s_if), vdom_core_id[pol.vdom])
                dst_nid = endpoint_lookup.get((pol.vdom, d_if), vdom_core_id[pol.vdom])
                if src_nid == dst_nid:
                    continue
                flow_buckets.setdefault((pol.vdom, src_nid, dst_nid), []).append(
                    {
                        "id": pol.policy_id,
                        "name": pol.name,
                        "action": pol.action,
                        "nat": pol.nat,
                        "services": list(pol.services),
                        "profiles": list(pol.profiles),
                        "resolved_src": list(pol.resolved_src),
                        "resolved_dst": list(pol.resolved_dst),
                    }
                )

    for (vdom, src_nid, dst_nid), rules in flow_buckets.items():
        accept_count = sum(1 for r in rules if r["action"] == "accept")
        deny_count = len(rules) - accept_count
        summary = f"{len(rules)} pol ({accept_count} allow" + (
            f", {deny_count} deny)" if deny_count else ")"
        )
        _put_edge(
            vdom=vdom,
            source=src_nid,
            target=dst_nid,
            layer="policy",
            label=summary,
            details={
                "total_policies": len(rules),
                "accept_count": accept_count,
                "deny_count": deny_count,
                "policies": rules,
            },
        )

    nodes_tuple = tuple(nodes_by_id.values())
    edges_tuple = tuple(edges_by_id.values())
    stats = MappingProxyType(
        {
            "vdoms": len(topology.vdoms),
            "interfaces": len(topology.interfaces),
            "zones": len(topology.zones),
            "routes": len(topology.routes),
            "policy_routes": len(topology.policy_routes),
            "vpns": len(topology.vpns),
            "vips": len(topology.vips),
            "snat_rules": len(topology.snat_rules),
            "addresses": len(topology.addresses),
            "services": len(topology.services),
            "profiles": len(topology.profiles),
            "policies": len(topology.policies),
            "local_in_policies": len(topology.local_in_policies),
            "findings": len(topology.findings),
            "graph_nodes": len(nodes_tuple),
            "graph_edges": len(edges_tuple),
            "warnings": len(topology.warnings),
        }
    )

    return GraphModel(
        nodes=nodes_tuple,
        edges=edges_tuple,
        vdoms=topology.vdoms,
        stats=stats,
    )
