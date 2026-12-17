"""Extracción funcional ampliada de infraestructura declarada de FortiOS por VDOM y global."""

from collections.abc import Mapping
import ipaddress
from typing import Any
from fortimap.types_model import (
    AddressRecord,
    ConfigNode,
    DhcpPoolRecord,
    HeaderMeta,
    InterfaceRecord,
    IpPoolRecord,
    LimitsConfig,
    PolicyRecord,
    RouteRecord,
    SdwanMemberRecord,
    TopologyModel,
    VipRecord,
    VpnTunnelRecord,
    ZoneRecord,
    empty_config_node,
)


def _attr_first(node: ConfigNode, key: str, default: str = "") -> str:
    vals = node.attrs.get(key)
    return vals[0] if vals else default


def _attr_tuple(node: ConfigNode, key: str) -> tuple[str, ...]:
    return node.attrs.get(key, ())


def parse_ip_and_network(tokens: tuple[str, ...]) -> tuple[str, str]:
    """Convierte formatos FortiOS ('10.0.0.1' '255.255.255.0' o '10.0.0.1/24') en (ip_cidr, network_cidr)."""
    if not tokens:
        return ("", "")
    raw = f"{tokens[0]}/{tokens[1]}" if len(tokens) >= 2 else tokens[0]
    try:
        iface = ipaddress.ip_interface(raw)
        if iface.ip.is_unspecified and iface.network.prefixlen == 0:
            return ("", "")
        return (iface.with_prefixlen, iface.network.with_prefixlen)
    except ValueError:
        return (" ".join(tokens), "")


def parse_route_subnet(tokens: tuple[str, ...], default_cidr: str = "0.0.0.0/0") -> str:
    """Convierte destinos de rutas o selectores FortiOS a notación CIDR estándar."""
    if not tokens:
        return default_cidr
    raw = f"{tokens[0]}/{tokens[1]}" if len(tokens) >= 2 else tokens[0]
    try:
        net = ipaddress.ip_network(raw, strict=False)
        return net.with_prefixlen
    except ValueError:
        return " ".join(tokens)


def _resolve_vdom_scopes(
    root: ConfigNode,
) -> tuple[tuple[str, ...], dict[str, ConfigNode], ConfigNode]:
    """Obtiene los VDOMs presentes, sus árboles locales y el árbol global (si existe)."""
    global_node = root.blocks.get("global", empty_config_node())
    vdom_container = root.blocks.get("vdom")

    if vdom_container and vdom_container.entries:
        vdom_names = tuple(vdom_container.entries.keys())
        vdom_map = dict(vdom_container.entries)
        return vdom_names, vdom_map, global_node

    return ("root",), {"root": root}, global_node


def _extract_zones(
    vdom: str,
    vdom_node: ConfigNode,
) -> tuple[tuple[ZoneRecord, ...], dict[str, str]]:
    zones: list[ZoneRecord] = []
    iface_to_zone: dict[str, str] = {}

    for block_name in ("zone", "system zone"):
        zone_block = vdom_node.blocks.get(block_name)
        if not zone_block:
            continue
        for z_name, z_node in zone_block.entries.items():
            members = _attr_tuple(z_node, "interface")
            zones.append(ZoneRecord(vdom=vdom, name=z_name, interfaces=members))
            for m in members:
                iface_to_zone[m] = z_name

    return tuple(zones), iface_to_zone


def _extract_interfaces(
    vdoms: tuple[str, ...],
    vdom_map: Mapping[str, ConfigNode],
    global_node: ConfigNode,
    zone_lookup_by_vdom: Mapping[str, Mapping[str, str]],
) -> tuple[InterfaceRecord, ...]:
    """Extrae interfaces desde 'config global' y cada VDOM."""
    merged_raw: dict[tuple[str, str], dict[str, tuple[str, ...]]] = {}

    global_ifaces = global_node.blocks.get("system interface")
    if global_ifaces:
        for if_name, if_node in global_ifaces.entries.items():
            owner_vdom = _attr_first(if_node, "vdom", vdoms[0] if vdoms else "root")
            merged_raw[(owner_vdom, if_name)] = dict(if_node.attrs)

    for vdom in vdoms:
        local_ifaces = vdom_map[vdom].blocks.get("system interface")
        if not local_ifaces:
            continue
        for if_name, if_node in local_ifaces.entries.items():
            owner_vdom = _attr_first(if_node, "vdom", vdom)
            existing = merged_raw.setdefault((owner_vdom, if_name), {})
            existing.update(if_node.attrs)

    records: list[InterfaceRecord] = []
    for (vdom, if_name), attrs in merged_raw.items():
        ip_cidr, net_cidr = parse_ip_and_network(attrs.get("ip", ()))
        if not ip_cidr and "ip6" in attrs:
            ip_cidr, net_cidr = parse_ip_and_network(attrs.get("ip6", ()))

        vlan_id = attrs.get("vlanid", ("",))[0]
        parent_iface = attrs.get("interface", ("",))[0] or attrs.get("member", ("",))[0]
        explicit_type = attrs.get("type", ("",))[0]
        if vlan_id:
            iface_type = "vlan"
        elif explicit_type:
            iface_type = explicit_type
        elif "vdom-link" in attrs:
            iface_type = "vdom-link"
        else:
            iface_type = "physical"

        role = attrs.get("role", ("undefined",))[0]
        status = attrs.get("status", ("up",))[0]
        allowaccess = attrs.get("allowaccess", ())
        alias = attrs.get("alias", ("",))[0]
        zone = zone_lookup_by_vdom.get(vdom, {}).get(if_name, "")

        records.append(
            InterfaceRecord(
                vdom=vdom,
                name=if_name,
                ip_cidr=ip_cidr,
                network_cidr=net_cidr,
                iface_type=iface_type,
                vlan_id=vlan_id,
                parent_iface=parent_iface,
                role=role,
                status=status,
                allowaccess=allowaccess,
                zone=zone,
                alias=alias,
            )
        )

    return tuple(records)


def _extract_dhcp_and_pools(
    vdom: str,
    vdom_node: ConfigNode,
) -> tuple[tuple[DhcpPoolRecord, ...], tuple[IpPoolRecord, ...]]:
    dhcp_records: list[DhcpPoolRecord] = []
    dhcp_block = vdom_node.blocks.get("system dhcp server")
    if dhcp_block:
        for srv_id, srv_node in dhcp_block.entries.items():
            ranges_list: list[str] = []
            range_block = srv_node.blocks.get("ip-range")
            if range_block:
                for r_node in range_block.entries.values():
                    s_ip = _attr_first(r_node, "start-ip")
                    e_ip = _attr_first(r_node, "end-ip")
                    if s_ip or e_ip:
                        ranges_list.append(f"{s_ip}-{e_ip}")
            dhcp_records.append(
                DhcpPoolRecord(
                    vdom=vdom,
                    server_id=srv_id,
                    interface=_attr_first(srv_node, "interface"),
                    gateway=_attr_first(srv_node, "default-gateway"),
                    netmask=_attr_first(srv_node, "netmask"),
                    ranges=tuple(ranges_list),
                )
            )

    pool_records: list[IpPoolRecord] = []
    pool_block = vdom_node.blocks.get("firewall ippool")
    if pool_block:
        for p_name, p_node in pool_block.entries.items():
            pool_records.append(
                IpPoolRecord(
                    vdom=vdom,
                    name=p_name,
                    pool_type=_attr_first(p_node, "type", "overload"),
                    start_ip=_attr_first(p_node, "startip"),
                    end_ip=_attr_first(p_node, "endip"),
                )
            )

    return tuple(dhcp_records), tuple(pool_records)


def _extract_routes_and_sdwan(
    vdom: str,
    vdom_node: ConfigNode,
) -> tuple[tuple[RouteRecord, ...], tuple[SdwanMemberRecord, ...]]:
    routes: list[RouteRecord] = []

    for block_name, default_cidr, proto in (
        ("router static", "0.0.0.0/0", "static"),
        ("router static6", "::/0", "static6"),
    ):
        r_block = vdom_node.blocks.get(block_name)
        if not r_block:
            continue
        for seq_id, r_node in r_block.entries.items():
            dst_cidr = parse_route_subnet(_attr_tuple(r_node, "dst"), default_cidr)
            device = (
                _attr_first(r_node, "device")
                or _attr_first(r_node, "sdwan-zone")
                or ("sdwan" if _attr_first(r_node, "sdwan") == "enable" else "")
            )
            routes.append(
                RouteRecord(
                    vdom=vdom,
                    seq_id=seq_id,
                    protocol=proto,
                    dst_cidr=dst_cidr,
                    gateway=_attr_first(r_node, "gateway"),
                    device=device,
                    distance=_attr_first(r_node, "distance", "10"),
                    status=_attr_first(r_node, "status", "enable"),
                )
            )

    bgp_block = vdom_node.blocks.get("router bgp")
    if bgp_block:
        local_as = _attr_first(bgp_block, "as", "?")
        neighbors = bgp_block.blocks.get("neighbor")
        if neighbors:
            for peer_ip, peer_node in neighbors.entries.items():
                remote_as = _attr_first(peer_node, "remote-as", "?")
                routes.append(
                    RouteRecord(
                        vdom=vdom,
                        seq_id=f"bgp-{peer_ip}",
                        protocol=f"bgp(AS{local_as}->AS{remote_as})",
                        dst_cidr=f"peer:{peer_ip}",
                        gateway=peer_ip,
                        device=_attr_first(peer_node, "interface"),
                        distance="20",
                        status="enable",
                    )
                )
        bgp_nets = bgp_block.blocks.get("network")
        if bgp_nets:
            for net_id, net_node in bgp_nets.entries.items():
                prefix = parse_route_subnet(_attr_tuple(net_node, "prefix"), "")
                if prefix:
                    routes.append(
                        RouteRecord(
                            vdom=vdom,
                            seq_id=f"bgp-net-{net_id}",
                            protocol=f"bgp-adv(AS{local_as})",
                            dst_cidr=prefix,
                            gateway="local-bgp",
                            device="",
                            distance="20",
                            status="enable",
                        )
                    )

    ospf_block = vdom_node.blocks.get("router ospf")
    if ospf_block:
        ospf_nets = ospf_block.blocks.get("network")
        if ospf_nets:
            for net_id, net_node in ospf_nets.entries.items():
                prefix = parse_route_subnet(_attr_tuple(net_node, "prefix"), "")
                area = _attr_first(net_node, "area", "0.0.0.0")
                if prefix:
                    routes.append(
                        RouteRecord(
                            vdom=vdom,
                            seq_id=f"ospf-{net_id}",
                            protocol=f"ospf(area {area})",
                            dst_cidr=prefix,
                            gateway=f"area:{area}",
                            device="",
                            distance="110",
                            status="enable",
                        )
                    )

    sdwan_members: list[SdwanMemberRecord] = []
    for sdwan_key in ("system sdwan", "system virtual-wan-link"):
        sdwan_block = vdom_node.blocks.get(sdwan_key)
        if not sdwan_block:
            continue
        members_block = sdwan_block.blocks.get("members")
        if members_block:
            for m_id, m_node in members_block.entries.items():
                sdwan_members.append(
                    SdwanMemberRecord(
                        vdom=vdom,
                        seq_id=m_id,
                        interface=_attr_first(m_node, "interface"),
                        zone=_attr_first(m_node, "zone", "virtual-wan-link"),
                        gateway=_attr_first(m_node, "gateway"),
                    )
                )

    return tuple(routes), tuple(sdwan_members)


def _extract_vpns_and_vips(
    vdom: str,
    vdom_node: ConfigNode,
) -> tuple[tuple[VpnTunnelRecord, ...], tuple[VipRecord, ...]]:
    p2_by_p1: dict[str, list[str]] = {}
    p2_block = vdom_node.blocks.get("vpn ipsec phase2-interface")
    if p2_block:
        for p2_name, p2_node in p2_block.entries.items():
            p1_name = _attr_first(p2_node, "phase1name")
            src_sub = parse_route_subnet(_attr_tuple(p2_node, "src-subnet"), "0.0.0.0/0")
            dst_sub = parse_route_subnet(_attr_tuple(p2_node, "dst-subnet"), "0.0.0.0/0")
            p2_by_p1.setdefault(p1_name, []).append(f"{p2_name}: {src_sub} -> {dst_sub}")

    vpns: list[VpnTunnelRecord] = []
    p1_block = vdom_node.blocks.get("vpn ipsec phase1-interface")
    if p1_block:
        for p1_name, p1_node in p1_block.entries.items():
            remote_gw = _attr_first(p1_node, "remote-gw") or _attr_first(
                p1_node, "remotegw-ddns", "dynamic"
            )
            vpns.append(
                VpnTunnelRecord(
                    vdom=vdom,
                    name=p1_name,
                    interface=_attr_first(p1_node, "interface"),
                    remote_gw=remote_gw,
                    phase2_selectors=tuple(p2_by_p1.get(p1_name, ())),
                )
            )

    ssl_settings = vdom_node.blocks.get("vpn ssl settings")
    if ssl_settings and _attr_first(ssl_settings, "status") == "enable":
        src_ifaces = ", ".join(_attr_tuple(ssl_settings, "source-interface")) or "any"
        port = _attr_first(ssl_settings, "port", "443")
        vpns.append(
            VpnTunnelRecord(
                vdom=vdom,
                name="SSL-VPN",
                interface=src_ifaces,
                remote_gw=f"port:{port}",
                phase2_selectors=tuple(
                    f"portal:{p}" for p in _attr_tuple(ssl_settings, "tunnel-ip-pools")
                ),
            )
        )

    vips: list[VipRecord] = []
    for vip_block_name in ("firewall vip", "firewall vip6"):
        vip_block = vdom_node.blocks.get(vip_block_name)
        if not vip_block:
            continue
        for v_name, v_node in vip_block.entries.items():
            vips.append(
                VipRecord(
                    vdom=vdom,
                    name=v_name,
                    ext_ip=_attr_first(v_node, "extip"),
                    mapped_ips=_attr_tuple(v_node, "mappedip"),
                    ext_intf=_attr_first(v_node, "extintf", "any"),
                    portforward=_attr_first(v_node, "portforward", "disable"),
                    ext_port=_attr_first(v_node, "extport"),
                    mapped_port=_attr_first(v_node, "mappedport"),
                    protocol=_attr_first(v_node, "protocol", "tcp"),
                )
            )

    return tuple(vpns), tuple(vips)


def _extract_addresses(vdom: str, vdom_node: ConfigNode) -> dict[str, AddressRecord]:
    addr_map: dict[str, AddressRecord] = {}

    for block_name, default_net in (
        ("firewall address", "0.0.0.0/0"),
        ("firewall address6", "::/0"),
    ):
        a_block = vdom_node.blocks.get(block_name)
        if not a_block:
            continue
        for name, a_node in a_block.entries.items():
            addr_type = _attr_first(a_node, "type", "ipmask")
            if addr_type == "iprange":
                val = f"{_attr_first(a_node, 'start-ip')}-{_attr_first(a_node, 'end-ip')}"
            elif addr_type == "fqdn":
                val = _attr_first(a_node, "fqdn")
            elif "ip6" in a_node.attrs:
                val = parse_route_subnet(_attr_tuple(a_node, "ip6"), default_net)
            else:
                val = parse_route_subnet(_attr_tuple(a_node, "subnet"), default_net)
            addr_map[name] = AddressRecord(
                vdom=vdom, name=name, kind=addr_type, value=val, members=()
            )

    for grp_block_name in ("firewall addrgrp", "firewall addrgrp6"):
        g_block = vdom_node.blocks.get(grp_block_name)
        if not g_block:
            continue
        for g_name, g_node in g_block.entries.items():
            members = _attr_tuple(g_node, "member")
            addr_map[g_name] = AddressRecord(
                vdom=vdom, name=g_name, kind="group", value="group", members=members
            )

    return addr_map


def _extract_services_and_profiles(
    vdom: str,
    vdom_node: ConfigNode,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    services: list[dict[str, Any]] = []
    for svc_block, kind in (
        ("firewall service custom", "custom"),
        ("firewall service group", "group"),
    ):
        blk = vdom_node.blocks.get(svc_block)
        if not blk:
            continue
        for s_name, s_node in blk.entries.items():
            proto = _attr_first(s_node, "protocol", "TCP/UDP/SCTP")
            tcp_p = _attr_first(s_node, "tcp-portrange")
            udp_p = _attr_first(s_node, "udp-portrange")
            members = list(_attr_tuple(s_node, "member"))
            services.append(
                {
                    "vdom": vdom,
                    "name": s_name,
                    "kind": kind,
                    "protocol": proto,
                    "tcp_ports": tcp_p,
                    "udp_ports": udp_p,
                    "members": members,
                }
            )

    profiles: list[dict[str, Any]] = []
    profile_blocks = (
        ("ips sensor", "IPS"),
        ("webfilter profile", "WebFilter"),
        ("dnsfilter profile", "DNSFilter"),
        ("application list", "AppControl"),
        ("antivirus profile", "AntiVirus"),
        ("firewall ssl-ssh-profile", "SSL-SSH"),
        ("emailfilter profile", "EmailFilter"),
        ("file-filter profile", "FileFilter"),
        ("dlp profile", "DLP"),
    )
    for blk_name, p_kind in profile_blocks:
        blk = vdom_node.blocks.get(blk_name)
        if not blk:
            continue
        for p_name, p_node in blk.entries.items():
            profiles.append(
                {
                    "vdom": vdom,
                    "name": p_name,
                    "kind": p_kind,
                    "comment": _attr_first(p_node, "comment"),
                }
            )

    return services, profiles


def resolve_address_names(
    names: tuple[str, ...],
    addr_map: Mapping[str, AddressRecord],
    vip_names: frozenset[str],
    max_depth: int,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Resuelve objetos y grupos anidados detectando ciclos con frozenset."""
    resolved: list[str] = []
    warnings: list[str] = []

    def _walk(target: str, visited: frozenset[str], depth: int) -> None:
        if target.lower() in ("all", "any", "none"):
            resolved.append(target)
            return
        if target in vip_names:
            resolved.append(f"VIP:{target}")
            return
        if depth > max_depth:
            warnings.append(
                f"Profundidad máxima de grupos ({max_depth}) alcanzada al resolver '{target}'."
            )
            return
        if target in visited:
            warnings.append(f"Referencia circular detectada en grupo de direcciones '{target}'.")
            return
        rec = addr_map.get(target)
        if rec is None:
            resolved.append(f"unresolved:{target}")
            warnings.append(f"Objeto de dirección referenciado no encontrado: '{target}'.")
            return
        if rec.kind == "group":
            next_visited = visited | {target}
            for member in rec.members:
                _walk(member, next_visited, depth + 1)
        else:
            resolved.append(rec.value or target)

    for name in names:
        _walk(name, frozenset(), 0)

    deduped = tuple(dict.fromkeys(resolved))
    return deduped, tuple(dict.fromkeys(warnings))


def _extract_policies(
    vdom: str,
    vdom_node: ConfigNode,
    addr_map: Mapping[str, AddressRecord],
    vip_names: frozenset[str],
    limits: LimitsConfig,
) -> tuple[tuple[PolicyRecord, ...], tuple[str, ...]]:
    policies: list[PolicyRecord] = []
    warnings: list[str] = []

    for block_name in ("firewall policy", "firewall policy6"):
        p_block = vdom_node.blocks.get(block_name)
        if not p_block:
            continue
        for pol_id, p_node in p_block.entries.items():
            src_addrs = _attr_tuple(p_node, "srcaddr")
            dst_addrs = _attr_tuple(p_node, "dstaddr")

            res_src, warn_src = resolve_address_names(
                src_addrs, addr_map, vip_names, limits.max_group_depth
            )
            res_dst, warn_dst = resolve_address_names(
                dst_addrs, addr_map, vip_names, limits.max_group_depth
            )
            warnings.extend(f"[VDOM {vdom} / Policy {pol_id}] {w}" for w in warn_src)
            warnings.extend(f"[VDOM {vdom} / Policy {pol_id}] {w}" for w in warn_dst)

            policies.append(
                PolicyRecord(
                    vdom=vdom,
                    policy_id=pol_id,
                    name=_attr_first(p_node, "name"),
                    src_intfs=_attr_tuple(p_node, "srcintf"),
                    dst_intfs=_attr_tuple(p_node, "dstintf"),
                    src_addrs=src_addrs,
                    dst_addrs=dst_addrs,
                    resolved_src=res_src,
                    resolved_dst=res_dst,
                    services=_attr_tuple(p_node, "service"),
                    action=_attr_first(p_node, "action", "deny"),
                    nat=_attr_first(p_node, "nat", "disable"),
                    status=_attr_first(p_node, "status", "enable"),
                )
            )

    return tuple(policies), tuple(warnings)


def extract_topology(
    sanitized_root: ConfigNode,
    meta: HeaderMeta,
    limits: LimitsConfig,
    prior_warnings: tuple[str, ...] = (),
) -> TopologyModel:
    """Construye el modelo completo de infraestructura declarada a partir del AST saneado."""
    vdoms, vdom_map, global_node = _resolve_vdom_scopes(sanitized_root)

    all_zones: list[ZoneRecord] = []
    zone_lookup_by_vdom: dict[str, dict[str, str]] = {}
    for vdom in vdoms:
        v_zones, z_lookup = _extract_zones(vdom, vdom_map[vdom])
        all_zones.extend(v_zones)
        zone_lookup_by_vdom[vdom] = z_lookup

    all_interfaces = _extract_interfaces(vdoms, vdom_map, global_node, zone_lookup_by_vdom)

    all_dhcp: list[DhcpPoolRecord] = []
    all_pools: list[IpPoolRecord] = []
    all_routes: list[RouteRecord] = []
    all_sdwan: list[SdwanMemberRecord] = []
    all_vpns: list[VpnTunnelRecord] = []
    all_vips: list[VipRecord] = []
    all_addresses: list[AddressRecord] = []
    all_policies: list[PolicyRecord] = []
    warnings: list[str] = list(prior_warnings)

    for vdom in vdoms:
        v_node = vdom_map[vdom]
        dhcp, pools = _extract_dhcp_and_pools(vdom, v_node)
        routes, sdwan = _extract_routes_and_sdwan(vdom, v_node)
        vpns, vips = _extract_vpns_and_vips(vdom, v_node)
        addr_map = _extract_addresses(vdom, v_node)
        vip_names = frozenset(v.name for v in vips)
        policies, pol_warnings = _extract_policies(
            vdom, v_node, addr_map, vip_names, limits
        )

        all_dhcp.extend(dhcp)
        all_pools.extend(pools)
        all_routes.extend(routes)
        all_sdwan.extend(sdwan)
        all_vpns.extend(vpns)
        all_vips.extend(vips)
        all_addresses.extend(addr_map.values())
        all_policies.extend(policies)
        warnings.extend(pol_warnings)

    return TopologyModel(
        meta=meta,
        vdoms=vdoms,
        interfaces=all_interfaces,
        zones=tuple(all_zones),
        dhcp_servers=tuple(all_dhcp),
        ip_pools=tuple(all_pools),
        routes=tuple(all_routes),
        sdwan_members=tuple(all_sdwan),
        vpns=tuple(all_vpns),
        vips=tuple(all_vips),
        addresses=tuple(all_addresses),
        policies=tuple(all_policies),
        warnings=tuple(warnings),
    )
