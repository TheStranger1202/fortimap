"""Extracción funcional ampliada de infraestructura declarada de FortiOS por VDOM y global."""

from collections.abc import Mapping
import ipaddress
from fortimap.types_model import (
    AddressRecord,
    ConfigNode,
    DhcpPoolRecord,
    HeaderMeta,
    InterfaceRecord,
    IpPoolRecord,
    LimitsConfig,
    LocalInPolicyRecord,
    PolicyRecord,
    PolicyRouteRecord,
    RouteRecord,
    SdwanMemberRecord,
    SecurityProfileRecord,
    ServiceRecord,
    SnatRuleRecord,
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


def parse_route_subnet(tokens: tuple[str, ...], default_cidr: str = "") -> str:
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


def _extract_system_meta(meta: HeaderMeta, global_node: ConfigNode, root: ConfigNode) -> HeaderMeta:
    sys_global = global_node.blocks.get("system global") or root.blocks.get("system global")
    hostname = _attr_first(sys_global, "hostname", "unknown") if sys_global else "unknown"
    sys_ha = global_node.blocks.get("system ha") or root.blocks.get("system ha")
    ha_mode = _attr_first(sys_ha, "mode", "standalone") if sys_ha else "standalone"
    return HeaderMeta(
        fortios_version=meta.fortios_version,
        vdom_mode=meta.vdom_mode,
        sha256=meta.sha256,
        hostname=hostname,
        ha_mode=ha_mode,
    )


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


def _extract_vdom_links(global_node: ConfigNode, root: ConfigNode) -> dict[str, str]:
    peer_map: dict[str, str] = {}
    link_block = (
        global_node.blocks.get("system vdom-link")
        or root.blocks.get("system vdom-link")
    )
    if not link_block:
        return peer_map
    for name, node in link_block.entries.items():
        vdom_a = _attr_first(node, "vdom")
        if vdom_a:
            peer_map[name] = vdom_a
    return peer_map


def _collect_secondary_ips(if_node: ConfigNode) -> list[str]:
    sec_blk = if_node.blocks.get("secondaryip")
    if not sec_blk:
        return []
    found: list[str] = []
    for entry in sec_blk.entries.values():
        sec_cidr, _ = parse_ip_and_network(_attr_tuple(entry, "ip"))
        if sec_cidr:
            found.append(sec_cidr)
    return found


def _extract_interfaces(
    vdoms: tuple[str, ...],
    vdom_map: Mapping[str, ConfigNode],
    global_node: ConfigNode,
    root: ConfigNode,
    zone_lookup_by_vdom: Mapping[str, Mapping[str, str]],
) -> tuple[InterfaceRecord, ...]:
    """Extrae interfaces desde 'config global', switches/agregados y cada VDOM."""
    merged_raw: dict[tuple[str, str], dict[str, tuple[str, ...]]] = {}
    secondary_by_key: dict[tuple[str, str], list[str]] = {}
    vdom_links = _extract_vdom_links(global_node, root)

    for block_key in ("system interface", "system switch-interface", "system virtual-switch"):
        g_blk = global_node.blocks.get(block_key)
        if g_blk:
            for if_name, if_node in g_blk.entries.items():
                owner_vdom = _attr_first(if_node, "vdom", vdoms[0] if vdoms else "root")
                entry = merged_raw.setdefault((owner_vdom, if_name), {})
                entry.update(if_node.attrs)
                secondary_by_key.setdefault((owner_vdom, if_name), []).extend(
                    _collect_secondary_ips(if_node)
                )
                if block_key != "system interface":
                    entry.setdefault("_kind", (block_key.replace("system ", ""),))

    for vdom in vdoms:
        for block_key in ("system interface", "system switch-interface", "system virtual-switch"):
            l_blk = vdom_map[vdom].blocks.get(block_key)
            if not l_blk:
                continue
            for if_name, if_node in l_blk.entries.items():
                owner_vdom = _attr_first(if_node, "vdom", vdom)
                entry = merged_raw.setdefault((owner_vdom, if_name), {})
                entry.update(if_node.attrs)
                secondary_by_key.setdefault((owner_vdom, if_name), []).extend(
                    _collect_secondary_ips(if_node)
                )
                if block_key != "system interface":
                    entry.setdefault("_kind", (block_key.replace("system ", ""),))

    records: list[InterfaceRecord] = []
    for (vdom, if_name), attrs in merged_raw.items():
        ip_mode = attrs.get("mode", ("static",))[0]
        ip_cidr, net_cidr = parse_ip_and_network(attrs.get("ip", ()))
        if not ip_cidr and "ip6" in attrs:
            ip_cidr, net_cidr = parse_ip_and_network(attrs.get("ip6", ()))

        sec_ips = tuple(dict.fromkeys(secondary_by_key.get((vdom, if_name), ())))
        vlan_id = attrs.get("vlanid", ("",))[0]
        members = attrs.get("member", ())
        parent_iface = attrs.get("interface", ("",))[0] or (members[0] if members else "")
        explicit_type = attrs.get("_kind", attrs.get("type", ("",)))[0]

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
        description = attrs.get("description", ("",))[0]
        zone = zone_lookup_by_vdom.get(vdom, {}).get(if_name, "")
        peer = vdom_links.get(if_name, "")

        records.append(
            InterfaceRecord(
                vdom=vdom,
                name=if_name,
                ip_cidr=ip_cidr,
                network_cidr=net_cidr,
                secondary_ips=sec_ips,
                ip_mode=ip_mode,
                iface_type=iface_type,
                vlan_id=vlan_id,
                parent_iface=parent_iface,
                members=members,
                vdom_link_peer=peer,
                role=role,
                status=status,
                allowaccess=allowaccess,
                zone=zone,
                alias=alias,
                description=description,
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


def _extract_routes_pbr_and_sdwan(
    vdom: str,
    vdom_node: ConfigNode,
) -> tuple[tuple[RouteRecord, ...], tuple[PolicyRouteRecord, ...], tuple[SdwanMemberRecord, ...]]:
    routes: list[RouteRecord] = []

    for block_name, default_cidr, proto in (
        ("router static", "0.0.0.0/0", "static"),
        ("router static6", "::/0", "static6"),
    ):
        r_block = vdom_node.blocks.get(block_name)
        if not r_block:
            continue
        for seq_id, r_node in r_block.entries.items():
            blackhole = _attr_first(r_node, "blackhole") == "enable"
            dst_tokens = _attr_tuple(r_node, "dst")
            dst_addr_refs = _attr_tuple(r_node, "dstaddr")
            is_serv = _attr_first(r_node, "internet-service")

            if dst_tokens:
                dst_cidr = parse_route_subnet(dst_tokens, default_cidr)
            elif dst_addr_refs:
                dst_cidr = f"addr:{','.join(dst_addr_refs)}"
            elif is_serv:
                dst_cidr = f"isdb:{is_serv}"
            elif blackhole:
                dst_cidr = "blackhole"
            else:
                dst_cidr = default_cidr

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
                    priority=_attr_first(r_node, "priority", "1"),
                    blackhole=blackhole,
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
                        priority="1",
                        blackhole=False,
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
                            priority="1",
                            blackhole=False,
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
                            priority="1",
                            blackhole=False,
                            status="enable",
                        )
                    )

    pbr_records: list[PolicyRouteRecord] = []
    pbr_block = vdom_node.blocks.get("router policy")
    if pbr_block:
        for seq_id, p_node in pbr_block.entries.items():
            src_cidrs = tuple(parse_route_subnet((s,), s) for s in _attr_tuple(p_node, "src"))
            dst_cidrs = tuple(parse_route_subnet((d,), d) for d in _attr_tuple(p_node, "dst"))
            pbr_records.append(
                PolicyRouteRecord(
                    vdom=vdom,
                    seq_id=seq_id,
                    src_cidrs=src_cidrs,
                    dst_cidrs=dst_cidrs,
                    protocol=_attr_first(p_node, "protocol", "any"),
                    gateway=_attr_first(p_node, "gateway"),
                    device=_attr_first(p_node, "output-device"),
                    comments=_attr_first(p_node, "comments"),
                    status=_attr_first(p_node, "status", "enable"),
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
                        cost=_attr_first(m_node, "cost", "0"),
                        weight=_attr_first(m_node, "weight", "1"),
                    )
                )

    return tuple(routes), tuple(pbr_records), tuple(sdwan_members)


def _extract_vpns_vips_and_snat(
    vdom: str,
    vdom_node: ConfigNode,
) -> tuple[tuple[VpnTunnelRecord, ...], tuple[VipRecord, ...], tuple[SnatRuleRecord, ...]]:
    p2_by_p1: dict[str, list[str]] = {}
    p2_block = vdom_node.blocks.get("vpn ipsec phase2-interface")
    if p2_block:
        for p2_name, p2_node in p2_block.entries.items():
            p1_name = _attr_first(p2_node, "phase1name")
            src_sub = _attr_first(p2_node, "src-name") or parse_route_subnet(
                _attr_tuple(p2_node, "src-subnet"), "0.0.0.0/0"
            )
            dst_sub = _attr_first(p2_node, "dst-name") or parse_route_subnet(
                _attr_tuple(p2_node, "dst-subnet"), "0.0.0.0/0"
            )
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
                    vpn_type="ipsec",
                    interface=_attr_first(p1_node, "interface"),
                    remote_gw=remote_gw,
                    ike_version=_attr_first(p1_node, "ike-version", "2"),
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
                vpn_type="ssl-vpn",
                interface=src_ifaces,
                remote_gw=f"port:{port}",
                ike_version="TLS",
                phase2_selectors=tuple(
                    f"portal:{p}" for p in _attr_tuple(ssl_settings, "tunnel-ip-pools")
                ),
            )
        )

    vips: list[VipRecord] = []
    for vip_block_name, kind in (("firewall vip", "vip"), ("firewall vip6", "vip6")):
        vip_block = vdom_node.blocks.get(vip_block_name)
        if not vip_block:
            continue
        for v_name, v_node in vip_block.entries.items():
            vips.append(
                VipRecord(
                    vdom=vdom,
                    name=v_name,
                    kind=kind,
                    ext_ip=_attr_first(v_node, "extip"),
                    mapped_ips=_attr_tuple(v_node, "mappedip"),
                    members=(),
                    ext_intf=_attr_first(v_node, "extintf", "any"),
                    portforward=_attr_first(v_node, "portforward", "disable"),
                    ext_port=_attr_first(v_node, "extport"),
                    mapped_port=_attr_first(v_node, "mappedport"),
                    protocol=_attr_first(v_node, "protocol", "tcp"),
                )
            )

    for grp_block_name, kind in (("firewall vipgrp", "vipgrp"), ("firewall vipgrp6", "vipgrp6")):
        grp_block = vdom_node.blocks.get(grp_block_name)
        if not grp_block:
            continue
        for g_name, g_node in grp_block.entries.items():
            vips.append(
                VipRecord(
                    vdom=vdom,
                    name=g_name,
                    kind=kind,
                    ext_ip="",
                    mapped_ips=(),
                    members=_attr_tuple(g_node, "member"),
                    ext_intf="group",
                    portforward="disable",
                    ext_port="",
                    mapped_port="",
                    protocol="",
                )
            )

    snat_rules: list[SnatRuleRecord] = []
    snat_block = vdom_node.blocks.get("firewall central-snat-map")
    if snat_block:
        for s_id, s_node in snat_block.entries.items():
            snat_rules.append(
                SnatRuleRecord(
                    vdom=vdom,
                    policy_id=s_id,
                    src_addrs=_attr_tuple(s_node, "src-addr"),
                    dst_addrs=_attr_tuple(s_node, "dst-addr"),
                    nat_ip_pools=_attr_tuple(s_node, "nat-ippool"),
                    nat=_attr_first(s_node, "nat", "enable"),
                )
            )

    return tuple(vpns), tuple(vips), tuple(snat_rules)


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
            elif addr_type == "wildcard-fqdn":
                val = _attr_first(a_node, "wildcard-fqdn")
            elif addr_type == "geography":
                val = f"geo:{_attr_first(a_node, 'country')}"
            elif addr_type == "mac":
                val = f"mac:{','.join(_attr_tuple(a_node, 'macaddr'))}"
            elif addr_type == "wildcard":
                val = " ".join(_attr_tuple(a_node, "wildcard"))
            elif addr_type == "dynamic":
                val = f"dynamic:{_attr_first(a_node, 'sdn') or 'connector'}"
            elif "ip6" in a_node.attrs:
                val = parse_route_subnet(_attr_tuple(a_node, "ip6"), default_net)
            elif "subnet" in a_node.attrs:
                val = parse_route_subnet(_attr_tuple(a_node, "subnet"), default_net)
            else:
                val = f"{addr_type}:{name}"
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
) -> tuple[tuple[ServiceRecord, ...], tuple[SecurityProfileRecord, ...]]:
    services: list[ServiceRecord] = []
    for svc_block, kind in (
        ("firewall service custom", "custom"),
        ("firewall service group", "group"),
    ):
        blk = vdom_node.blocks.get(svc_block)
        if not blk:
            continue
        for s_name, s_node in blk.entries.items():
            services.append(
                ServiceRecord(
                    vdom=vdom,
                    name=s_name,
                    kind=kind,
                    protocol=_attr_first(s_node, "protocol", "TCP/UDP/SCTP"),
                    tcp_ports=_attr_first(s_node, "tcp-portrange"),
                    udp_ports=_attr_first(s_node, "udp-portrange"),
                    members=_attr_tuple(s_node, "member"),
                )
            )

    profiles: list[SecurityProfileRecord] = []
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
                SecurityProfileRecord(
                    vdom=vdom,
                    name=p_name,
                    kind=p_kind,
                    comment=_attr_first(p_node, "comment"),
                )
            )

    return tuple(services), tuple(profiles)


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


def _collect_policy_profiles(p_node: ConfigNode) -> tuple[str, ...]:
    keys = (
        "ips-sensor",
        "webfilter-profile",
        "dnsfilter-profile",
        "application-list",
        "av-profile",
        "ssl-ssh-profile",
        "emailfilter-profile",
        "file-filter-profile",
        "dlp-profile",
    )
    found: list[str] = []
    for k in keys:
        val = _attr_first(p_node, k)
        if val:
            found.append(f"{k}:{val}")
    return tuple(found)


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
            src_neg = _attr_first(p_node, "srcaddr-negate") == "enable"
            dst_neg = _attr_first(p_node, "dstaddr-negate") == "enable"

            res_src, warn_src = resolve_address_names(
                src_addrs, addr_map, vip_names, limits.max_group_depth
            )
            res_dst, warn_dst = resolve_address_names(
                dst_addrs, addr_map, vip_names, limits.max_group_depth
            )
            if src_neg:
                res_src = tuple(f"NOT({x})" for x in res_src)
            if dst_neg:
                res_dst = tuple(f"NOT({x})" for x in res_dst)

            warnings.extend(f"[VDOM {vdom} / Policy {pol_id}] {w}" for w in warn_src)
            warnings.extend(f"[VDOM {vdom} / Policy {pol_id}] {w}" for w in warn_dst)

            isdb = _attr_tuple(p_node, "internet-service-name")
            services = _attr_tuple(p_node, "service") or (
                tuple(f"ISDB:{x}" for x in isdb) if isdb else ()
            )

            policies.append(
                PolicyRecord(
                    vdom=vdom,
                    policy_id=pol_id,
                    name=_attr_first(p_node, "name"),
                    src_intfs=_attr_tuple(p_node, "srcintf"),
                    dst_intfs=_attr_tuple(p_node, "dstintf"),
                    src_addrs=src_addrs,
                    dst_addrs=dst_addrs,
                    src_negate=src_neg,
                    dst_negate=dst_neg,
                    resolved_src=res_src,
                    resolved_dst=res_dst,
                    services=services,
                    internet_services=isdb,
                    action=_attr_first(p_node, "action", "deny"),
                    nat=_attr_first(p_node, "nat", "disable"),
                    pool_names=_attr_tuple(p_node, "poolname"),
                    profiles=_collect_policy_profiles(p_node),
                    logtraffic=_attr_first(p_node, "logtraffic", "utm"),
                    status=_attr_first(p_node, "status", "enable"),
                    comments=_attr_first(p_node, "comments"),
                )
            )

    return tuple(policies), tuple(warnings)


def _extract_local_in_policies(vdom: str, vdom_node: ConfigNode) -> tuple[LocalInPolicyRecord, ...]:
    blk = vdom_node.blocks.get("firewall local-in-policy")
    if not blk:
        return ()
    out: list[LocalInPolicyRecord] = []
    for pid, node in blk.entries.items():
        out.append(
            LocalInPolicyRecord(
                vdom=vdom,
                policy_id=pid,
                src_intfs=_attr_tuple(node, "intf"),
                src_addrs=_attr_tuple(node, "srcaddr"),
                dst_addrs=_attr_tuple(node, "dstaddr"),
                services=_attr_tuple(node, "service"),
                action=_attr_first(node, "action", "deny"),
                status=_attr_first(node, "status", "enable"),
            )
        )
    return tuple(out)


def extract_topology(
    sanitized_root: ConfigNode,
    meta: HeaderMeta,
    limits: LimitsConfig,
    prior_warnings: tuple[str, ...] = (),
) -> TopologyModel:
    """Construye el modelo completo de infraestructura declarada a partir del AST saneado."""
    vdoms, vdom_map, global_node = _resolve_vdom_scopes(sanitized_root)
    enriched_meta = _extract_system_meta(meta, global_node, sanitized_root)

    all_zones: list[ZoneRecord] = []
    zone_lookup_by_vdom: dict[str, dict[str, str]] = {}
    for vdom in vdoms:
        v_zones, z_lookup = _extract_zones(vdom, vdom_map[vdom])
        all_zones.extend(v_zones)
        zone_lookup_by_vdom[vdom] = z_lookup

    all_interfaces = _extract_interfaces(
        vdoms, vdom_map, global_node, sanitized_root, zone_lookup_by_vdom
    )

    all_dhcp: list[DhcpPoolRecord] = []
    all_pools: list[IpPoolRecord] = []
    all_routes: list[RouteRecord] = []
    all_pbr: list[PolicyRouteRecord] = []
    all_sdwan: list[SdwanMemberRecord] = []
    all_vpns: list[VpnTunnelRecord] = []
    all_vips: list[VipRecord] = []
    all_snat: list[SnatRuleRecord] = []
    all_addresses: list[AddressRecord] = []
    all_services: list[ServiceRecord] = []
    all_profiles: list[SecurityProfileRecord] = []
    all_policies: list[PolicyRecord] = []
    all_local_in: list[LocalInPolicyRecord] = []
    warnings: list[str] = list(prior_warnings)

    for vdom in vdoms:
        v_node = vdom_map[vdom]
        dhcp, pools = _extract_dhcp_and_pools(vdom, v_node)
        routes, pbr, sdwan = _extract_routes_pbr_and_sdwan(vdom, v_node)
        vpns, vips, snat = _extract_vpns_vips_and_snat(vdom, v_node)
        addr_map = _extract_addresses(vdom, v_node)
        services, profiles = _extract_services_and_profiles(vdom, v_node)
        vip_names = frozenset(v.name for v in vips)
        policies, pol_warnings = _extract_policies(
            vdom, v_node, addr_map, vip_names, limits
        )
        local_in = _extract_local_in_policies(vdom, v_node)

        all_dhcp.extend(dhcp)
        all_pools.extend(pools)
        all_routes.extend(routes)
        all_pbr.extend(pbr)
        all_sdwan.extend(sdwan)
        all_vpns.extend(vpns)
        all_vips.extend(vips)
        all_snat.extend(snat)
        all_addresses.extend(addr_map.values())
        all_services.extend(services)
        all_profiles.extend(profiles)
        all_policies.extend(policies)
        all_local_in.extend(local_in)
        warnings.extend(pol_warnings)

    return TopologyModel(
        meta=enriched_meta,
        vdoms=vdoms,
        interfaces=all_interfaces,
        zones=tuple(all_zones),
        dhcp_servers=tuple(all_dhcp),
        ip_pools=tuple(all_pools),
        routes=tuple(all_routes),
        policy_routes=tuple(all_pbr),
        sdwan_members=tuple(all_sdwan),
        vpns=tuple(all_vpns),
        vips=tuple(all_vips),
        snat_rules=tuple(all_snat),
        addresses=tuple(all_addresses),
        services=tuple(all_services),
        profiles=tuple(all_profiles),
        policies=tuple(all_policies),
        local_in_policies=tuple(all_local_in),
        findings=(),
        warnings=tuple(warnings),
    )
