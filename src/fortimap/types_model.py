"""Definiciones de estructuras de datos inmutables con constructores funcionales."""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Any, NamedTuple

LimitsConfig = NamedTuple(
    "LimitsConfig",
    [
        ("max_file_bytes", int),
        ("max_depth", int),
        ("max_statements", int),
        ("max_token_chars", int),
        ("max_group_depth", int),
    ],
)

Statement = NamedTuple(
    "Statement",
    [
        ("line_no", int),
        ("tokens", tuple[str, ...]),
    ],
)

ConfigNode = NamedTuple(
    "ConfigNode",
    [
        ("attrs", Mapping[str, tuple[str, ...]]),
        ("blocks", Mapping[str, Any]),
        ("entries", Mapping[str, Any]),
    ],
)

HeaderMeta = NamedTuple(
    "HeaderMeta",
    [
        ("fortios_version", str),
        ("vdom_mode", str),
        ("sha256", str),
    ],
)

InterfaceRecord = NamedTuple(
    "InterfaceRecord",
    [
        ("vdom", str),
        ("name", str),
        ("ip_cidr", str),
        ("network_cidr", str),
        ("iface_type", str),
        ("vlan_id", str),
        ("parent_iface", str),
        ("role", str),
        ("status", str),
        ("allowaccess", tuple[str, ...]),
        ("zone", str),
        ("alias", str),
    ],
)

ZoneRecord = NamedTuple(
    "ZoneRecord",
    [
        ("vdom", str),
        ("name", str),
        ("interfaces", tuple[str, ...]),
    ],
)

DhcpPoolRecord = NamedTuple(
    "DhcpPoolRecord",
    [
        ("vdom", str),
        ("server_id", str),
        ("interface", str),
        ("gateway", str),
        ("netmask", str),
        ("ranges", tuple[str, ...]),
    ],
)

IpPoolRecord = NamedTuple(
    "IpPoolRecord",
    [
        ("vdom", str),
        ("name", str),
        ("pool_type", str),
        ("start_ip", str),
        ("end_ip", str),
    ],
)

RouteRecord = NamedTuple(
    "RouteRecord",
    [
        ("vdom", str),
        ("seq_id", str),
        ("protocol", str),
        ("dst_cidr", str),
        ("gateway", str),
        ("device", str),
        ("distance", str),
        ("status", str),
    ],
)

SdwanMemberRecord = NamedTuple(
    "SdwanMemberRecord",
    [
        ("vdom", str),
        ("seq_id", str),
        ("interface", str),
        ("zone", str),
        ("gateway", str),
    ],
)

VpnTunnelRecord = NamedTuple(
    "VpnTunnelRecord",
    [
        ("vdom", str),
        ("name", str),
        ("interface", str),
        ("remote_gw", str),
        ("phase2_selectors", tuple[str, ...]),
    ],
)

VipRecord = NamedTuple(
    "VipRecord",
    [
        ("vdom", str),
        ("name", str),
        ("ext_ip", str),
        ("mapped_ips", tuple[str, ...]),
        ("ext_intf", str),
        ("portforward", str),
        ("ext_port", str),
        ("mapped_port", str),
        ("protocol", str),
    ],
)

AddressRecord = NamedTuple(
    "AddressRecord",
    [
        ("vdom", str),
        ("name", str),
        ("kind", str),
        ("value", str),
        ("members", tuple[str, ...]),
    ],
)

PolicyRecord = NamedTuple(
    "PolicyRecord",
    [
        ("vdom", str),
        ("policy_id", str),
        ("name", str),
        ("src_intfs", tuple[str, ...]),
        ("dst_intfs", tuple[str, ...]),
        ("src_addrs", tuple[str, ...]),
        ("dst_addrs", tuple[str, ...]),
        ("resolved_src", tuple[str, ...]),
        ("resolved_dst", tuple[str, ...]),
        ("services", tuple[str, ...]),
        ("action", str),
        ("nat", str),
        ("status", str),
    ],
)

TopologyModel = NamedTuple(
    "TopologyModel",
    [
        ("meta", HeaderMeta),
        ("vdoms", tuple[str, ...]),
        ("interfaces", tuple[InterfaceRecord, ...]),
        ("zones", tuple[ZoneRecord, ...]),
        ("dhcp_servers", tuple[DhcpPoolRecord, ...]),
        ("ip_pools", tuple[IpPoolRecord, ...]),
        ("routes", tuple[RouteRecord, ...]),
        ("sdwan_members", tuple[SdwanMemberRecord, ...]),
        ("vpns", tuple[VpnTunnelRecord, ...]),
        ("vips", tuple[VipRecord, ...]),
        ("addresses", tuple[AddressRecord, ...]),
        ("policies", tuple[PolicyRecord, ...]),
        ("warnings", tuple[str, ...]),
    ],
)

GraphNode = NamedTuple(
    "GraphNode",
    [
        ("id", str),
        ("vdom", str),
        ("kind", str),
        ("label", str),
        ("sublabel", str),
        ("column", int),
        ("details", Mapping[str, Any]),
    ],
)

GraphEdge = NamedTuple(
    "GraphEdge",
    [
        ("id", str),
        ("vdom", str),
        ("source", str),
        ("target", str),
        ("layer", str),
        ("label", str),
        ("details", Mapping[str, Any]),
    ],
)

GraphModel = NamedTuple(
    "GraphModel",
    [
        ("nodes", tuple[GraphNode, ...]),
        ("edges", tuple[GraphEdge, ...]),
        ("vdoms", tuple[str, ...]),
        ("stats", Mapping[str, int]),
    ],
)


def default_limits() -> LimitsConfig:
    """Devuelve límites defensivos por defecto contra agotamiento de memoria o CPU."""
    return LimitsConfig(
        max_file_bytes=50 * 1024 * 1024,  # 50 MB
        max_depth=32,
        max_statements=500_000,
        max_token_chars=65_536,
        max_group_depth=16,
    )


def empty_config_node() -> ConfigNode:
    """Crea un nodo de configuración vacío e inmutable."""
    return ConfigNode(
        attrs=MappingProxyType({}),
        blocks=MappingProxyType({}),
        entries=MappingProxyType({}),
    )
