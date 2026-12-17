"""Suite de validación funcional, casos borde de FortiOS y bastionado de seguridad."""

from pathlib import Path
import pytest
from fortimap.cli import main, process_conf_text
from fortimap.exporters import (
    render_graphviz_dot,
    render_interactive_html,
    render_inventory_charts_html,
    render_inventory_json,
)
from fortimap.types_model import LimitsConfig, default_limits

SYNTHETIC_MULTIVDOM_CONF = """#config-version=FG100F-7.4.3-FW-build2573:opmode=0:vdom=1:user=superadmin_secret_user
#global_vdom=1
config vdom
edit root
next
edit Corp
next
end
config global
    config system interface
        edit "wan1"
            set vdom "Corp"
            set ip 8.8.4.4 255.255.255.252
            set allowaccess ping
            set role wan
            set alias "</script><script>alert(1)</script>"
        next
        edit "port2"
            set vdom "Corp"
            set ip 10.10.0.1 255.255.255.0
            set allowaccess ping https ssh
            set role lan
        next
        edit "VLAN_20"
            set vdom "Corp"
            set ip 10.20.0.1/24
            set vlanid 20
            set interface "port2"
        next
    end
    config system snmp community
        edit 1
            set name "SUPER_SECRET_SNMP_RO"
        next
    end
end
config vdom
edit Corp
    config zone
        edit "ZONE_INTERNAL"
            set interface "port2" "VLAN_20"
        next
    end
    config vpn certificate local
        edit "Corp_Cert"
            set password ENC MySuperSecretHashValue12345
            set private-key "-----BEGIN ENCRYPTED PRIVATE KEY-----
MIIFDjBABgkqhkiG9w0BBQ0wMzAbBgkqhkiG9w0BBQwwDgQISecretLine2
-----END ENCRYPTED PRIVATE KEY-----"
        next
    end
    config vpn ipsec phase1-interface
        edit "HQ_VPN"
            set interface "wan1"
            set keylifeseconds 43200
            set remote-gw 1.1.1.1
            set psksecret ENC TopSecretPskBlob999
        next
    end
    config vpn ipsec phase2-interface
        edit "HQ_VPN_P2"
            set phase1name "HQ_VPN"
            set src-subnet 10.10.0.0 255.255.255.0
            set dst-subnet 172.16.50.0 255.255.255.0
        next
    end
    config firewall vip
        edit "VIP_WEB"
            set extip 8.8.4.4
            set mappedip "10.20.0.50"
            set extintf "wan1"
            set portforward enable
            set extport 443
            set mappedport 8443
        next
    end
    config firewall address
        edit "NET_USERS#1"
            set subnet 10.10.0.0 255.255.255.0
        next
        edit "APP_FQDN"
            set type fqdn
            set fqdn "app.internal.example"
        next
    end
    config firewall addrgrp
        edit "GRP_A"
            set member "NET_USERS#1" "GRP_B"
        next
        edit "GRP_B"
            set member "GRP_A"
        next
    end
    config router static
        edit 1
            set gateway 8.8.4.5
            set device "wan1"
        next
    end
    config firewall policy
        edit 10
            set name "Allow_Out"
            set srcintf "ZONE_INTERNAL"
            set dstintf "wan1"
            set srcaddr "GRP_A" "APP_FQDN"
            set dstaddr "all"
            set action accept
            set service "ALL"
            set nat enable
        next
    end
end
"""


def test_multivdom_extraction_and_fortios_quirks() -> None:
    topology, graph = process_conf_text(SYNTHETIC_MULTIVDOM_CONF)

    assert topology.meta.fortios_version == "FG100F-7.4.3-FW-build2573"
    assert topology.meta.vdom_mode == "multi-vdom"
    assert "superadmin_secret_user" not in topology.meta.fortios_version

    corp_ifaces = {i.name: i for i in topology.interfaces if i.vdom == "Corp"}
    assert set(corp_ifaces.keys()) == {"wan1", "port2", "VLAN_20"}
    assert corp_ifaces["port2"].network_cidr == "10.10.0.0/24"
    assert corp_ifaces["VLAN_20"].zone == "ZONE_INTERNAL"

    assert len(topology.routes) == 1
    assert topology.routes[0].dst_cidr == "0.0.0.0/0"

    assert len(topology.policies) == 1
    pol = topology.policies[0]
    assert "10.10.0.0/24" in pol.resolved_src
    assert "app.internal.example" in pol.resolved_src
    assert any("circular" in w.lower() for w in topology.warnings)

    assert graph.stats["vpns"] == 1
    assert graph.stats["vips"] == 1
    assert graph.stats["graph_nodes"] >= 8


def test_secret_redaction_and_zero_leak_across_exporters() -> None:
    topology, graph = process_conf_text(SYNTHETIC_MULTIVDOM_CONF)

    json_out = render_inventory_json(topology, graph)
    html_out = render_interactive_html(topology, graph)
    charts_out = render_inventory_charts_html(topology, graph)
    dot_out = render_graphviz_dot(graph, include_policies=True)

    combined_outputs = "\n".join([json_out, html_out, charts_out, dot_out])

    forbidden_secrets = (
        "MySuperSecretHashValue12345",
        "TopSecretPskBlob999",
        "BEGIN ENCRYPTED PRIVATE KEY",
        "MIIFDjBABgkqhkiG9w0BBQ0w",
        "SUPER_SECRET_SNMP_RO",
        "superadmin_secret_user",
    )
    for secret in forbidden_secrets:
        assert secret not in combined_outputs


def test_xss_and_dot_injection_hardening() -> None:
    topology, graph = process_conf_text(SYNTHETIC_MULTIVDOM_CONF)

    html_out = render_interactive_html(topology, graph)
    assert "</script><script>alert(1)</script>" not in html_out
    assert "\\u003c/script\\u003e" in html_out
    assert "default-src 'none'" in html_out

    dot_out = render_graphviz_dot(graph)
    assert "digraph FortiMap {" in dot_out


def test_public_ip_anonymization_preserves_private_rfc1918() -> None:
    topology, _ = process_conf_text(
        SYNTHETIC_MULTIVDOM_CONF,
        anonymize_public_ips=True,
    )
    ifaces = {i.name: i for i in topology.interfaces}

    assert not ifaces["wan1"].ip_cidr.startswith("8.8.4.4")
    assert ifaces["wan1"].ip_cidr.startswith(("198.51.100.", "203.0.113."))
    assert topology.vpns[0].remote_gw.startswith(("198.51.100.", "203.0.113."))
    assert ifaces["port2"].ip_cidr == "10.10.0.1/24"


def test_encrypted_empty_and_dos_limits_rejected() -> None:
    with pytest.raises(ValueError, match="vacío"):
        process_conf_text("   \n\t  ")

    with pytest.raises(ValueError, match="cifrado"):
        process_conf_text("#FG100F-ENC-BACKUP\nU2FsdGVkX19abc1234567890==")

    base = default_limits()
    strict_depth_limits = LimitsConfig(
        max_file_bytes=base.max_file_bytes,
        max_depth=3,
        max_statements=base.max_statements,
        max_token_chars=base.max_token_chars,
        max_group_depth=base.max_group_depth,
    )
    deep_conf = "config a\nconfig b\nconfig c\nconfig d\nend\nend\nend\nend\n"
    with pytest.raises(ValueError, match="profundidad"):
        process_conf_text(deep_conf, limits=strict_depth_limits)


def test_cli_end_to_end_writes_all_artifacts(tmp_path: Path) -> None:
    conf_file = tmp_path / "sample.conf"
    out_dir = tmp_path / "generated"
    conf_file.write_text(SYNTHETIC_MULTIVDOM_CONF, encoding="utf-8")

    exit_code = main([str(conf_file), "-o", str(out_dir), "--anonymize-public-ips"])
    assert exit_code == 0

    expected_files = {
        "network_map.html",
        "inventory_charts.html",
        "network_map.dot",
        "inventory.json",
        "report.md",
    }
    created_files = {p.name for p in out_dir.iterdir()}
    assert expected_files == created_files
