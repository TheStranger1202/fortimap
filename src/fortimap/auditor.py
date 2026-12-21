"""Motor funcional puro de auditoría e higiene de configuración FortiOS."""

from fortimap.types_model import AuditFinding, TopologyModel

_INSECURE_MGMT_PROTOCOLS = frozenset({"http", "telnet", "snmp", "fgfm"})


def run_audit(topology: TopologyModel) -> tuple[AuditFinding, ...]:
    """Evalúa riesgos de seguridad, higiene operativa y objetos sin referencia."""
    findings: list[AuditFinding] = []
    idx = 1

    def _add(
        severity: str,
        category: str,
        vdom: str,
        target: str,
        title: str,
        detail: str,
        recommendation: str,
    ) -> None:
        nonlocal idx
        findings.append(
            AuditFinding(
                finding_id=f"FM-{idx:03d}",
                severity=severity,
                category=category,
                vdom=vdom,
                target=target,
                title=title,
                detail=detail,
                recommendation=recommendation,
            )
        )
        idx += 1

    for iface in topology.interfaces:
        exposed = sorted(p.lower() for p in iface.allowaccess if p.lower() in _INSECURE_MGMT_PROTOCOLS)
        if iface.role == "wan" and exposed:
            _add(
                "HIGH",
                "exposure",
                iface.vdom,
                iface.name,
                "Gestión administrativa expuesta en interfaz WAN",
                f"allowaccess incluye: {', '.join(exposed)}.",
                "Retirar protocolos inseguros de allowaccess en WAN o restringir mediante local-in-policy y trusted-hosts.",
            )
        if iface.status == "down" and iface.role == "wan":
            _add(
                "MEDIUM",
                "resilience",
                iface.vdom,
                iface.name,
                "Interfaz WAN en estado down",
                "El enlace de salida principal figura inactivo en la configuración.",
                "Verificar si es un enlace de respaldo deshabilitado o retirar referencias obsoletas.",
            )

    used_addrs: set[str] = set()
    used_pools: set[str] = set()

    for pol in topology.policies:
        used_addrs.update(pol.src_addrs)
        used_addrs.update(pol.dst_addrs)
        used_pools.update(pol.pool_names)

        src_any = any(a.lower() in ("all", "any") for a in pol.src_addrs)
        dst_any = any(a.lower() in ("all", "any") for a in pol.dst_addrs)
        svc_any = any(s.upper() == "ALL" for s in pol.services)

        if pol.status == "enable" and pol.action.lower() == "accept":
            if src_any and dst_any and svc_any:
                _add(
                    "HIGH",
                    "policy",
                    pol.vdom,
                    f"#{pol.policy_id} {pol.name or 'rule'}",
                    "Regla ACCEPT totalmente abierta (Any-Any-ALL)",
                    "Permite tráfico sin restricción de origen, destino ni servicio.",
                    "Acotar subredes origen/destino y servicios específicos siguiendo mínimo privilegio.",
                )
            if not pol.profiles:
                _add(
                    "MEDIUM",
                    "utm",
                    pol.vdom,
                    f"#{pol.policy_id} {pol.name or 'rule'}",
                    "Regla ACCEPT sin perfiles de inspección UTM",
                    "No tiene IPS, WebFilter, AppControl ni AntiVirus asociados.",
                    "Asociar sensores UTM/IPS acordes al tipo de tráfico permitido.",
                )
            if pol.logtraffic.lower() == "disable":
                _add(
                    "LOW",
                    "logging",
                    pol.vdom,
                    f"#{pol.policy_id} {pol.name or 'rule'}",
                    "Logging deshabilitado en regla ACCEPT",
                    "logtraffic está en disable; dificulta trazabilidad forense.",
                    "Configurar logtraffic en 'utm' o 'all' para conservar evidencia de sesiones.",
                )
        if pol.status == "disable":
            _add(
                "INFO",
                "hygiene",
                pol.vdom,
                f"#{pol.policy_id} {pol.name or 'rule'}",
                "Política deshabilitada",
                "Regla inactiva; evaluar limpieza periódica.",
                "Documentar motivo temporal o eliminar en ventana de mantenimiento.",
            )

    referenced_members: set[str] = set()
    for addr in topology.addresses:
        if addr.kind == "group":
            referenced_members.update(addr.members)
    for r in topology.routes:
        if r.dst_cidr.startswith("addr:"):
            referenced_members.update(r.dst_cidr.removeprefix("addr:").split(","))

    unused_addrs = [
        a for a in topology.addresses
        if a.name not in used_addrs and a.name not in referenced_members
    ]
    if unused_addrs:
        sample = ", ".join(a.name for a in unused_addrs[:8])
        _add(
            "INFO",
            "hygiene",
            "multi/root",
            f"{len(unused_addrs)} objeto(s)",
            "Objetos de dirección sin referencia aparente",
            f"Ejemplos: {sample}.",
            "Revisar y depurar objetos huérfanos para simplificar la base de políticas.",
        )

    for s in topology.snat_rules:
        used_pools.update(s.nat_ip_pools)

    unused_pools = [p for p in topology.ip_pools if p.name not in used_pools]
    if unused_pools:
        _add(
            "INFO",
            "hygiene",
            "multi/root",
            f"{len(unused_pools)} pool(s)",
            "IP Pools sin referencia en políticas ni SNAT central",
            ", ".join(p.name for p in unused_pools[:8]),
            "Eliminar IP Pools en desuso para evitar confusión operativa.",
        )

    return tuple(findings)
