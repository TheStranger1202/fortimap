"""Saneamiento funcional temprano de secretos, claves criptográficas e IPs públicas."""

import hashlib
import ipaddress
import re
from types import MappingProxyType
from fortimap.types_model import ConfigNode

REDACTED_TOKEN = "[REDACTED]"

_EXACT_SECRET_KEYS = frozenset(
    {
        "password",
        "passwd",
        "psksecret",
        "psk",
        "secret",
        "private-key",
        "priv-key",
        "privatekey",
        "certificate",
        "ca",
        "crl",
        "community",
        "api-key",
        "token",
        "passphrase",
        "fortitoken",
        "keytab",
        "seed",
        "ssh-public-key1",
        "ssh-public-key2",
        "ssh-public-key3",
    }
)

_SUBSTRING_SECRET_PATTERNS = (
    "password",
    "passwd",
    "secret",
    "private-key",
    "priv-key",
    "passphrase",
    "api-key",
    "ssh-public-key",
    "hmackey",
    "auth-key",
    "enc-key",
)

_SECRET_BLOCK_NAMES = frozenset(
    {
        "vpn certificate local",
        "vpn certificate ca",
        "vpn certificate remote",
        "vpn certificate crl",
        "system snmp community",
    }
)

_IPV4_CANDIDATE_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")


def is_sensitive_key(key: str) -> bool:
    """Determina si el nombre de un atributo corresponde a credenciales o material criptográfico."""
    lowered = key.lower()
    if lowered in _EXACT_SECRET_KEYS:
        return True
    return any(pat in lowered for pat in _SUBSTRING_SECRET_PATTERNS)


def is_sensitive_value(values: tuple[str, ...]) -> bool:
    """Detecta valores cifrados de FortiOS ('ENC ...') o bloques PEM de certificados/claves."""
    if not values:
        return False
    if len(values) >= 2 and values[0] == "ENC":
        return True
    return any(
        v.startswith("ENC ") or "-----BEGIN " in v or "PRIVATE KEY" in v
        for v in values
    )


def _anonymize_ipv4_match(token: str, salt: str) -> str:
    """Reemplaza direcciones IPv4 globales por direcciones deterministas en 198.51.100.0/24 o 203.0.113.0/24."""
    def _replace(match: re.Match[str]) -> str:
        raw = match.group(0)
        parts = raw.split("/", 1)
        ip_part = parts[0]
        suffix = f"/{parts[1]}" if len(parts) == 2 else ""
        try:
            addr = ipaddress.IPv4Address(ip_part)
        except ipaddress.AddressValueError:
            return raw

        # Mantener máscaras de subred comunes, comodines 0.0.0.0 y redes privadas RFC1918
        if (
            ip_part.startswith("255.")
            or ip_part == "0.0.0.0"
            or addr.is_private
            or addr.is_loopback
            or addr.is_multicast
        ):
            return raw

        digest = hashlib.sha256(f"{salt}:{ip_part}".encode("utf-8")).digest()
        net_prefix = "198.51.100" if (digest[0] % 2 == 0) else "203.0.113"
        host_octet = (digest[1] % 253) + 1
        return f"{net_prefix}.{host_octet}{suffix}"

    return _IPV4_CANDIDATE_RE.sub(_replace, token)


def sanitize_tree(
    node: ConfigNode,
    *,
    anonymize_public_ips: bool = False,
    salt: str = "fortimap-local",
    in_secret_block: bool = False,
) -> ConfigNode:
    """
    Transforma de manera pura un ConfigNode redactando secretos antes de extraer
    o exportar cualquier dato del respaldo.
    """
    clean_attrs: dict[str, tuple[str, ...]] = {}
    for key, vals in node.attrs.items():
        if is_sensitive_key(key) or is_sensitive_value(vals):
            clean_attrs[key] = (REDACTED_TOKEN,)
        elif in_secret_block and key.lower() in ("name", "query-v1-status", "query-v2c-status"):
            clean_attrs[key] = (REDACTED_TOKEN,) if key.lower() == "name" else vals
        elif anonymize_public_ips:
            clean_attrs[key] = tuple(_anonymize_ipv4_match(v, salt) for v in vals)
        else:
            clean_attrs[key] = vals

    clean_blocks = {
        b_name: sanitize_tree(
            b_node,
            anonymize_public_ips=anonymize_public_ips,
            salt=salt,
            in_secret_block=(in_secret_block or b_name in _SECRET_BLOCK_NAMES),
        )
        for b_name, b_node in node.blocks.items()
    }

    clean_entries: dict[str, ConfigNode] = {}
    for e_key, e_node in node.entries.items():
        safe_key = (
            _anonymize_ipv4_match(e_key, salt)
            if (anonymize_public_ips and not in_secret_block)
            else e_key
        )
        clean_entries[safe_key] = sanitize_tree(
            e_node,
            anonymize_public_ips=anonymize_public_ips,
            salt=salt,
            in_secret_block=in_secret_block,
        )

    return ConfigNode(
        attrs=MappingProxyType(clean_attrs),
        blocks=MappingProxyType(clean_blocks),
        entries=MappingProxyType(clean_entries),
    )
