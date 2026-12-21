"""Saneamiento funcional temprano de secretos, claves criptográficas e IPs públicas (IPv4/IPv6)."""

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
        "key-string",
        "client-secret",
        "ssh-public-key1",
        "ssh-public-key2",
        "ssh-public-key3",
    }
)

_SUBSTRING_SECRET_PATTERNS = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "private-key",
    "priv-key",
    "passphrase",
    "api-key",
    "token",
    "key-string",
    "pre-shared-key",
    "ssh-public-key",
    "hmackey",
    "auth-key",
    "enc-key",
    "access-key",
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

_IPV4_NETMASKS_LOW_PREFIX = frozenset(
    {
        "128.0.0.0",
        "192.0.0.0",
        "224.0.0.0",
        "240.0.0.0",
        "248.0.0.0",
        "252.0.0.0",
        "254.0.0.0",
    }
)

_DOC_V4_PREFIXES = ("192.0.2", "198.51.100", "203.0.113")
_DOC_V6_NET = ipaddress.IPv6Network("2001:db8::/32")

_IPV4_CANDIDATE_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
_IPV6_CANDIDATE_RE = re.compile(r"(?<![0-9a-fA-F:])[0-9a-fA-F:]{2,39}(?:/\d{1,3})?(?![0-9a-fA-F:])")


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
    """
    Reemplaza direcciones IPv4 públicas por bloques RFC 5737 preservando adyacencia de subredes
    (/24 a /32) mediante hash del prefijo /24 y XOR alineado en el último octeto.
    """
    def _replace(match: re.Match[str]) -> str:
        raw = match.group(0)
        parts = raw.split("/", 1)
        ip_part = parts[0]
        suffix = f"/{parts[1]}" if len(parts) == 2 else ""

        if ip_part.startswith("255.") or ip_part in _IPV4_NETMASKS_LOW_PREFIX:
            return raw

        try:
            addr = ipaddress.IPv4Address(ip_part)
        except ipaddress.AddressValueError:
            return raw

        if not addr.is_global or addr.is_multicast or addr.is_unspecified:
            return raw

        octets = addr.packed
        prefix24 = f"{octets[0]}.{octets[1]}.{octets[2]}"
        digest = hashlib.sha256(f"{salt}:v4:{prefix24}".encode("utf-8")).digest()
        net_prefix = _DOC_V4_PREFIXES[digest[0] % 3]
        # Múltiplo de 4 (4..240): conserva alineación de cualquier máscara /24../32 sin colisiones
        xor_mask = ((digest[1] % 60) + 1) << 2
        host_octet = octets[3] ^ xor_mask
        return f"{net_prefix}.{host_octet}{suffix}"

    return _IPV4_CANDIDATE_RE.sub(_replace, token)


def _anonymize_ipv6_match(token: str, salt: str) -> str:
    """Reemplaza direcciones IPv6 globales por 2001:db8::/32 (RFC 3849) preservando prefijos /64."""
    if token.count(":") < 2:
        return token

    def _replace(match: re.Match[str]) -> str:
        raw = match.group(0)
        if raw.count(":") < 2:
            return raw
        parts = raw.split("/", 1)
        ip_part = parts[0]
        suffix = f"/{parts[1]}" if len(parts) == 2 else ""
        try:
            addr = ipaddress.IPv6Address(ip_part)
        except ipaddress.AddressValueError:
            return raw

        if not addr.is_global or addr in _DOC_V6_NET:
            return raw

        packed = addr.packed
        h64 = hashlib.sha256(f"{salt}:v6:{packed[:8].hex()}".encode("utf-8")).digest()
        new_top = b"\x20\x01\x0d\xb8" + h64[:4]
        if packed[8:] == b"\x00" * 8:
            new_bot = b"\x00" * 8
        else:
            new_bot = bytes(a ^ b for a, b in zip(packed[8:], h64[4:12]))
        anon_addr = ipaddress.IPv6Address(new_top + new_bot)
        return f"{anon_addr.compressed}{suffix}"

    return _IPV6_CANDIDATE_RE.sub(_replace, token)


def anonymize_public_ip_token(token: str, salt: str) -> str:
    """Aplica anonimización determinista de IPs públicas IPv4 e IPv6 sobre un token."""
    out = _anonymize_ipv4_match(token, salt)
    if ":" in out:
        out = _anonymize_ipv6_match(out, salt)
    return out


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
            clean_attrs[key] = tuple(anonymize_public_ip_token(v, salt) for v in vals)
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
            anonymize_public_ip_token(e_key, salt)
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
