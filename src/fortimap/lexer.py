"""Tokenizador seguro en una pasada para archivos .conf de FortiOS."""

import re
from fortimap.types_model import HeaderMeta, LimitsConfig, Statement

_VERSION_RE = re.compile(r"^#config-version=([^:\r\n]+)")
_VDOM_FLAG_RE = re.compile(r":vdom=(\d+)")


def validate_plain_text_conf(raw_text: str) -> None:
    """Verifica que el contenido no esté vacío, en formato binario ni cifrado."""
    cleaned = raw_text.lstrip("\ufeff")
    stripped = cleaned.strip()
    if not stripped:
        raise ValueError("El archivo de configuración está vacío.")

    sample = cleaned[:4096]
    if "\x00" in sample:
        raise ValueError(
            "Se detectaron bytes nulos; el archivo parece binario o cifrado."
        )

    first_line = stripped.splitlines()[0].strip()
    if first_line.startswith(("#FG", "#ENC")) and "config-version=" not in first_line:
        raise ValueError(
            "El respaldo parece estar cifrado con contraseña. "
            "Exporte una copia en texto plano para analizarla localmente."
        )


def extract_header_meta(raw_text: str, sha256_hex: str) -> HeaderMeta:
    """Extrae metadatos seguros de cabecera omitiendo nombres de usuario."""
    normalized = raw_text.lstrip("\ufeff")[:2048].replace("\r\n", "\n").replace("\r", "\n")
    fortios_version = "unknown"
    vdom_mode = "single-vdom"

    for line in normalized.split("\n")[:20]:
        line_s = line.strip()
        if not line_s.startswith("#"):
            break
        ver_match = _VERSION_RE.match(line_s)
        if ver_match:
            fortios_version = ver_match.group(1).strip()
            vdom_match = _VDOM_FLAG_RE.search(line_s)
            if vdom_match and vdom_match.group(1) != "0":
                vdom_mode = "multi-vdom"
        elif line_s.startswith("#global_vdom=1"):
            vdom_mode = "multi-vdom"

    return HeaderMeta(
        fortios_version=fortios_version,
        vdom_mode=vdom_mode,
        sha256=sha256_hex,
        hostname="unknown",
        ha_mode="standalone",
    )


def tokenize_conf(
    raw_text: str,
    limits: LimitsConfig,
) -> tuple[tuple[Statement, ...], tuple[str, ...]]:
    """
    Convierte el texto de un .conf en sentencias tokenizadas inmutables.
    Soporta BOM UTF-8, cadenas multilínea entre comillas, escapes y comentarios de línea.
    """
    validate_plain_text_conf(raw_text)
    text = raw_text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")

    statements: list[Statement] = []
    warnings: list[str] = []

    current_stmt: list[str] = []
    current_token: list[str] = []
    token_was_quoted = False
    in_quotes = False
    escaped = False

    line_no = 1
    stmt_start_line = 1
    idx = 0
    length = len(text)

    while idx < length:
        ch = text[idx]

        if in_quotes:
            if escaped:
                current_token.append(ch)
                if ch == "\n":
                    line_no += 1
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_quotes = False
            else:
                current_token.append(ch)
                if ch == "\n":
                    line_no += 1
                if len(current_token) > limits.max_token_chars:
                    raise ValueError(
                        f"Línea {stmt_start_line}: token excede el límite de "
                        f"{limits.max_token_chars} caracteres."
                    )
            idx += 1
            continue

        if ch == "#" and not current_stmt and not current_token and not token_was_quoted:
            nl_pos = text.find("\n", idx)
            if nl_pos == -1:
                break
            line_no += 1
            idx = nl_pos + 1
            continue

        if ch == '"':
            if not current_stmt and not current_token:
                stmt_start_line = line_no
            in_quotes = True
            token_was_quoted = True
            idx += 1
            continue

        if ch in (" ", "\t"):
            if current_token or token_was_quoted:
                current_stmt.append("".join(current_token))
                current_token.clear()
                token_was_quoted = False
            idx += 1
            continue

        if ch == "\n":
            if current_token or token_was_quoted:
                current_stmt.append("".join(current_token))
                current_token.clear()
                token_was_quoted = False
            if current_stmt:
                if len(statements) >= limits.max_statements:
                    raise ValueError(
                        f"El archivo supera el límite de seguridad de "
                        f"{limits.max_statements} sentencias."
                    )
                statements.append(
                    Statement(line_no=stmt_start_line, tokens=tuple(current_stmt))
                )
                current_stmt.clear()
            line_no += 1
            idx += 1
            continue

        if not current_stmt and not current_token:
            stmt_start_line = line_no
        current_token.append(ch)
        if len(current_token) > limits.max_token_chars:
            raise ValueError(
                f"Línea {stmt_start_line}: token excede el límite de "
                f"{limits.max_token_chars} caracteres."
            )
        idx += 1

    if in_quotes:
        warnings.append(
            f"Línea {stmt_start_line}: comilla doble sin cerrar al final del archivo."
        )

    if current_token or token_was_quoted:
        current_stmt.append("".join(current_token))
    if current_stmt:
        if len(statements) >= limits.max_statements:
            raise ValueError(
                f"El archivo supera el límite de seguridad de "
                f"{limits.max_statements} sentencias."
            )
        statements.append(Statement(line_no=stmt_start_line, tokens=tuple(current_stmt)))

    has_config_directive = any(s.tokens and s.tokens[0] == "config" for s in statements)
    if not has_config_directive:
        raise ValueError(
            "No se encontraron bloques 'config' válidos; verifique que sea un backup FortiGate en texto plano."
        )

    return tuple(statements), tuple(warnings)
