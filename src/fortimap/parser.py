"""Parser jerárquico basado en pila para bloques config / edit / next / end de FortiOS."""

from types import MappingProxyType
from typing import Any
from fortimap.types_model import ConfigNode, LimitsConfig, Statement


def _new_raw_node() -> dict[str, Any]:
    return {"attrs": {}, "blocks": {}, "entries": {}}


def _freeze_node(raw: dict[str, Any]) -> ConfigNode:
    """Convierte recursivamente un árbol de trabajo en un ConfigNode inmutable."""
    frozen_attrs = MappingProxyType(dict(raw["attrs"]))
    frozen_blocks = MappingProxyType(
        {k: _freeze_node(v) for k, v in raw["blocks"].items()}
    )
    frozen_entries = MappingProxyType(
        {k: _freeze_node(v) for k, v in raw["entries"].items()}
    )
    return ConfigNode(
        attrs=frozen_attrs,
        blocks=frozen_blocks,
        entries=frozen_entries,
    )


def parse_statements(
    statements: tuple[Statement, ...],
    limits: LimitsConfig,
) -> tuple[ConfigNode, tuple[str, ...]]:
    """
    Construye un árbol AST inmutable a partir de las sentencias tokenizadas.
    Soporta fusión de bloques repetidos (como 'config vdom'), cierre implícito de 'edit'
    al encontrar 'end', directivas 'set'/'unset' y control de profundidad máxima.
    """
    root = _new_raw_node()
    # Pila de tuplas: (tipo_marco, nodo_diccionario)
    stack: list[tuple[str, dict[str, Any]]] = [("ROOT", root)]
    warnings: list[str] = []

    for stmt in statements:
        tokens = stmt.tokens
        if not tokens:
            continue

        keyword = tokens[0]
        line_no = stmt.line_no

        if keyword == "config":
            if len(tokens) < 2:
                warnings.append(f"Línea {line_no}: directiva 'config' sin nombre de bloque.")
                continue
            if len(stack) >= limits.max_depth:
                raise ValueError(
                    f"Línea {line_no}: la profundidad de bloques supera el límite de seguridad ({limits.max_depth})."
                )
            block_name = " ".join(tokens[1:])
            current_node = stack[-1][1]
            target_block = current_node["blocks"].setdefault(block_name, _new_raw_node())
            stack.append(("CONFIG", target_block))

        elif keyword == "edit":
            if len(tokens) < 2:
                warnings.append(f"Línea {line_no}: directiva 'edit' sin identificador.")
                continue
            if stack[-1][0] == "EDIT":
                stack.pop()
                warnings.append(
                    f"Línea {line_no}: 'edit' consecutivo sin 'next'; entrada previa cerrada implícitamente."
                )
            if stack[-1][0] != "CONFIG":
                warnings.append(
                    f"Línea {line_no}: 'edit' fuera de un bloque 'config'; sentencia ignorada."
                )
                continue
            if len(stack) >= limits.max_depth:
                raise ValueError(
                    f"Línea {line_no}: la profundidad de bloques supera el límite de seguridad ({limits.max_depth})."
                )
            entry_key = " ".join(tokens[1:])
            parent_config = stack[-1][1]
            target_entry = parent_config["entries"].setdefault(entry_key, _new_raw_node())
            stack.append(("EDIT", target_entry))

        elif keyword == "next":
            if stack[-1][0] == "EDIT":
                stack.pop()
            else:
                warnings.append(f"Línea {line_no}: directiva 'next' sin bloque 'edit' activo.")

        elif keyword == "end":
            # En FortiOS (especialmente en 'config vdom'), 'end' puede cerrar 'edit' + 'config'
            if stack[-1][0] == "EDIT":
                stack.pop()
            if stack[-1][0] == "CONFIG":
                stack.pop()
            else:
                warnings.append(f"Línea {line_no}: directiva 'end' sin bloque 'config' abierto.")

        elif keyword == "set":
            if len(tokens) < 2:
                warnings.append(f"Línea {line_no}: directiva 'set' incompleta.")
                continue
            attr_name = tokens[1]
            attr_values = tuple(tokens[2:])
            stack[-1][1]["attrs"][attr_name] = attr_values

        elif keyword == "unset":
            if len(tokens) >= 2:
                stack[-1][1]["attrs"].pop(tokens[1], None)

        elif keyword == "append":
            if len(tokens) >= 3:
                attr_name = tokens[1]
                prev = stack[-1][1]["attrs"].get(attr_name, ())
                stack[-1][1]["attrs"][attr_name] = prev + tuple(tokens[2:])

        else:
            warnings.append(f"Línea {line_no}: directiva desconocida omitida.")

    if len(stack) > 1:
        warnings.append(
            f"Fin de archivo alcanzado con {len(stack) - 1} bloque(s) abierto(s); posible respaldo truncado."
        )

    return _freeze_node(root), tuple(warnings)
