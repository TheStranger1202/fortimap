"""Frontera de entrada/salida segura y CLI para FortiMap."""

import argparse
import hashlib
from pathlib import Path
import sys
from fortimap.exporters import (
    render_graphviz_dot,
    render_interactive_html,
    render_inventory_charts_html,
    render_inventory_json,
    render_markdown_report,
)
from fortimap.extractor import extract_topology
from fortimap.graph import build_network_graph
from fortimap.lexer import extract_header_meta, tokenize_conf
from fortimap.parser import parse_statements
from fortimap.sanitizer import sanitize_tree
from fortimap.types_model import GraphModel, LimitsConfig, TopologyModel, default_limits


def process_conf_text(
    raw_text: str,
    *,
    sha256_hex: str = "",
    anonymize_public_ips: bool = False,
    limits: LimitsConfig | None = None,
) -> tuple[TopologyModel, GraphModel]:
    """Pipeline funcional puro en memoria: texto .conf -> tokens -> AST -> saneamiento -> topología -> grafo."""
    active_limits = limits or default_limits()
    digest = sha256_hex or hashlib.sha256(raw_text.encode("utf-8", errors="replace")).hexdigest()
    meta = extract_header_meta(raw_text, digest)

    statements, lex_warnings = tokenize_conf(raw_text, active_limits)
    raw_tree, parse_warnings = parse_statements(statements, active_limits)
    clean_tree = sanitize_tree(
        raw_tree,
        anonymize_public_ips=anonymize_public_ips,
        salt=digest[:16],
    )
    topology = extract_topology(
        clean_tree,
        meta,
        active_limits,
        prior_warnings=lex_warnings + parse_warnings,
    )
    graph = build_network_graph(topology)
    return topology, graph


def read_conf_file_safely(conf_path: Path, limits: LimitsConfig) -> tuple[str, str]:
    """Valida tipo de archivo y tamaño máximo antes de cargar en memoria."""
    resolved = conf_path.resolve(strict=True)
    if not resolved.is_file():
        raise ValueError("La ruta de entrada no corresponde a un archivo regular.")

    file_size = resolved.stat().st_size
    if file_size > limits.max_file_bytes:
        raise ValueError(
            f"El archivo ({file_size} bytes) supera el límite permitido ({limits.max_file_bytes} bytes)."
        )

    raw_bytes = resolved.read_bytes()
    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
    raw_text = raw_bytes.decode("utf-8", errors="replace")
    return raw_text, sha256_hex


def write_artifacts_safely(
    out_dir: Path,
    topology: TopologyModel,
    graph: GraphModel,
    *,
    include_policies_in_dot: bool = False,
) -> tuple[Path, ...]:
    """Escribe artefactos usando nombres estáticos controlados para impedir path traversal."""
    out_dir.mkdir(parents=True, exist_ok=True)
    target_root = out_dir.resolve(strict=True)

    files_to_write: dict[str, str] = {
        "network_map.html": render_interactive_html(topology, graph),
        "inventory_charts.html": render_inventory_charts_html(topology, graph),
        "network_map.dot": render_graphviz_dot(graph, include_policies=include_policies_in_dot),
        "inventory.json": render_inventory_json(topology, graph),
        "report.md": render_markdown_report(topology, graph),
    }

    written: list[Path] = []
    for filename, content in files_to_write.items():
        dest = (target_root / filename).resolve()
        if dest.parent != target_root:
            raise ValueError("Ruta de salida inválida detectada.")
        dest.write_text(content, encoding="utf-8", newline="")
        written.append(dest)

    return tuple(written)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fortimap",
        description="Genera un inventario saneado y mapas gráficos interactivos desde un backup .conf de FortiGate.",
    )
    parser.add_argument(
        "input_conf",
        type=Path,
        help="Ruta local al archivo .conf de FortiGate en texto plano.",
    )
    parser.add_argument(
        "-o",
        "--output-dir",
        type=Path,
        default=Path("./out"),
        help="Directorio de salida para los mapas HTML, DOT y JSON (por defecto: ./out).",
    )
    parser.add_argument(
        "--anonymize-public-ips",
        action="store_true",
        help="Reemplaza IPs públicas por rangos de documentación RFC 5737 de forma determinista.",
    )
    parser.add_argument(
        "--dot-include-policies",
        action="store_true",
        help="Incluye enlaces de políticas de firewall también en el archivo estático network_map.dot.",
    )
    parser.add_argument(
        "--max-mb",
        type=int,
        default=50,
        help="Tamaño máximo permitido del archivo .conf en MB (por defecto: 50).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    base = default_limits()
    limits = LimitsConfig(
        max_file_bytes=max(1, args.max_mb) * 1024 * 1024,
        max_depth=base.max_depth,
        max_statements=base.max_statements,
        max_token_chars=base.max_token_chars,
        max_group_depth=base.max_group_depth,
    )

    try:
        raw_text, sha256_hex = read_conf_file_safely(args.input_conf, limits)
        topology, graph = process_conf_text(
            raw_text,
            sha256_hex=sha256_hex,
            anonymize_public_ips=args.anonymize_public_ips,
            limits=limits,
        )
        written = write_artifacts_safely(
            args.output_dir,
            topology,
            graph,
            include_policies_in_dot=args.dot_include_policies,
        )
    except (OSError, ValueError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    print(
        f"[OK] Infraestructura mapeada (VDOMs: {graph.stats['vdoms']}, "
        f"Interfaces: {graph.stats['interfaces']}, Rutas: {graph.stats['routes']}, "
        f"Políticas: {graph.stats['policies']})."
    )
    if topology.warnings:
        print(f"[AVISO] Se registraron {len(topology.warnings)} advertencia(s) estructurales en inventory.json.")
    print(f"[OK] Mapa interactivo listo en: {args.output_dir.resolve() / 'network_map.html'}")
    print(f"[OK] Gráficos de inventario listos en: {args.output_dir.resolve() / 'inventory_charts.html'}")
    print(f"[OK] Total de archivos generados: {len(written)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
