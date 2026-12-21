"""Ventana GUI zero-config para ejecutar FortiMap con doble clic en Windows/Linux."""

from pathlib import Path
from fortimap.cli import process_conf_text, read_conf_file_safely, write_artifacts_safely
from fortimap.types_model import default_limits


def launch_gui() -> int:
    """Abre un selector de archivo y opciones mínimas sin requerir consola."""
    try:
        import tkinter as tk
        from tkinter import filedialog, messagebox
        import webbrowser
    except ImportError:
        return 1

    root = tk.Tk()
    root.title("FortiMap — Inventario FortiGate")
    root.geometry("520x230")
    root.resizable(False, False)

    conf_var = tk.StringVar()
    out_var = tk.StringVar(value=str(Path.home() / "Desktop" / "fortimap_out"))
    anon_var = tk.BooleanVar(value=True)
    open_var = tk.BooleanVar(value=True)
    status_var = tk.StringVar(value="Selecciona un archivo .conf en texto plano.")

    def pick_conf() -> None:
        path = filedialog.askopenfilename(
            title="Seleccionar backup FortiGate (.conf)",
            filetypes=[("Config FortiGate", "*.conf *.txt"), ("Todos los archivos", "*.*")],
        )
        if path:
            conf_var.set(path)
            suggested = Path(path).resolve().parent / f"fortimap_{Path(path).stem}"
            out_var.set(str(suggested))

    def pick_out() -> None:
        folder = filedialog.askdirectory(title="Seleccionar carpeta de salida")
        if folder:
            out_var.set(folder)

    def run_export() -> None:
        src = Path(conf_var.get().strip())
        if not src.is_file():
            messagebox.showerror("FortiMap", "Selecciona un archivo .conf válido.")
            return
        dst = Path(out_var.get().strip() or (Path.home() / "fortimap_out"))
        limits = default_limits()
        try:
            raw_text, sha256_hex = read_conf_file_safely(src, limits)
            topology, graph = process_conf_text(
                raw_text,
                sha256_hex=sha256_hex,
                anonymize_public_ips=anon_var.get(),
                limits=limits,
            )
            write_artifacts_safely(dst, topology, graph)
        except Exception as exc:
            status_var.set(f"Error: {exc}")
            messagebox.showerror("FortiMap", str(exc))
            return

        index_file = dst / "index.html"
        status_var.set(f"Listo: {dst}")
        if open_var.get() and index_file.is_file():
            webbrowser.open(index_file.resolve().as_uri())
        messagebox.showinfo("FortiMap", f"Inventario generado en:\n{dst}")

    pad = {"padx": 12, "pady": 6}
    tk.Label(root, text="Backup .conf:").grid(row=0, column=0, sticky="w", **pad)
    tk.Entry(root, textvariable=conf_var, width=42).grid(row=0, column=1, **pad)
    tk.Button(root, text="Buscar...", command=pick_conf).grid(row=0, column=2, **pad)

    tk.Label(root, text="Salida:").grid(row=1, column=0, sticky="w", **pad)
    tk.Entry(root, textvariable=out_var, width=42).grid(row=1, column=1, **pad)
    tk.Button(root, text="Carpeta...", command=pick_out).grid(row=1, column=2, **pad)

    tk.Checkbutton(root, text="Anonimizar IPs públicas (recomendado)", variable=anon_var).grid(row=2, column=1, sticky="w", padx=12)
    tk.Checkbutton(root, text="Abrir portada en navegador al terminar", variable=open_var).grid(row=3, column=1, sticky="w", padx=12)

    tk.Button(root, text="Generar Inventario", command=run_export, width=22).grid(row=4, column=1, pady=12)
    tk.Label(root, textvariable=status_var, fg="#334155").grid(row=5, column=0, columnspan=3, sticky="w", padx=12)

    root.mainloop()
    return 0
