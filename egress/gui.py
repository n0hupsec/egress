"""Graphical front end for the CLI (Windows-friendly, stdlib only).

The window builds an argv list and calls cli.main(argv) with stdout and
stderr redirected into the text panel, so the GUI carries no parsing or
reporting logic of its own. build_argv() is pure so it can be tested
without a display. "ⓘ" next to each parameter shows what it does (es-ES).
"""

_CHECKS = (
    ("confirm", "--confirm"),
    ("force", "--force"),
    ("gambles", "--gambles"),
    ("scanports", "--scanports"),
    ("tls_probe", "--tls-probe"),
    ("insecure", "--insecure"),
    ("brief", "--brief"),
    ("no_color", "--no-color"),
    ("no_sources", "--no-sources"),
)

_VALUES = (
    ("budget", "--budget"),
    ("scope", "--scope"),
    ("language", "--language"),
    ("impersonate", "--impersonate"),
    ("referer", "--referer"),
    ("user_agent", "--user-agent"),
    ("proxy", "--proxy"),
    ("ca_bundle", "--ca-bundle"),
    ("listen", "--listen"),
    ("listen_public", "--listen-public"),
    ("internal", "--internal"),
    ("scan_timeout", "--scan-timeout"),
    ("scan_rate", "--scan-rate"),
    ("jitter", "--jitter"),
    ("ref", "--ref"),
)

_CHOICES = (
    ("noise", "--noise", ("normal", "quiet")),
    ("profile", "--profile", ("onprem_ngfw", "cloud")),
    ("format", "--format", ("md", "json")),
    ("transport", "--transport", ("real", "fake")),
)

_DEFAULTS = {"noise": "normal", "profile": "onprem_ngfw", "format": "md", "transport": "real"}

GUI_FLAGS = (
    tuple(flag for _, flag in _CHECKS)
    + tuple(flag for _, flag in _VALUES)
    + tuple(flag for _, flag, _ in _CHOICES)
)

_LABELS = {
    "url": "URL objetivo",
    "confirm": "Sondear (--confirm)",
    "force": "Forzar informe (--force)",
    "gambles": "Apuestas (--gambles)",
    "scanports": "Barrido de puertos (--scanports)",
    "tls_probe": "Leer certificado (--tls-probe)",
    "insecure": "Sin verificar TLS (--insecure)",
    "brief": "Informe breve (--brief)",
    "no_color": "Sin color (--no-color)",
    "no_sources": "Sin fuentes externas (--no-sources)",
    "budget": "Presupuesto (--budget)",
    "scope": "Alcance (--scope)",
    "language": "Idioma (--language)",
    "impersonate": "Perfil TLS (--impersonate)",
    "referer": "Referer (--referer)",
    "user_agent": "User-Agent (--user-agent)",
    "proxy": "Proxy (--proxy)",
    "ca_bundle": "CA PEM (--ca-bundle)",
    "listen": "Escuchar (--listen)",
    "listen_public": "IP pública (--listen-public)",
    "internal": "Host interno (--internal)",
    "scan_timeout": "Timeout puerto (--scan-timeout)",
    "scan_rate": "Sondas/s (--scan-rate)",
    "jitter": "Pausa (--jitter)",
    "ref": "Referencia (--ref)",
    "noise": "Ruido (--noise)",
    "profile": "Perfil (--profile)",
    "format": "Formato (--format)",
    "transport": "Transporte (--transport)",
}

_HELP = {
    "url": "URL del borde de la DMZ a analizar (http:// o https://). Es el único objetivo de la ejecución.",
    "confirm": "Activa la fase dirigida (PROBE): sondea puertos, rutas y postura con el presupuesto. Sin esto solo lee lo que el borde publica.",
    "force": "Emitir informe aunque SELECT no tenga acciones viables (evita el error de salida 5).",
    "gambles": "Ejecuta el conjunto de apuestas (/.git/HEAD, /.env, /backup.zip, /actuator/env, /v2/api-docs). Muy ruidoso: solo con autorización.",
    "scanports": "Barre la lista curada de puertos DMZ (176) dentro del presupuesto compartido. Requiere --confirm.",
    "tls_probe": "Lee el certificado con un segundo handshake TLS (da SAN, deja huella JA3 distinta). Solo cliente curl_cffi.",
    "insecure": "No verifica certificados TLS; el informe lo indica en la cabecera.",
    "brief": "Informe compacto: oculta razonamiento y supuestos; mantiene comando y marca [+].",
    "no_color": "Sin códigos ANSI en la salida. En la ventana conviene dejarlo marcado.",
    "no_sources": "No consulta fuentes externas (crt.sh, Wayback, GitHub, gau, waybackurls). Reduce el rastro a terceros.",
    "budget": "Techo duro de paquetes dirigidos. Vacío = decide el perfil (10, o 30 con --confirm).",
    "scope": "Hosts, sufijos con punto o CIDRs permitidos por el encargo, separados por comas. Lo de fuera se degrada sin gastar paquete.",
    "language": "Accept-Language a enviar. Vacío = lo decide el perfil de Chrome.",
    "impersonate": "Perfil de curl_cffi para handshake y cabeceras (chrome154, chrome152, safari17_0...). none = cliente stdlib (huella TLS de Python).",
    "referer": "Referer a enviar en cada petición. Vacío = se calcula por ruta (origen en rutas, nada en la raíz).",
    "user_agent": "User-Agent a enviar. Vacío = lo decide el perfil.",
    "proxy": "Proxy HTTP(S) por el que salir, por ejemplo http://127.0.0.1:3128. Vacío = conexión directa.",
    "ca_bundle": "Fichero PEM con la CA que firma los certificados del objetivo (PKI interna).",
    "listen": "ADDR:PORT donde escuchar el callback SSRF, por ejemplo 0.0.0.0:8080. Puertos <1024 pueden requerir privilegios.",
    "listen_public": "Host que se le da al objetivo para llamar de vuelta. Si haces bind en 0.0.0.0, pon aquí tu IP pública.",
    "internal": "ADDR[:PORT] de un host interno para cronometrar desde el objetivo (dos fetches: interno y muerto).",
    "scan_timeout": "Segundos por puerto durante --scanports antes de declararlo filtered.",
    "scan_rate": "Sondas por segundo durante --scanports (4 por defecto).",
    "jitter": "Pausa antes de cada petición dirigida: lognormal:M,S (por defecto 0.7,0.9), A-B uniforme, S de 0 a S, 0 lo apaga.",
    "ref": "Referencia del encargo; se publica en la cabecera del informe.",
    "noise": "quiet = solo fase pasiva (no toca puertos ni rutas); normal = fase dirigida según presupuesto.",
    "profile": "Perfil de opsec: onprem_ngfw (por defecto, incluye apuestas) o cloud (sin apuestas).",
    "format": "Formato del informe: md (texto) o json.",
    "transport": "real = red real; fake = doble de fixture sin red (demos y pruebas).",
}


def build_argv(values):
    """Pure argv builder: what the GUI hands to cli.main."""
    argv = [str(values.get("url") or "").strip()]
    for key, flag in _CHECKS:
        if values.get(key):
            argv.append(flag)
    for key, flag in _VALUES:
        text = str(values.get(key) or "").strip()
        if text:
            argv.extend((flag, text))
    for key, flag, allowed in _CHOICES:
        value = str(values.get(key) or _DEFAULTS[key]).strip()
        if value in allowed and value != _DEFAULTS[key]:
            argv.extend((flag, value))
    return argv


class _Tip:
    """Hover tooltip: a small borderless window with the parameter help."""

    def __init__(self, widget, text):
        self.widget = widget
        self.text = text
        self.tip = None
        widget.bind("<Enter>", self._show, add="+")
        widget.bind("<Leave>", self._hide, add="+")
        widget.bind("<ButtonPress>", self._hide, add="+")

    def _show(self, _event=None):
        if self.tip is not None or not self.text:
            return
        import tkinter as tk
        try:
            x = self.widget.winfo_rootx() + self.widget.winfo_width() + 8
            y = self.widget.winfo_rooty() - 2
            limit = self.widget.winfo_screenwidth() - 440
            if x > limit:
                x = max(0, self.widget.winfo_rootx() - 430)
        except Exception:
            return
        self.tip = tk.Toplevel(self.widget)
        self.tip.wm_overrideredirect(True)
        self.tip.wm_geometry("+%d+%d" % (x, y))
        tk.Label(
            self.tip,
            text=self.text,
            justify="left",
            background="#1a2531",
            foreground="#dfe8f2",
            relief="solid",
            borderwidth=1,
            padx=8,
            pady=6,
            wraplength=420,
            font=("Segoe UI", 9),
        ).pack()

    def _hide(self, _event=None):
        if self.tip is not None:
            try:
                self.tip.destroy()
            except Exception:
                pass
            self.tip = None


def _apply_icon(root):
    import sys
    from pathlib import Path
    base = Path(__file__).resolve().parent / "data"
    ico = base / "egress.ico"
    png = base / "egress.png"
    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("n0hupsec.egress")
        except Exception:
            pass
    try:
        if ico.is_file():
            root.iconbitmap(default=str(ico))
    except Exception:
        pass
    try:
        if png.is_file():
            import tkinter as tk
            root.iconphoto(True, tk.PhotoImage(file=str(png)))
    except Exception:
        pass


def _apply_dark(root, text=None):
    import tkinter as tk
    from tkinter import ttk
    bg = "#0f151c"
    fg = "#dfe8f2"
    field = "#1a2531"
    accent = "#2ee6a8"
    root.configure(background=bg)
    root.option_add("*TCombobox*Listbox.background", field)
    root.option_add("*TCombobox*Listbox.foreground", fg)
    root.option_add("*TCombobox*Listbox.selectBackground", accent)
    root.option_add("*TCombobox*Listbox.selectForeground", "#0b1016")
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except Exception:
        pass
    style.configure(".", background=bg, foreground=fg, fieldbackground=field)
    style.configure("TFrame", background=bg)
    style.configure("TLabel", background=bg, foreground=fg)
    style.configure("TCheckbutton", background=bg, foreground=fg)
    style.map("TCheckbutton", background=[("active", bg)], foreground=[("active", fg)])
    style.configure("TButton", background="#1f2c3a", foreground=fg)
    style.map("TButton", background=[("active", "#2b3d4f")])
    style.configure("TCombobox", fieldbackground=field, background="#1f2c3a", foreground=fg, arrowcolor=fg)
    style.map(
        "TCombobox",
        fieldbackground=[("readonly", field)],
        foreground=[("readonly", fg)],
        selectbackground=[("readonly", field)],
        selectforeground=[("readonly", fg)],
        background=[("active", "#2b3d4f")],
    )
    style.configure("TEntry", fieldbackground=field, foreground=fg, insertcolor=fg)
    style.configure("TLabelframe", background=bg, foreground=fg)
    style.configure("TLabelframe.Label", background=bg, foreground=fg)
    style.configure("TScrollbar", background="#1f2c3a", troughcolor=bg)
    if text is not None:
        text.configure(
            background="#0b1016",
            foreground=fg,
            insertbackground=fg,
            selectbackground="#26495f",
            selectforeground=fg,
        )


def main(_argv=None):
    import contextlib
    import io
    import queue
    import threading
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    root = tk.Tk()
    root.title("egress · Asesor de rutas DMZ")
    root.geometry("1160x840")
    root.minsize(980, 640)
    _apply_icon(root)
    _apply_dark(root)

    pad = {"padx": 8, "pady": 4}
    vars_ = {}
    choices = {key: allowed for key, _flag, allowed in _CHOICES}

    # --- barra superior: URL y botones ---
    top = ttk.Frame(root)
    top.pack(fill="x", **pad)
    ttk.Label(top, text=_LABELS["url"]).grid(row=0, column=0, sticky="w", padx=(0, 4))
    url_var = tk.StringVar()
    url_entry = ttk.Entry(top, textvariable=url_var)
    url_entry.grid(row=0, column=1, sticky="ew", padx=(0, 4))
    top.columnconfigure(1, weight=1)
    vars_["url"] = url_var
    tip = tk.Label(
        top, text="ⓘ", foreground="#2ee6a8", background="#0f151c",
        cursor="hand2", font=("Segoe UI", 10),
    )
    tip.grid(row=0, column=2, sticky="w", padx=(0, 8))
    _Tip(tip, _HELP["url"])

    buttons = ttk.Frame(top)
    buttons.grid(row=0, column=3)
    run_button = ttk.Button(buttons, text="Ejecutar")
    run_button.pack(side="left")
    save_button = ttk.Button(buttons, text="Guardar")
    save_button.pack(side="left", padx=4)
    clear_button = ttk.Button(buttons, text="Limpiar")
    clear_button.pack(side="left")

    def info_label(parent, row, col, key):
        w = tk.Label(
            parent, text="ⓘ", foreground="#2ee6a8", background="#0f151c",
            cursor="hand2", font=("Segoe UI", 10),
        )
        w.grid(row=row, column=col, sticky="w", padx=(2, 10), pady=3)
        _Tip(w, _HELP[key])
        return w

    def add_check(parent, key, row, block):
        var = tk.BooleanVar(value=(key in ("no_sources", "no_color")))
        cb = ttk.Checkbutton(parent, text=_LABELS[key], variable=var)
        cb.grid(row=row, column=block, sticky="w", padx=(8, 0), pady=3)
        info_label(parent, row, block + 1, key)
        vars_[key] = var

    def add_entry(parent, key, row, block, width=16):
        ttk.Label(parent, text=_LABELS[key]).grid(row=row, column=block, sticky="w", padx=(8, 4), pady=3)
        var = tk.StringVar()
        e = ttk.Entry(parent, textvariable=var, width=width)
        e.grid(row=row, column=block + 1, sticky="ew", padx=(0, 2), pady=3)
        parent.columnconfigure(block + 1, weight=1)
        info_label(parent, row, block + 2, key)
        vars_[key] = var

    def add_combo(parent, key, row, block):
        ttk.Label(parent, text=_LABELS[key]).grid(row=row, column=block, sticky="w", padx=(8, 4), pady=3)
        var = tk.StringVar(value=_DEFAULTS[key])
        box = ttk.Combobox(parent, textvariable=var, values=choices[key], state="readonly", width=14)
        box.grid(row=row, column=block + 1, sticky="ew", padx=(0, 2), pady=3)
        parent.columnconfigure(block + 1, weight=1)
        info_label(parent, row, block + 2, key)
        vars_[key] = var

    # --- Ejecución ---
    run_frame = ttk.LabelFrame(root, text="Ejecución")
    run_frame.pack(fill="x", **pad)
    add_check(run_frame, "confirm", 0, 0)
    add_check(run_frame, "force", 0, 2)
    add_check(run_frame, "brief", 0, 4)
    add_combo(run_frame, "noise", 1, 0)
    add_combo(run_frame, "profile", 1, 3)
    add_combo(run_frame, "format", 2, 0)
    add_combo(run_frame, "transport", 2, 3)
    add_entry(run_frame, "budget", 3, 0)
    add_entry(run_frame, "scope", 3, 3)

    # --- Red y firma ---
    net_frame = ttk.LabelFrame(root, text="Red y firma del cliente")
    net_frame.pack(fill="x", **pad)
    add_entry(net_frame, "impersonate", 0, 0)
    add_entry(net_frame, "language", 0, 3)
    add_entry(net_frame, "user_agent", 1, 0)
    add_entry(net_frame, "referer", 1, 3)
    add_entry(net_frame, "proxy", 2, 0)
    add_entry(net_frame, "ca_bundle", 2, 3)
    add_check(net_frame, "insecure", 3, 0)
    add_check(net_frame, "tls_probe", 3, 2)
    add_entry(net_frame, "jitter", 4, 0)

    # --- Avanzado ---
    adv_frame = ttk.LabelFrame(root, text="Avanzado")
    adv_frame.pack(fill="x", **pad)
    add_check(adv_frame, "gambles", 0, 0)
    add_check(adv_frame, "scanports", 0, 2)
    add_check(adv_frame, "no_sources", 0, 4)
    add_check(adv_frame, "no_color", 1, 0)
    add_entry(adv_frame, "listen", 2, 0)
    add_entry(adv_frame, "listen_public", 2, 3)
    add_entry(adv_frame, "internal", 3, 0)
    add_entry(adv_frame, "ref", 3, 3)
    add_entry(adv_frame, "scan_timeout", 4, 0)
    add_entry(adv_frame, "scan_rate", 4, 3)

    # --- salida ---
    out_frame = ttk.Frame(root)
    out_frame.pack(fill="both", expand=True, **pad)
    text = tk.Text(out_frame, wrap="word", font=("Consolas", 10), state="disabled")
    scroll = ttk.Scrollbar(out_frame, command=text.yview)
    text.configure(yscrollcommand=scroll.set)
    text.pack(side="left", fill="both", expand=True)
    scroll.pack(side="right", fill="y")
    _apply_dark(root, text)

    hint = "Listo. Pasa el ratón sobre ⓘ para ver qué hace cada parámetro."
    status = tk.StringVar(value=hint)
    ttk.Label(root, textvariable=status, anchor="w").pack(fill="x", padx=8, pady=(0, 4))

    def append(chunk):
        text.configure(state="normal")
        text.insert("end", chunk)
        text.see("end")
        text.configure(state="disabled")

    def clear():
        text.configure(state="normal")
        text.delete("1.0", "end")
        text.configure(state="disabled")
        status.set(hint)

    def save_report():
        path = filedialog.asksaveasfilename(
            defaultextension=".md",
            filetypes=[("Markdown", "*.md"), ("Texto", "*.txt")],
            initialfile="egress-report.md",
        )
        if path:
            with open(path, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(text.get("1.0", "end"))
            status.set("Informe guardado en " + path)

    def run():
        values = {key: var.get() for key, var in vars_.items()}
        if not str(values.get("url") or "").strip():
            messagebox.showwarning("egress", "Falta la URL objetivo")
            return
        argv = build_argv(values)
        clear()
        run_button.configure(state="disabled")
        status.set("Ejecutando...")
        q = queue.Queue()

        class _Stream(io.TextIOBase):
            def write(self, chunk):
                if chunk:
                    q.put(chunk)
                return len(chunk)

            def flush(self):
                pass

        result = {"code": None}

        def work():
            import egress.cli as cli
            stream = _Stream()
            try:
                with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream):
                    result["code"] = cli.main(argv)
            except SystemExit as exc:
                result["code"] = int(exc.code or 0)
            except Exception as exc:
                q.put("error: " + type(exc).__name__ + ": " + str(exc) + "\n")
                result["code"] = 1
            finally:
                q.put(None)

        threading.Thread(target=work, daemon=True).start()

        def poll():
            while True:
                try:
                    chunk = q.get_nowait()
                except queue.Empty:
                    break
                if chunk is None:
                    run_button.configure(state="normal")
                    status.set("Terminado (código " + str(result["code"]) + ")")
                    return
                append(chunk)
            root.after(50, poll)

        root.after(50, poll)

    def on_close():
        try:
            root.quit()
        except Exception:
            pass
        try:
            root.destroy()
        except Exception:
            pass

    run_button.configure(command=run)
    save_button.configure(command=save_report)
    clear_button.configure(command=clear)
    url_entry.bind("<Return>", lambda _e: run())
    root.protocol("WM_DELETE_WINDOW", on_close)
    url_entry.focus_set()
    try:
        root.mainloop()
    except KeyboardInterrupt:
        on_close()


if __name__ == "__main__":
    main()
