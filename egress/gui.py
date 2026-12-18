"""Graphical front end for the CLI (Windows-friendly, stdlib only).

The window builds an argv list and calls cli.main(argv) with stdout and
stderr redirected into the text panel, so the GUI carries no parsing or
reporting logic of its own. build_argv() is pure so it can be tested
without a display.
"""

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
    style.configure("TCombobox", fieldbackground=field, background="#1f2c3a", foreground=fg)
    style.configure("TEntry", fieldbackground=field, foreground=fg, insertcolor=fg)
    style.configure("TLabelframe", background=bg, foreground=fg)
    style.configure("TLabelframe.Label", background=bg, foreground=fg)
    style.configure("TScrollbar", background="#1f2c3a", troughcolor=bg)
    if text is not None:
        text.configure(background="#0b1016", foreground=fg, insertbackground=fg,
                       selectbackground="#26495f", selectforeground=fg)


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

GUI_FLAGS = tuple(flag for _, flag in _CHECKS) + tuple(flag for _, flag in _VALUES) + tuple(flag for _, flag, _ in _CHOICES)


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


def main(_argv=None):
    import contextlib
    import io
    import queue
    import threading
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    root = tk.Tk()
    root.title("egress")
    root.geometry("1040x760")
    root.minsize(880, 560)
    _apply_icon(root)
    pad = {"padx": 6, "pady": 3}
    vars_ = {}

    top = ttk.Frame(root)
    top.pack(fill="x", **pad)
    ttk.Label(top, text="URL objetivo").grid(row=0, column=0, sticky="w")
    url_var = tk.StringVar()
    url_entry = ttk.Entry(top, textvariable=url_var)
    url_entry.grid(row=0, column=1, sticky="ew")
    top.columnconfigure(1, weight=1)
    vars_["url"] = url_var

    buttons = ttk.Frame(top)
    buttons.grid(row=0, column=2, padx=(8, 0))
    run_button = ttk.Button(buttons, text="Ejecutar")
    run_button.pack(side="left")
    save_button = ttk.Button(buttons, text="Guardar")
    save_button.pack(side="left", padx=4)
    clear_button = ttk.Button(buttons, text="Limpiar")
    clear_button.pack(side="left")

    check_frame = ttk.Frame(root)
    check_frame.pack(fill="x", **pad)
    for index, (key, flag) in enumerate(_CHECKS):
        var = tk.BooleanVar(value=(key in ("no_sources", "no_color")))
        ttk.Checkbutton(check_frame, text=flag, variable=var).grid(
            row=index // 3, column=index % 3, sticky="w", padx=4
        )
        vars_[key] = var

    combo_frame = ttk.Frame(root)
    combo_frame.pack(fill="x", **pad)
    for col, (key, flag, allowed) in enumerate(_CHOICES):
        ttk.Label(combo_frame, text=flag).grid(row=0, column=col * 2, sticky="w")
        var = tk.StringVar(value=_DEFAULTS[key])
        ttk.Combobox(
            combo_frame, textvariable=var, values=allowed, state="readonly", width=12
        ).grid(row=0, column=col * 2 + 1, sticky="w", padx=(0, 10))
        vars_[key] = var

    adv = ttk.LabelFrame(root, text="Avanzado")
    adv.pack(fill="x", **pad)
    for index, (key, flag) in enumerate(_VALUES):
        row, col = divmod(index, 3)
        ttk.Label(adv, text=flag).grid(row=row, column=col * 2, sticky="w", padx=4, pady=2)
        var = tk.StringVar()
        ttk.Entry(adv, textvariable=var, width=18).grid(
            row=row, column=col * 2 + 1, sticky="w", padx=(0, 8)
        )
        vars_[key] = var

    out_frame = ttk.Frame(root)
    out_frame.pack(fill="both", expand=True, **pad)
    text = tk.Text(out_frame, wrap="word", font=("Consolas", 10), state="disabled")
    scroll = ttk.Scrollbar(out_frame, command=text.yview)
    text.configure(yscrollcommand=scroll.set)
    text.pack(side="left", fill="both", expand=True)
    scroll.pack(side="right", fill="y")
    _apply_dark(root, text)

    status = tk.StringVar(value="Listo")
    ttk.Label(root, textvariable=status, anchor="w").pack(fill="x", padx=6, pady=(0, 4))

    def append(chunk):
        text.configure(state="normal")
        text.insert("end", chunk)
        text.see("end")
        text.configure(state="disabled")

    def clear():
        text.configure(state="normal")
        text.delete("1.0", "end")
        text.configure(state="disabled")
        status.set("Listo")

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
                    status.set("Terminado (codigo " + str(result["code"]) + ")")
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
    root.protocol("WM_DELETE_WINDOW", on_close)
    url_entry.focus_set()
    try:
        root.mainloop()
    except KeyboardInterrupt:
        on_close()


if __name__ == "__main__":
    main()
