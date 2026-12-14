"""Desktop popup alert window shown when SentinelWAF Proxy Firewall blocks a request."""

from __future__ import annotations

import argparse


def show_blocked_popup(
    domain: str,
    category: str,
    reason: str,
    duration_ms: int = 5000,
) -> int:
    """Display a non-focus-stealing topmost popup banner on the user's screen."""
    try:
        import tkinter as tk
    except Exception:
        return 1

    try:
        root = tk.Tk()
    except Exception:
        return 1

    root.overrideredirect(True)
    root.attributes("-topmost", True)
    root.configure(bg="#e11d48")  # Rose border accent

    card = tk.Frame(root, bg="#0f172a", padx=16, pady=12)
    card.pack(padx=2, pady=2, fill="both", expand=True)

    header = tk.Frame(card, bg="#0f172a")
    header.pack(fill="x")

    badge = tk.Label(
        header,
        text="SENTINELWAF PROXY FIREWALL",
        fg="#fb7185",
        bg="#0f172a",
        font=("Segoe UI", 8, "bold"),
        anchor="w",
    )
    badge.pack(side="left")

    close_btn = tk.Button(
        header,
        text="✕",
        command=root.destroy,
        fg="#94a3b8",
        bg="#0f172a",
        activeforeground="#ffffff",
        activebackground="#1e293b",
        bd=0,
        highlightthickness=0,
        font=("Segoe UI", 9, "bold"),
        cursor="hand2",
    )
    close_btn.pack(side="right")

    title = tk.Label(
        card,
        text=f"Blocked: {domain}",
        fg="#f8fafc",
        bg="#0f172a",
        font=("Segoe UI", 11, "bold"),
        anchor="w",
        justify="left",
        wraplength=340,
    )
    title.pack(fill="x", pady=(4, 2))

    details = tk.Label(
        card,
        text=f"{category} — {reason}",
        fg="#cbd5e1",
        bg="#0f172a",
        font=("Segoe UI", 9),
        anchor="w",
        justify="left",
        wraplength=340,
    )
    details.pack(fill="x")

    footer = tk.Label(
        card,
        text="Blocked by SentinelWAF local proxy firewall (127.0.0.1:8080)",
        fg="#64748b",
        bg="#0f172a",
        font=("Segoe UI", 8),
        anchor="w",
        justify="left",
    )
    footer.pack(fill="x", pady=(6, 0))

    root.update_idletasks()
    width = max(root.winfo_reqwidth(), 360)
    height = root.winfo_reqheight()
    screen_w = root.winfo_screenwidth()
    screen_h = root.winfo_screenheight()
    pos_x = max(16, screen_w - width - 24)
    pos_y = max(16, screen_h - height - 64)
    root.geometry(f"{width}x{height}+{pos_x}+{pos_y}")

    root.after(max(500, duration_ms), root.destroy)
    root.mainloop()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Show SentinelWAF blocked-site popup alert.")
    parser.add_argument("--domain", required=True)
    parser.add_argument("--category", required=True)
    parser.add_argument("--reason", required=True)
    parser.add_argument("--duration-ms", type=int, default=5000)
    args = parser.parse_args()
    return show_blocked_popup(
        domain=args.domain,
        category=args.category,
        reason=args.reason,
        duration_ms=args.duration_ms,
    )


if __name__ == "__main__":
    raise SystemExit(main())
