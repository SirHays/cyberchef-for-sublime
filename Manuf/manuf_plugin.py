"""Sublime Text commands for resolving MAC address vendors via bundled Wireshark manuf database."""
import html
import threading

import sublime
import sublime_plugin

from .manuf_db import DB, MAC_TEXT_RE


def _target_regions(view):
    non_empty = [r for r in view.sel() if not r.empty()]
    if non_empty:
        return non_empty
    return [sublime.Region(0, view.size())]


def _word_or_mac_at_cursor(view):
    for r in view.sel():
        if not r.empty():
            return view.substr(r).strip()
        line_reg = view.line(r)
        line_txt = view.substr(line_reg)
        col = r.begin() - line_reg.begin()
        for m in MAC_TEXT_RE.finditer(line_txt):
            if m.start() - 1 <= col <= m.end() + 1:
                return m.group(0)
        word = view.substr(view.word(r)).strip()
        if word:
            return word
    return ""


class ManufAnnotateCommand(sublime_plugin.TextCommand):
    """Annotate or convert MAC addresses in selection(s) or whole buffer."""

    def run(self, edit, mode="short"):
        replaced = 0
        for reg in reversed(_target_regions(self.view)):
            src = self.view.substr(reg)
            out = DB.annotate_text(src, mode=mode)
            if out != src:
                self.view.replace(edit, reg, out)
                replaced += 1
        if replaced:
            sublime.status_message(f"Manuf: Resolved MAC vendors ({mode} format)")
        else:
            sublime.status_message("Manuf: No unannotated MAC addresses found")


class ManufPopupCommand(sublime_plugin.TextCommand):
    """Show a rich MiniHTML tooltip with vendor and IEEE bit flags for the MAC under cursor/selection."""

    def run(self, edit):
        candidate = _word_or_mac_at_cursor(self.view)
        if not candidate:
            sublime.status_message("Manuf: Select or place cursor on a MAC address")
            return
        try:
            info = DB.lookup(candidate)
        except ValueError as exc:
            sublime.status_message(f"Manuf: {exc}")
            return

        esc = html.escape
        mask_txt = f"/{info['mask']}" if info["mask"] else ""
        popup_html = (
            "<body id='manuf-popup'>"
            "<style>"
            "body { font-family: system-ui, sans-serif; padding: 6px 10px; }"
            "h3 { margin: 0 0 6px 0; color: var(--accent); }"
            ".meta { color: var(--foreground); font-size: 0.92em; line-height: 1.45; }"
            ".lbl { color: color(var(--foreground) alpha(0.65)); }"
            "code { font-family: monospace; }"
            "</style>"
            f"<h3>{esc(info['full'])}</h3>"
            "<div class='meta'>"
            f"<div><span class='lbl'>MAC:</span> <code>{esc(info['mac'])}</code></div>"
            f"<div><span class='lbl'>Wireshark:</span> <code>{esc(info['wireshark'])}</code></div>"
            f"<div><span class='lbl'>Matched OUI:</span> <code>{esc(info['prefix'])}{esc(mask_txt)}</code> ({esc(info['short'])})</div>"
            f"<div><span class='lbl'>Type:</span> {esc(info['cast'])} &bull; {esc(info['scope'])}</div>"
            "</div></body>"
        )
        self.view.show_popup(popup_html, max_width=520)


class ManufExtractReportCommand(sublime_plugin.TextCommand):
    """Extract all MAC addresses in selection or buffer into a vendor inventory report tab."""

    def run(self, edit):
        chunks = [self.view.substr(r) for r in _target_regions(self.view)]
        report = DB.extract_report("\n".join(chunks))
        win = self.view.window() or sublime.active_window()
        out_view = win.new_file()
        out_view.set_name("Manuf MAC Vendor Report")
        out_view.set_scratch(True)
        out_view.run_command("manuf_insert_raw", {"text": report})


class ManufInsertRawCommand(sublime_plugin.TextCommand):
    def run(self, edit, text=""):
        self.view.replace(edit, sublime.Region(0, self.view.size()), text)


class ManufLookupPromptCommand(sublime_plugin.WindowCommand):
    """Prompt for any MAC address or OUI prefix and display full vendor details."""

    def run(self):
        initial = ""
        view = self.window.active_view()
        if view:
            initial = _word_or_mac_at_cursor(view)
        self.window.show_input_panel(
            "MAC Address or OUI Prefix:",
            initial,
            self._on_done,
            None,
            None,
        )

    def _on_done(self, text):
        text = text.strip()
        if not text:
            return
        try:
            info = DB.lookup(text)
        except ValueError as exc:
            sublime.error_message(f"Manuf Error: {exc}")
            return

        mask_txt = f"/{info['mask']}" if info["mask"] else ""
        items = [
            [f"{info['full']} ({info['short']})", f"Matched Prefix: {info['prefix']}{mask_txt}"],
            [f"Normalized MAC: {info['mac']}", f"{info['cast']} | {info['scope']}"],
            [f"Wireshark Format: {info['wireshark']}", "Select any row to copy to clipboard"],
        ]
        copy_vals = [info["full"], info["mac"], info["wireshark"]]

        def _pick(idx):
            if idx >= 0:
                sublime.set_clipboard(copy_vals[idx])
                sublime.status_message(f"Manuf: Copied '{copy_vals[idx]}' to clipboard")

        self.window.show_quick_panel(items, _pick)


class ManufSearchVendorCommand(sublime_plugin.WindowCommand):
    """Search MAC OUI prefixes by vendor name (e.g., Apple, Cisco, VMware, Espressif)."""

    def run(self):
        self.window.show_input_panel(
            "Search Vendor Name (e.g. Cisco, Apple, VMware, Espressif):",
            "",
            self._on_query,
            None,
            None,
        )

    def _on_query(self, query):
        matches = DB.search_vendors(query, limit=250)
        if not matches:
            sublime.status_message(f"Manuf: No vendors matching '{query}'")
            return
        items = [[f"{p}  —  {full}", f"Short: {short} (Enter to copy OUI prefix)"] for p, short, full in matches]

        def _pick(idx):
            if idx >= 0:
                prefix = matches[idx][0]
                sublime.set_clipboard(prefix)
                sublime.status_message(f"Manuf: Copied '{prefix}' ({matches[idx][2]}) to clipboard")

        self.window.show_quick_panel(items, _pick)


class ManufUpdateDbCommand(sublime_plugin.WindowCommand):
    """Refresh bundled manuf.gz directly from Wireshark's automated OUI database."""

    def run(self):
        sublime.status_message("Manuf: Downloading latest Wireshark manuf database...")

        def _worker():
            try:
                count = DB.update_from_wireshark()
                sublime.set_timeout(
                    lambda: sublime.message_dialog(f"Manuf database updated ({count:,} MAC vendor prefixes loaded)."),
                    0,
                )
            except Exception as exc:
                sublime.set_timeout(
                    lambda: sublime.error_message(f"Manuf update failed: {exc}"),
                    0,
                )

        threading.Thread(target=_worker, daemon=True).start()
