"""Self-contained Sublime Text plugin exposing all 506 CyberChef operations via Ctrl+Shift+P."""
import re

import sublime
import sublime_plugin

from .ops import META, default_args, load_all_ops, normalize_args, run_op, run_recipe

# Operations whose primary key/pattern/query is blank by default and should prompt interactively
PROMPT_WHEN_DEFAULT_OPS = {
    "AES Encrypt", "AES Decrypt", "AES Key Wrap", "AES Key Unwrap",
    "Blowfish Encrypt", "Blowfish Decrypt", "DES Encrypt", "DES Decrypt",
    "Triple DES Encrypt", "Triple DES Decrypt", "Fernet Encrypt", "Fernet Decrypt",
    "RC2 Encrypt", "RC2 Decrypt", "RC4", "RC4 Drop", "RC6 Encrypt", "RC6 Decrypt",
    "ChaCha", "Salsa20", "XSalsa20", "Rabbit", "SM4 Encrypt", "SM4 Decrypt",
    "Ascon Encrypt", "Ascon Decrypt", "PRESENT Encrypt", "PRESENT Decrypt",
    "Twofish Encrypt", "Twofish Decrypt", "GOST Encrypt", "GOST Decrypt",
    "GOST Key Wrap", "GOST Key Unwrap", "GOST Sign", "GOST Verify",
    "LS47 Encrypt", "LS47 Decrypt",
    "TEA Encrypt", "TEA Decrypt", "XTEA Encrypt", "XTEA Decrypt",
    "XXTEA Encrypt", "XXTEA Decrypt", "CipherSaber2 Encrypt", "CipherSaber2 Decrypt",
    "RSA Encrypt", "RSA Decrypt", "RSA Sign", "RSA Verify",
    "ECDSA Sign", "ECDSA Verify", "SM2 Encrypt", "SM2 Decrypt",
    "PGP Encrypt", "PGP Decrypt", "PGP Sign", "PGP Verify",
    "PGP Encrypt and Sign", "PGP Decrypt and Verify",
    "XOR", "Vigenère Encode", "Vigenère Decode", "Substitute",
    "HMAC", "CMAC", "Derive PBKDF2 key", "Derive EVP key", "Derive HKDF key",
    "JWT Sign", "JWT Verify", "Flask Session Sign", "Flask Session Verify",
    "Find / Replace", "Regular expression", "XPath expression", "JPath expression",
    "Jsonata Query", "Jq", "CSS selector", "YARA Rules",
    "HTTP request", "DNS over HTTPS",
}


def _target_regions(view):
    non_empty = [r for r in view.sel() if not r.empty()]
    if non_empty:
        return non_empty
    return [sublime.Region(0, view.size())]


def _strip_html(s):
    return re.sub(r"<[^>]+>", "", s or "").strip()


def _option_choices(arg_spec):
    val = arg_spec.get("value")
    if not isinstance(val, list):
        return []
    choices = []
    for item in val:
        if isinstance(item, dict):
            label = str(item.get("name", item.get("value", "")))
            actual = item.get("value", item.get("name", ""))
            choices.append((label, actual))
        else:
            s = str(item)
            if s.startswith("[") and s.endswith("]"):
                continue  # category header inside CyberChef dropdown
            choices.append((s, s))
    return choices


def _prompt_args_interactively(window, op_name, on_complete):
    spec_args = META.get(op_name, {}).get("args", [])
    defaults = default_args(op_name)
    collected = list(defaults)

    # Build list of editable arg indices (skip purely decorative labels)
    indices = [i for i, a in enumerate(spec_args) if a.get("type") != "label"]
    if not indices:
        on_complete(collected)
        return

    def _ask_step(pos):
        if pos >= len(indices):
            on_complete(collected)
            return
        idx = indices[pos]
        arg_spec = spec_args[idx]
        atype = arg_spec.get("type", "string")
        aname = arg_spec.get("name") or f"Arg {idx + 1}"
        cur_default = collected[idx]

        if atype == "boolean":
            items = [
                [f"{aname}: True", "Boolean" + (" (default)" if cur_default else "")],
                [f"{aname}: False", "Boolean" + (" (default)" if not cur_default else "")],
            ]
            pre_idx = 0 if cur_default else 1

            def _on_bool(pick):
                if pick < 0:
                    return
                collected[idx] = (pick == 0)
                _ask_step(pos + 1)

            window.show_quick_panel(items, _on_bool, selected_index=pre_idx)
            return

        if atype in ("option", "argSelector", "editableOption", "editableOptionShort", "populateOption", "populateMultiOption"):
            choices = _option_choices(arg_spec)
            if choices:
                items = [[lbl, f"{op_name} — {aname}"] for lbl, _ in choices]
                pre_idx = 0
                for ci, (_, actual) in enumerate(choices):
                    if actual == cur_default:
                        pre_idx = ci
                        break
                if atype in ("editableOption", "editableOptionShort"):
                    items.append(["[Enter Custom Value...]", f"Custom value for {aname}"])

                def _on_opt(pick):
                    if pick < 0:
                        return
                    if pick == len(choices):
                        window.show_input_panel(
                            f"{op_name} — {aname}:",
                            str(cur_default),
                            lambda txt: _set_and_next(idx, txt, pos),
                            None,
                            None,
                        )
                    else:
                        collected[idx] = choices[pick][1]
                        _ask_step(pos + 1)

                window.show_quick_panel(items, _on_opt, selected_index=pre_idx)
                return

        if atype == "toggleString":
            toggles = arg_spec.get("toggleValues") or ["UTF8"]
            def_opt = cur_default.get("option", toggles[0]) if isinstance(cur_default, dict) else toggles[0]
            def_str = cur_default.get("string", "") if isinstance(cur_default, dict) else str(cur_default)
            hint = f"{op_name} — {aname} (prefix hex:/utf8:/base64:/latin1:, default {def_opt}):"

            def _on_toggle(txt):
                m = re.match(r"^(hex|utf8|utf-8|latin1|base64|binary|decimal):(.*)$", txt, re.I | re.S)
                if m:
                    collected[idx] = {"option": m.group(1).upper().replace("-", ""), "string": m.group(2)}
                else:
                    collected[idx] = {"option": def_opt, "string": txt}
                _ask_step(pos + 1)

            window.show_input_panel(hint, def_str, _on_toggle, None, None)
            return

        if atype == "number":
            def _on_num(txt):
                txt = txt.strip()
                try:
                    collected[idx] = int(txt) if re.fullmatch(r"-?\d+", txt) else float(txt)
                except ValueError:
                    collected[idx] = cur_default
                _ask_step(pos + 1)

            window.show_input_panel(f"{op_name} — {aname}:", str(cur_default), _on_num, None, None)
            return

        window.show_input_panel(
            f"{op_name} — {aname}:",
            str(cur_default),
            lambda txt: _set_and_next(idx, txt, pos),
            None,
            None,
        )

    def _set_and_next(idx, val, pos):
        collected[idx] = val
        _ask_step(pos + 1)

    _ask_step(0)


def _apply_outputs(view, outputs, tab_title, status_msg, to_new_tab=False, show_png_op=None):
    first_out = outputs[0] if outputs else ""
    if to_new_tab:
        win = view.window() or sublime.active_window()
        out_view = win.new_file()
        out_view.set_name(tab_title)
        out_view.set_scratch(True)
        out_view.run_command("cyber_chef_apply_results", {"outputs": ["\n".join(outputs)], "full_buffer": True})
    else:
        view.run_command("cyber_chef_apply_results", {"outputs": outputs, "full_buffer": False})

    if show_png_op and isinstance(first_out, str) and first_out.startswith("data:image/png;base64,"):
        view.show_popup(
            f"<body style='padding:8px'><div><b>{show_png_op}</b></div>"
            f"<img src='{first_out}' style='max-width:360px;max-height:360px'></body>",
            max_width=420,
        )
    sublime.status_message(status_msg)


def _execute_on_view(view, op_name, args=None, to_new_tab=False):
    regions = _target_regions(view)
    try:
        outputs = [run_op(op_name, view.substr(reg), args) for reg in regions]
    except Exception as exc:
        sublime.error_message(f"CyberChef [{op_name}] Error:\n{exc}")
        return
    _apply_outputs(
        view,
        outputs,
        f"CyberChef: {op_name}",
        f"CyberChef: Applied '{op_name}'",
        to_new_tab=to_new_tab,
        show_png_op=op_name,
    )


class CyberChefApplyResultsCommand(sublime_plugin.TextCommand):
    """Internal TextCommand applying computed operation outputs in a single undoable edit."""

    def run(self, edit, outputs=None, full_buffer=False):
        if not outputs:
            return
        if full_buffer:
            self.view.replace(edit, sublime.Region(0, self.view.size()), outputs[0])
            return
        regions = _target_regions(self.view)
        for reg, out in reversed(list(zip(regions, outputs))):
            self.view.replace(edit, reg, out)


class CyberChefOpCommand(sublime_plugin.WindowCommand):
    """Run any of the 506 CyberChef operations directly from Ctrl+Shift+P."""

    def run(self, op=None, args=None, ask_args=False, to_new_tab=False):
        view = self.window.active_view()
        if not view:
            return
        load_all_ops()
        if not op or op not in META:
            self.window.run_command("cyber_chef_configure_op", {"to_new_tab": to_new_tab})
            return

        need_prompt = ask_args or (args is None and op in PROMPT_WHEN_DEFAULT_OPS)
        if need_prompt:
            _prompt_args_interactively(
                self.window,
                op,
                lambda custom_args: _execute_on_view(view, op, custom_args, to_new_tab=to_new_tab),
            )
        else:
            _execute_on_view(view, op, normalize_args(op, args), to_new_tab=to_new_tab)


class CyberChefConfigureOpCommand(sublime_plugin.WindowCommand):
    """Pick any of the 506 CyberChef operations and customize its arguments interactively."""

    def run(self, to_new_tab=False):
        view = self.window.active_view()
        if not view:
            return
        load_all_ops()
        op_names = sorted(META.keys())
        items = [
            [
                name,
                f"[{', '.join(META[name].get('categories', []))}] {_strip_html(META[name].get('description', ''))[:95]}",
            ]
            for name in op_names
        ]

        def _on_pick(idx):
            if idx < 0:
                return
            chosen = op_names[idx]
            _prompt_args_interactively(
                self.window,
                chosen,
                lambda custom_args: _execute_on_view(view, chosen, custom_args, to_new_tab=to_new_tab),
            )

        self.window.show_quick_panel(items, _on_pick)


class CyberChefBakeRecipeCommand(sublime_plugin.WindowCommand):
    """Chain multiple CyberChef operations via pipe syntax or JSON recipe."""

    def run(self, to_new_tab=False):
        view = self.window.active_view()
        if not view:
            return
        self.window.show_input_panel(
            "CyberChef Recipe (e.g. 'To Base64 | ROT13' or JSON [{\"op\":\"From Base64\"}]):",
            "",
            lambda recipe_str: self._bake(view, recipe_str, to_new_tab),
            None,
            None,
        )

    def _bake(self, view, recipe_str, to_new_tab):
        if not recipe_str.strip():
            return
        regions = _target_regions(view)
        try:
            outputs = [run_recipe(view.substr(reg), recipe_str) for reg in regions]
        except Exception as exc:
            sublime.error_message(f"CyberChef Recipe Error:\n{exc}")
            return
        _apply_outputs(view, outputs, "CyberChef: Recipe Output", "CyberChef: Recipe baked", to_new_tab=to_new_tab)
