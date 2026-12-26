# cyberchef-for-sublime

Two self-contained Sublime Text 4 plugins written in pure Python (standard library only, no third-party dependencies).

## Plugins

- **CyberChef (`CyberChef/`)** — All 506 CyberChef v11.7.0 operations (encoding, hashing, ciphers, public key, compression, networking, extractors, forensics, image/chart tools, and flow control) plus multi-step recipe baking (`CyberChef: Bake Recipe...`), runnable from `Ctrl+Shift+P` (`CyberChef: ...`).
- **Manuf (`Manuf/`)** — MAC address / OUI / MA-M / MA-S vendor resolver with inline annotation, Wireshark-format conversion, vendor popup, prefix search, and report tabs via `Ctrl+Shift+P` (`Manuf: ...`).

## Installation

**Windows:**
```powershell
.\install_to_sublime.ps1
```

**Manual (Windows / macOS / Linux):**  
Copy the `CyberChef` and `Manuf` folders into your Sublime Text 4 `Packages/` directory, then restart Sublime Text:
- Windows: `%APPDATA%\Sublime Text\Packages\`
- macOS: `~/Library/Application Support/Sublime Text/Packages/`
- Linux: `~/.config/sublime-text/Packages/`

## Offline Usage

Both plugins work completely offline with zero external dependencies—except when you explicitly run **`Manuf: Update MAC Vendor Database from Wireshark`** to download a newer `manuf` file (and CyberChef's inherently networked `HTTP request` / `DNS over HTTPS` operations).

- **Bundled `manuf.gz` updated:** `2026-12-26` (59,220 entries from [Wireshark](https://www.wireshark.org/download/automated/data/manuf)).

## License & Attribution

Copyright (c) 2026 Gal Hayner `<gal.hayner@gmail.com>` — Released under the [MIT License](LICENSE).

Operation names, categories, and argument metadata in `CyberChef/ops_meta.json` originate from [GCHQ CyberChef](https://github.com/gchq/CyberChef) (Apache-2.0). Vendor prefix data in `Manuf/manuf.gz` is sourced from Wireshark's automated `manuf` database.
