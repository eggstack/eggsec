#!/usr/bin/env python3
"""Export packaged Halloy themes as web/Tauri-ready CSS token JSON.

Reads ``themes/*.toml`` (same source as ``scripts/package_themes.py``) and
writes ``web-ui/src/theme/packaged-themes.json``. Conversion mirrors
``crates/eggsec-tui/src/theme/loader.rs`` ``halloy_to_theme`` mapping.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

try:
    import tomllib
except ImportError:  # pragma: no cover
    import tomli as tomllib  # type: ignore

ROOT = Path(__file__).resolve().parents[1]
THEMES_DIR = ROOT / "themes"
OUT = ROOT / "web-ui/src/theme/packaged-themes.json"

NAMED = {
    "black": "#000000",
    "red": "#ff0000",
    "green": "#00ff00",
    "yellow": "#ffff00",
    "blue": "#0000ff",
    "magenta": "#ff00ff",
    "purple": "#ff00ff",
    "cyan": "#00ffff",
    "white": "#ffffff",
    "gray": "#808080",
    "grey": "#808080",
    "darkgray": "#404040",
    "darkgrey": "#404040",
    "darkred": "#800000",
    "lightred": "#ff6666",
    "darkgreen": "#006400",
    "lightgreen": "#90ee90",
    "darkblue": "#000080",
    "lightblue": "#add8e6",
    "lightyellow": "#ffffe0",
    "orange": "#ffa500",
    "darkorange": "#ff8c00",
    "lightgray": "#c0c0c0",
    "lightgrey": "#c0c0c0",
    "silver": "#c0c0c0",
    "darkcyan": "#008080",
    "lightcyan": "#e0ffff",
}

DARK_DEFAULTS = {
    "primary": "#00ffff",
    "secondary": "#0000ff",
    "accent": "#ffff00",
    "background": "#000000",
    "surface": "#404040",
    "border": "#404040",
    "border_focused": "#ffff00",
    "text": "#ffffff",
    "text_dim": "#404040",
    "text_bright": "#ffffff",
    "success": "#00ff00",
    "warning": "#ffff00",
    "error": "#ff0000",
    "info": "#00ffff",
    "highlight": "#ff00ff",
    "danger": "#ff0000",
    "muted": "#404040",
}

LIGHT_DEFAULTS = {
    "primary": "#0000ff",
    "secondary": "#00ffff",
    "accent": "#ff00ff",
    "background": "#ffffff",
    "surface": "#90ee90",
    "border": "#add8e6",
    "border_focused": "#0000ff",
    "text": "#000000",
    "text_dim": "#808080",
    "text_bright": "#000000",
    "success": "#008000",
    "warning": "#ffff00",
    "error": "#ff0000",
    "info": "#0000ff",
    "highlight": "#ff00ff",
    "danger": "#ff0000",
    "muted": "#808080",
}


def canonical_theme_id(name: str) -> str:
    trimmed = name.strip().removesuffix(".toml")
    canonical: list[str] = []
    last_sep = False
    for ch in trimmed:
        if ch in " _-":
            if canonical and not last_sep:
                canonical.append("-")
                last_sep = True
            continue
        canonical.append(ch.lower())
        last_sep = False
    return "".join(canonical).strip("-")


def display_theme_name(theme_id: str) -> str:
    parts = re.split(r"[-_ ]+", theme_id.strip())
    return " ".join(p[:1].upper() + p[1:] if p else "" for p in parts if p)


def parse_color(s: str | None) -> str | None:
    if not s:
        return None
    raw = s.strip()
    if raw.startswith("#"):
        hex_part = raw[1:]
        if not all(c in "0123456789abcdefABCDEF" for c in hex_part):
            return None
        if len(hex_part) == 3:
            hex_part = "".join(c * 2 for c in hex_part)
        if len(hex_part) == 6:
            return f"#{hex_part.lower()}"
        if len(hex_part) == 8:
            return f"#{hex_part.lower()}"
        return None
    return NAMED.get(raw.lower())


def luminance(color: str) -> float:
    if color.startswith("#"):
        hex_part = color[1:]
        if len(hex_part) == 3:
            hex_part = "".join(c * 2 for c in hex_part)
        if len(hex_part) >= 6:
            r = int(hex_part[0:2], 16) / 255.0
            g = int(hex_part[2:4], 16) / 255.0
            b = int(hex_part[4:6], 16) / 255.0
            return 0.2126 * r + 0.7152 * g + 0.0722 * b
    named = NAMED.get(color.lower())
    if named:
        return luminance(named)
    return 0.5


def pick(opt: str | None, default: str) -> str:
    return parse_color(opt) or default


def halloy_to_tokens(data: dict, file_stem: str) -> dict | None:
    general = data.get("general") or {}
    text = data.get("text") or {}
    buffer = data.get("buffer") or {}
    buttons = data.get("buttons") or {}
    primary_btn = (buttons.get("primary") or {}) if isinstance(buttons, dict) else {}
    secondary_btn = (buttons.get("secondary") or {}) if isinstance(buttons, dict) else {}

    bg_hex = general.get("background") or buffer.get("background")
    has_any = bool(
        bg_hex
        or text
        or buffer
        or buttons
        or general.get("border")
        or general.get("horizontal_rule")
        or general.get("unread_indicator")
    )
    if not has_any:
        return None

    defaults = DARK_DEFAULTS
    mode = "dark"
    if bg_hex:
        lum = luminance(str(bg_hex))
        defaults = DARK_DEFAULTS if lum < 0.5 else LIGHT_DEFAULTS
        mode = "dark" if lum < 0.5 else "light"

    tokens = {
        "primary": pick(text.get("primary"), defaults["primary"]),
        "secondary": pick(text.get("secondary"), defaults["secondary"]),
        "accent": pick(buffer.get("highlight") or text.get("tertiary"), defaults["accent"]),
        "background": pick(bg_hex, defaults["background"]),
        "surface": pick(buffer.get("background"), defaults["surface"]),
        "border": pick(general.get("border") or buffer.get("border"), defaults["border"]),
        "border_focused": pick(buffer.get("border_selected"), defaults["border_focused"]),
        "text": pick(text.get("primary"), defaults["text"]),
        "text_dim": pick(text.get("secondary"), defaults["text_dim"]),
        "text_bright": pick(text.get("primary"), defaults["text_bright"]),
        "success": pick(text.get("success"), defaults["success"]),
        "warning": pick(general.get("unread_indicator"), defaults["warning"]),
        "error": pick(text.get("error"), defaults["error"]),
        "info": pick(text.get("tertiary"), defaults["info"]),
        "highlight": pick(buffer.get("highlight"), defaults["highlight"]),
        "danger": pick(text.get("error"), defaults["danger"]),
        "muted": pick(text.get("secondary"), defaults["muted"]),
        "nav_active_bg": pick(buffer.get("border_selected"), defaults["border_focused"]),
        "nav_hover_bg": pick(buffer.get("highlight"), defaults["accent"]),
        "button_primary": pick(primary_btn.get("background"), defaults["primary"]),
        "button_secondary": pick(secondary_btn.get("background"), defaults["surface"]),
        "code": pick(buffer.get("code"), defaults["text_dim"]),
        "link": pick(buffer.get("url"), defaults["info"]),
    }

    theme_id = canonical_theme_id(file_stem)
    css_vars = {
        "color-scheme": mode,
        "--bg": tokens["background"],
        "--panel": tokens["surface"],
        "--border": tokens["border"],
        "--border-focus": tokens["border_focused"],
        "--text": tokens["text"],
        "--muted": tokens["muted"],
        "--accent": tokens["accent"],
        "--primary": tokens["primary"],
        "--danger": tokens["danger"],
        "--ok": tokens["success"],
        "--warning": tokens["warning"],
        "--highlight": tokens["highlight"],
        "--nav-active-bg": tokens["nav_active_bg"],
        "--nav-hover-bg": tokens["nav_hover_bg"],
        "--button-primary": tokens["button_primary"],
        "--code": tokens["code"],
        "--link": tokens["link"],
    }

    return {
        "id": theme_id,
        "displayName": display_theme_name(theme_id),
        "mode": mode,
        "sourceFile": f"{file_stem}.toml",
        "tokens": tokens,
        "cssVars": css_vars,
    }


def collect_themes() -> list[dict]:
    themes: list[dict] = []
    for entry in sorted(THEMES_DIR.iterdir()):
        if not entry.is_file() or entry.name.startswith("._") or not entry.name.endswith(".toml"):
            continue
        data = tomllib.loads(entry.read_text(encoding="utf-8"))
        stem = entry.stem
        converted = halloy_to_tokens(data, stem)
        if converted is None:
            raise SystemExit(f"Theme has no colors: {entry.name}")
        themes.append(converted)
    return themes


def main() -> None:
    themes = collect_themes()
    payload = {
        "version": 1,
        "themeCount": len(themes),
        "defaultThemeId": "cyber-red",
        "themes": sorted(themes, key=lambda t: t["id"]),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(themes)} themes to {OUT}")


if __name__ == "__main__":
    main()