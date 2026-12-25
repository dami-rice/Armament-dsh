"""APF Dashboard: external observation layer + project management (trash, purge, rename)."""

import json as _json
from pathlib import Path as _Path

__all__ = ["__version__"]


def _read_package_version() -> str:
    root = _Path(__file__).resolve().parents[1]
    try:
        vf = root / "VERSION"
        if vf.is_file():
            val = vf.read_text(encoding="utf-8").strip()
            if val:
                return val
    except Exception:
        pass
    try:
        pkg = _json.loads((root / "package.json").read_text(encoding="utf-8"))
        val = str(pkg.get("version") or "").strip()
        if val:
            return val
    except Exception:
        pass
    return "0.0.0"


__version__ = _read_package_version()
