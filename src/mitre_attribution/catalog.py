"""Load active Enterprise ATT&CK techniques using MITRE's STIX 2.0 API."""

import os
import re
import time
import warnings
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

import requests
from mitreattack.stix20 import MitreAttackData

ENTERPRISE_URL = (
    "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
)
MAX_AGE_SECONDS = 24 * 60 * 60


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    description: str
    parent_id: str | None = None


class CatalogError(RuntimeError):
    """No usable ATT&CK catalog was available."""


def _plain_text(text: str) -> str:
    # Keep the human-readable labels of ATT&CK links for keyword search.
    text = re.sub(r"\[([^\]]+)\]\(https?://[^)]+\)", r"\1", text)
    text = re.sub(r"\(Citation:[^)]*\)|</?code>", "", text)
    return " ".join(text.split())


def _read(path: Path) -> dict[str, Technique]:
    try:
        data = MitreAttackData(str(path))
        active = data.get_techniques(include_subtechniques=True, remove_revoked_deprecated=True)
    except Exception as exc:
        # MITRE and its STIX parser raise several different errors for malformed input.
        raise CatalogError(f"Cannot load ATT&CK data from {path}: {exc}") from exc

    catalog = {}
    for item in active:
        tid = data.get_attack_id(item.id)
        if not tid or not re.fullmatch(r"T[0-9]{4}(?:\.[0-9]{3})?", tid):
            continue
        # A sub-technique ID always includes its parent's ID before the dot.
        parent = tid.partition(".")[0] if "." in tid else None
        catalog[tid] = Technique(tid, item.name, _plain_text(item.get("description", "")), parent)
    if not catalog:
        raise CatalogError(f"No active ATT&CK techniques in {path}")
    return catalog


def _download(cache: Path) -> dict[str, Technique]:
    cache.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=cache.parent) as directory:
        bundle = Path(directory) / cache.name
        with requests.get(ENTERPRISE_URL, stream=True, timeout=(10, 60)) as response:
            response.raise_for_status()
            with bundle.open("wb") as output:
                output.writelines(response.iter_content(chunk_size=1024 * 1024))
        catalog = _read(bundle)
        bundle.replace(cache)
        return catalog


def load_catalog(
    path: Path | None = None, *, refresh: bool = False, offline: bool = False
) -> dict[str, Technique]:
    """Read a pinned local file or refresh the user cache at most once a day."""
    if refresh and (offline or path is not None):
        raise CatalogError("Cannot refresh ATT&CK offline or with an explicit catalog path")
    if path is not None:
        return _read(path)

    base = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache")
    cache = base / "mitre-attribution" / "enterprise-attack.json"
    if offline:
        return _read(cache)
    if not refresh and cache.is_file() and time.time() - cache.stat().st_mtime < MAX_AGE_SECONDS:
        try:
            return _read(cache)
        except CatalogError:
            pass  # Repair a damaged cache immediately.

    try:
        return _download(cache)
    except (OSError, CatalogError) as exc:
        if refresh or not cache.is_file():
            raise CatalogError(f"Could not refresh Enterprise ATT&CK: {exc}") from exc
        warnings.warn(f"Could not refresh Enterprise ATT&CK, using {cache}: {exc}", stacklevel=2)
        return _read(cache)
