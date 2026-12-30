"""Syncs and parses the official MITRE ATLAS YAML dataset from mitre-atlas/atlas-data."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any
import requests
import yaml

ATLAS_YAML_URL = "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/ATLAS-latest.yaml"
ATLAS_WEB_BASE = "https://atlas.mitre.org"
DEFAULT_CACHE_PATH = Path(".atlas_cache/ATLAS-latest.yaml")


def sync_atlas_data(cache_path: Path = DEFAULT_CACHE_PATH, timeout: int = 30) -> Path:
    """Download the latest authoritative MITRE ATLAS YAML file."""
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    resp = requests.get(ATLAS_YAML_URL, timeout=timeout)
    resp.raise_for_status()
    cache_path.write_text(resp.text, encoding="utf-8")
    return cache_path


def load_atlas_catalog(cache_path: Path = DEFAULT_CACHE_PATH) -> dict[str, dict[str, Any]]:
    """Load ATLAS techniques into a lookup dict keyed by Technique ID (e.g. AML.T0051)."""
    if not cache_path.exists():
        sync_atlas_data(cache_path)

    raw = yaml.safe_load(cache_path.read_text(encoding="utf-8"))
    techniques: dict[str, dict[str, Any]] = {}

    # Support both v6+ object lists and legacy matrix structures
    objects = raw.get("objects", []) if isinstance(raw, dict) else []
    if not objects and isinstance(raw, dict):
        for matrix in raw.get("matrices", []):
            objects.extend(matrix.get("techniques", []))

    for obj in objects:
        if not isinstance(obj, dict):
            continue
        obj_id = obj.get("id", "")
        obj_type = obj.get("object-type", "").lower()
        if obj_id.startswith("AML.T") or obj_type == "technique":
            techniques[obj_id] = {
                "id": obj_id,
                "name": obj.get("name", "Unknown Technique"),
                "description": (obj.get("description") or "").strip(),
                "url": f"{ATLAS_WEB_BASE}/techniques/{obj_id}",
            }

    return techniques


def export_catalog_summary(catalog: dict[str, dict[str, Any]], out_file: Path) -> None:
    """Save a clean JSON index of all MITRE ATLAS techniques and their web URLs."""
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(json.dumps(catalog, indent=2), encoding="utf-8")
