"""Inventory helpers (thin wrapper over config.load_inventory)."""
from __future__ import annotations

from .config import load_inventory
from .models import Asset


def load_assets(path: str) -> list[Asset]:
    return load_inventory(path)
