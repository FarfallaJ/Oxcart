"""Oxcart settings. Keys live in the shared .env and are read in place by each
underlying tool (Pathfinder / Station / Gray Fox); Oxcart only holds budgets."""
from __future__ import annotations
import os


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


# Shodan query budget for one investigation (counts host+search, conservative).
DEFAULT_SHODAN_BUDGET = _int("OXCART_SHODAN_BUDGET", 25)
# Max node enrichments Gray Fox's Station bridge performs during the hunt.
DEFAULT_ENRICH_BUDGET = _int("OXCART_ENRICH_BUDGET", 6)
# Max results per Gray Fox pivot.
DEFAULT_MAX_RESULTS = _int("OXCART_MAX_RESULTS", 100)
# Max C2 servers from a hash that are hunted (each is one Gray Fox hunt sharing
# the Shodan budget above).
DEFAULT_C2_SEEDS = _int("OXCART_C2_SEEDS", 3)
