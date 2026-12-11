"""Suite-wide guard: a hash target never reaches Station's real hash-to-C2
lookups in tests (they would call abuse.ch / Triage when keys are present)."""
import pytest


@pytest.fixture(autouse=True)
def _no_real_hash_c2(monkeypatch):
    from oxcart import bridges
    monkeypatch.setattr(bridges, "station_hash_to_c2",
                        lambda h: {"hash": h, "c2": [], "conflicts": [],
                                   "notes": ["fake: no C2"]})
    yield
