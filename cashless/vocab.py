"""Controlled vocabulary for hospital-declared condition and procedure (ruling R24).

One source for intake (which stores anything outside it as "other") and the desk's new-request
form (which offers it as <select> options plus "Other"). Read from config.VOCAB_PATH
(seed/policies.json). A missing or unreadable file gives empty lists: every declared value then
becomes "other" (fail-closed).
"""
import functools
import json

OTHER = "other"


@functools.lru_cache(maxsize=4)
def _load(path: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    try:
        with open(path) as fh:
            pols = json.load(fh)
    except (OSError, ValueError):
        return (), ()
    conds, procs = set(), set()
    for p in pols.values() if isinstance(pols, dict) else []:
        conds.update(p.get("conditions") or [])
        conds.update(p.get("exclusions") or [])
        conds.update((p.get("waiting_periods") or {}).keys())
        procs.update(p.get("procedures") or [])
        procs.update((p.get("procedure_caps") or {}).keys())
    fold = lambda names: tuple(sorted({n.casefold() for n in names if isinstance(n, str)}))  # noqa: E731
    return fold(conds), fold(procs)


def lists(path: str) -> dict[str, list[str]]:
    """{"conditions": [...], "procedures": [...]}, casefolded and sorted."""
    conds, procs = _load(path)
    return {"conditions": list(conds), "procedures": list(procs)}


def names(path: str) -> frozenset:
    """Every condition and procedure name (what intake accepts as a declared value)."""
    conds, procs = _load(path)
    return frozenset(conds) | frozenset(procs)
