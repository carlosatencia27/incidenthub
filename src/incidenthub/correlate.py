"""Une las alertas de SentinelSOC en incidentes: misma IP, usuario o equipo dentro de una ventana de tiempo.

El resultado no depende del orden en que lleguen las alertas: si una alerta conecta dos incidentes que nadie ha tocado,
se unen en uno solo.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

WINDOW = timedelta(hours=24)
SEVERITY = {"critical": "critica", "high": "alta", "medium": "media", "low": "baja", "informational": "baja"}
ORDER = ["baja", "media", "alta", "critica"]
CLOSED = {"cerrado", "descartado", "unido"}
KINDS = {"source.ip": "ip", "user.name": "usuario", "host.name": "equipo"}


def utc(value: str) -> datetime:
    d = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if d.tzinfo is None:
        raise ValueError("la fecha debe llevar zona horaria")
    return d.astimezone(timezone.utc)


def iso(value: str | datetime) -> str:
    """Todas las fechas se guardan igual (UTC, con microsegundos) para poder ordenarlas como texto."""
    return (utc(value) if isinstance(value, str) else value.astimezone(timezone.utc)).isoformat(timespec="microseconds")


def entities(alert: dict) -> dict[str, list[str]]:
    raw = alert.get("entities") or {}
    return {short: sorted({re.sub(r"[\x00-\x1f\x7f]+", " ", str(x))[:200] for x in raw.get(long) or []}) for long, short in KINDS.items()}


def merge_entities(a: dict, b: dict) -> dict[str, list[str]]:
    return {k: sorted(set(a.get(k) or []) | set(b.get(k) or [])) for k in KINDS.values()}


def worst(*levels: str) -> str:
    return max(levels, key=ORDER.index)


def related(alert: dict, inc: dict) -> bool:
    """inc: {entities, first, last} con fechas ISO en UTC."""
    mine = entities(alert)
    if not any(set(mine[k]) & set((inc["entities"] or {}).get(k) or []) for k in mine):
        return False
    return (utc(alert["first_seen"]) - WINDOW <= utc(inc["last"])) and (utc(inc["first"]) - WINDOW <= utc(alert["last_seen"]))


def choose(alert: dict, incidents: list[dict]) -> tuple[dict | None, list[dict]]:
    """Devuelve (incidente al que pertenece, incidentes sin tocar que hay que unir a ese)."""
    found = [i for i in incidents if i["status"] not in CLOSED and related(alert, i)]
    found.sort(key=lambda i: (i["status"] == "nuevo", i["id"]))  # primero el que ya está trabajando alguien
    return (found[0], [i for i in found[1:] if i["status"] == "nuevo"]) if found else (None, [])


def pair_metrics(groups: dict[int, int], truth: dict[int, str]) -> dict:
    """Compara pares de alertas: ¿quedaron en el mismo incidente las que son de la misma campaña, y solo esas?"""
    ids = sorted(truth)
    tp = fp = fn = tn = 0
    for i, a in enumerate(ids):
        for b in ids[i + 1:]:
            same, should = groups.get(a) == groups.get(b), truth[a] == truth[b]
            tp += same and should
            fp += same and not should
            fn += should and not same
            tn += not same and not should
    return {"alerts": len(ids), "incidents": len(set(groups.values())), "tp": tp, "fp": fp, "fn": fn, "tn": tn}
