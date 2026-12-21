"""Línea de tiempo del incidente: junta lo que hizo el atacante (eventos de SentinelSOC) y lo que hizo el equipo (cadena)."""
from __future__ import annotations

from .correlate import iso, utc

NOTE_KINDS = {"hallazgo": "Hallazgo", "contencion": "Contención", "erradicacion": "Erradicación",
              "recuperacion": "Recuperación", "comunicacion": "Comunicación"}


def _attack(alerts: list[dict]) -> list[dict]:
    """Agrupa los eventos repetidos (40 contraseñas fallidas = 1 línea) y no repite un evento que está en dos alertas."""
    seen: set[str] = set()
    out: list[dict] = []
    for a in sorted(alerts, key=lambda x: (x["first_seen"], x["id"])):
        run: dict | None = None
        for ev in sorted(a.get("events") or [], key=lambda e: iso(e["ts"])):
            if ev["id"] in seen:
                continue
            seen.add(ev["id"])
            key = (ev.get("dataset"), ev.get("action"), ev.get("outcome"), ev.get("source_ip"))
            if run and run["_key"] == key:
                run["count"] += 1
                run["until"] = iso(ev["ts"])
                continue
            run = {"_key": key, "ts": iso(ev["ts"]), "until": iso(ev["ts"]), "kind": "ataque", "count": 1,
                   "who": ev.get("source_ip") or ev.get("user") or "desconocido",
                   "text": f"{a['title']}: {ev.get('action')} ({ev.get('outcome')})", "raw": str(ev.get("original") or "")[:400],
                   "ref": f"alerta {a['id']}"}
            out.append(run)
    for r in out:
        r.pop("_key")
    return out


def _team(entries: list[dict]) -> list[dict]:
    out = []
    for e in entries:
        d, base = e["detail"], {"ts": e["ts"], "until": e["ts"], "count": 1, "who": e["actor"], "raw": "", "ref": f"custodia #{e['seq']}"}
        match e["action"]:
            case "incidente_creado":
                out.append({**base, "kind": "equipo", "text": f"Se abrió el incidente {d.get('code', '')}"})
            case "alerta_recibida":
                out.append({**base, "kind": "deteccion", "text": f"SentinelSOC envió la alerta {d.get('sentinel_id')}: {d.get('title', '')}"})
            case "estado":
                text = f"Estado: {d.get('from')} → {d.get('to')}" + (f" ({d['comment']})" if d.get("comment") else "")
                out.append({**base, "kind": "equipo", "text": text})
            case "nota":
                out.append({**base, "ts": d["occurred_at"], "until": d["occurred_at"], "kind": d["kind"],
                            "text": d["text"], "ref": f"custodia #{e['seq']}, registrada {e['ts'][:16]}"})
            case "evidencia_recolectada" if d.get("source") not in ("sentinelsoc", "informe"):
                out.append({**base, "kind": "evidencia", "text": f"Se recolectó {d.get('name')} ({d.get('sha256', '')[:12]}…)"})
            case "evidencia_transferida":
                out.append({**base, "kind": "evidencia", "text": f"{d.get('name')}: custodia de {d.get('from')} a {d.get('to')}"})
            case "informe_generado":
                out.append({**base, "kind": "equipo", "text": f"Se generó el informe {d.get('kind')}"})
    return out


def build(alerts: list[dict], entries: list[dict]) -> list[dict]:
    return sorted(_attack(alerts) + _team(entries), key=lambda x: x["ts"])


def metrics(line: list[dict]) -> dict:
    """Tiempos clave en minutos. La contención es la hora que anotó el analista, no la hora en que lo escribió."""
    attack = [x["ts"] for x in line if x["kind"] == "ataque"]
    contain = [x["ts"] for x in line if x["kind"] == "contencion"]
    start = min(attack) if attack else None
    done = min(contain) if contain else None
    mins = round((utc(done) - utc(start)).total_seconds() / 60, 1) if start and done else None
    return {"attack_start": start, "attack_end": max(x["until"] for x in line if x["kind"] == "ataque") if attack else None,
            "contained_at": done, "minutes_to_contain": mins if mins is None or mins >= 0 else None}
