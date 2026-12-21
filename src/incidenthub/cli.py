"""incidenthub: laboratorio, métricas y envío de alertas desde SentinelSOC."""
from __future__ import annotations

import argparse
import json
import os
import sys

from .secrets_io import pairs, secret


def show(m: dict) -> None:
    c = m["correlation"]
    print(f"\nAlteraciones: TP {m['tp']}  FN {m['fn']}  (motivo exacto {m['exact']}/{len(m['tampers'])})")
    print(f"Pasos legítimos: TN {m['tn']}  FP {m['fp']}")
    print(f"Correlación (pares de alertas): TP {c['tp']}  FP {c['fp']}  FN {c['fn']}  TN {c['tn']}")
    print(f"Controles: {sum(g['ok'] for g in m['guards'])}/{len(m['guards'])}")
    for g in m["guards"]:
        if not g["ok"]:
            print(f"  ✘ {g['rule']}: esperaba {g['expected']} y dio {g['got']}")
    for f in m["clean_failures"]:
        print(f"  ✘ falso positivo en «{f['step']}»: {', '.join(f['codes'])}")
    print("Límite conocido: cortar lo que va después de la última ancla " +
          ("NO se detecta (documentado)." if m["known_limit_undetected"] else "sí se detectó."))


def cmd_metrics(a) -> int:
    from .lab import in_memory, passed
    m = in_memory(say=(lambda _: None) if a.json else print)
    print(json.dumps(m, ensure_ascii=False, indent=2)) if a.json else show(m)
    return 0 if passed(m) else 1


def cmd_lab(a) -> int:
    import httpx

    from .db import make_session_factory
    from .lab import Insider, Lab, passed

    tokens = {"ingest": secret("INCIDENTHUB_INGEST_TOKEN"), **{n: t for t, n in pairs(secret("INCIDENTHUB_ANALYSTS")).items()}}
    insider = Insider(make_session_factory(), os.environ["INCIDENTHUB_EVIDENCE_DIR"], os.environ["INCIDENTHUB_ANCHORS"])
    with httpx.Client(base_url=os.environ.get("LAB_API", "http://api:8000"), timeout=60) as c:
        if c.get("/api/incidents").json():
            print("El laboratorio ya corrió. Para repetirlo desde cero: docker compose down -v")
            return 2
        m = Lab(c, tokens, insider, secret("INCIDENTHUB_CUSTODY_KEY").encode()).run()
        c.post("/api/runs", json={"label": "laboratorio (Postgres y volúmenes reales)", "report": m},
               headers={"Authorization": f"Bearer {tokens['ingest']}"}).raise_for_status()
    show(m)
    ok = passed(m)
    print("\nTodo dio lo esperado." if ok else "\nALGO NO DIO LO ESPERADO.")
    return 0 if ok else 1


def cmd_pull(a) -> int:
    """Trae las alertas de un SentinelSOC en marcha y las envía a IncidentHub."""
    import httpx

    levels = set(a.levels.split(","))
    sent = 0
    with httpx.Client(timeout=30) as c:
        r = c.get(f"{a.sentinelsoc.rstrip('/')}/api/alerts")
        r.raise_for_status()
        for row in sorted(r.json(), key=lambda x: x["id"]):
            if row["level"] not in levels:
                continue
            d = c.get(f"{a.sentinelsoc.rstrip('/')}/api/alerts/{row['id']}")
            d.raise_for_status()
            p = c.post(f"{a.hub.rstrip('/')}/api/ingest/sentinelsoc", json=d.json(),
                       headers={"Authorization": f"Bearer {secret('INCIDENTHUB_INGEST_TOKEN')}"})
            p.raise_for_status()
            sent += p.json()["new"]
            print(f"  alerta {row['id']} ({row['level']}) → incidente {p.json()['incident']}{'' if p.json()['new'] else ' (ya estaba)'}")
    print(f"{sent} alertas nuevas")
    return 0


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(prog="incidenthub", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("metrics", help="corre todo el laboratorio en memoria (sin Docker) y muestra las métricas")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_metrics)
    s = sub.add_parser("lab", help="laboratorio contra la API, Postgres y los volúmenes (Docker Compose)")
    s.set_defaults(fn=cmd_lab)
    s = sub.add_parser("pull-sentinelsoc", help="trae alertas de un SentinelSOC en marcha")
    s.add_argument("--sentinelsoc", default="http://127.0.0.1:8083")
    s.add_argument("--hub", default="http://127.0.0.1:8088")
    s.add_argument("--levels", default="critical,high,medium")
    s.set_defaults(fn=cmd_pull)
    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    raise SystemExit(main())
