from datetime import date
from itertools import permutations

import pytest

from incidenthub.correlate import choose, entities, iso, merge_entities, pair_metrics, utc
from incidenthub.festivos import add_business_days
from incidenthub.lab import CAMPAIGN, load_alerts
from incidenthub.report import _md, advice, html, markdown, sic_deadline
from incidenthub.timeline import build, metrics

ALERTS = {a["id"]: a for a in load_alerts()}


def simulate(order):
    """La misma lógica que usa la API, sin base de datos: agrupar y unir."""
    incs, groups = [], {}
    for aid in order:
        a = ALERTS[aid]
        found, merges = choose(a, incs)
        if not found:
            found = {"id": len(groups) + 1, "status": "nuevo", "entities": {}, "first": a["first_seen"], "last": a["last_seen"]}
            incs.append(found)
        for x in [*merges, {"entities": entities(a), "first": a["first_seen"], "last": a["last_seen"], "id": None}]:
            found["entities"] = merge_entities(found["entities"], x["entities"])
            found["first"], found["last"] = min(found["first"], x["first"]), max(found["last"], x["last"])
            groups = {k: found["id"] if v == x["id"] else v for k, v in groups.items()}
        incs = [i for i in incs if i not in merges]
        groups[aid] = found["id"]
    return groups


def test_grouping_does_not_depend_on_arrival_order():
    for order in permutations(ALERTS):
        m = pair_metrics(simulate(order), CAMPAIGN)
        assert (m["incidents"], m["fp"], m["fn"]) == (2, 0, 0), order


def test_window_and_closed_incidents_do_not_match():
    a = ALERTS[1]
    inc = {"id": 1, "status": "nuevo", "entities": entities(a), "first": a["first_seen"], "last": a["last_seen"]}
    assert choose(a, [inc])[0] is inc
    assert choose(a, [{**inc, "status": "cerrado"}])[0] is None
    assert choose(a, [{**inc, "first": "2026-12-10T00:00:00+00:00", "last": "2026-12-10T01:00:00+00:00"}])[0] is None
    assert choose(a, [{**inc, "entities": {"ip": ["192.0.2.1"], "usuario": [], "equipo": []}}])[0] is None


def test_an_incident_in_progress_is_never_absorbed():
    a = ALERTS[1]
    base = {"entities": entities(a), "first": a["first_seen"], "last": a["last_seen"]}
    new, busy, busy2 = {"id": 1, "status": "nuevo", **base}, {"id": 2, "status": "en_analisis", **base}, {"id": 3, "status": "contenido", **base}
    assert choose(a, [new, busy, busy2]) == (busy, [new])


def test_dates_need_timezone():
    with pytest.raises(ValueError):
        utc("2026-12-18T11:00:00")
    assert iso("2026-12-18T06:00:00-05:00") == iso("2026-12-18T11:00:00Z")


def test_timeline_groups_repeats_and_never_duplicates_events():
    line = build(list(ALERTS.values()), [])
    unique = {e["id"] for a in ALERTS.values() for e in a["events"]}
    assert sum(x["count"] for x in line) == len(unique)
    assert len(line) < len(unique) and [x["ts"] for x in line] == sorted(x["ts"] for x in line)
    assert metrics(line)["minutes_to_contain"] is None


def test_sic_deadline_skips_weekends_and_holidays():
    # 21-dic-2026 (lunes) + 15 hábiles, sin Navidad, Año Nuevo ni Reyes (11-ene-2027)
    assert sic_deadline("2026-12-21T20:00:00+00:00") == "2027-01-14"
    assert sic_deadline("2026-12-22T03:00:00+00:00") == "2027-01-14"   # en Colombia todavía es 21
    assert add_business_days(date(2026, 12, 24), 1) == date(2026, 12, 28)


def evil_report():
    evil = '<script>alert(1)</script> | [clic](http://malo.test) `x`\n# Título falso'
    a = {**ALERTS[6], "events": [{**ALERTS[6]["events"][0], "original": evil}]}
    line = build([a], [])
    return {"kind": "final", "generated_at": "2026-12-21T00:00:00", "generated_by": "camila", "sic_deadline": None, "advice": [evil],
            "incident": {"code": "INC-1", "title": evil, "severity": "alta", "status": "cerrado", "owner": None, "created_at": "", "closed_at": None,
                         "entities": {"ip": [evil]}, "root_cause": evil, "personal_data": False, "techniques": []},
            "metrics": metrics(line), "timeline": line, "evidence": [], "custody": [],
            "verify": {"ok": True, "entries": 1, "evidence": 0, "anchors": 0, "head": "0" * 64, "problems": []}}


def test_report_escapes_attacker_controlled_text():
    d = evil_report()
    h, m = html(d), markdown(d)
    assert "<script>" not in h and "&lt;script&gt;" in h
    assert "<script>" not in m and "[clic](" not in m and "\n# Título falso" not in m
    assert _md("a|b\r\n\u202ec") == "a\\|b  c".replace("  ", " ")


def test_report_warns_when_custody_is_broken():
    d = evil_report()
    d["verify"].update(ok=False, problems=[{"where": "evidencia 1", "meaning": "cambió"}])
    assert "ATENCIÓN" in html(d) and "ATENCIÓN" in markdown(d)


def test_advice_has_no_duplicates():
    assert len(advice([{"id": "T1190"}, {"id": "T1190"}, {"id": "T1110.001"}, {"id": "T9999"}])) == 2
