"""API de IncidentHub.

- POST /api/ingest/sentinelsoc   recibe la alerta tal como la entrega SentinelSOC (GET /api/alerts/{id}); token de ingesta.
- Incidentes, notas, evidencias, custodia, verificación e informes: las acciones exigen token de analista y quedan en la
  cadena de custodia con la identidad del token.

Secretos (variable o archivo NAME_FILE): INCIDENTHUB_INGEST_TOKEN, INCIDENTHUB_ANALYSTS, INCIDENTHUB_CUSTODY_KEY.
"""
from __future__ import annotations

import base64
import binascii
import hmac
import json
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Annotated
from urllib.parse import quote

from fastapi import Depends, FastAPI, Header, HTTPException, Response
from pydantic import AfterValidator, BaseModel, Field
from sqlalchemy import func, select, text

from . import report, timeline
from .correlate import CLOSED, ORDER, SEVERITY, choose, entities, iso, merge_entities, utc, worst
from .custody import Anchors, Store, canonical, new_entry, now_iso, verify
from .db import Alert, Custody, Evidence, Incident, LabRun, make_session_factory
from .secrets_io import bearer, pairs, secret

MAX_EVIDENCE = 3 * 1024 * 1024
SYSTEM = "sentinelsoc"
NEXT = {
    "nuevo": ["en_analisis", "descartado"], "en_analisis": ["contenido", "descartado"],
    "contenido": ["erradicado", "en_analisis"], "erradicado": ["recuperado", "en_analisis"],
    "recuperado": ["cerrado", "en_analisis"], "cerrado": ["en_analisis"], "descartado": ["en_analisis"], "unido": [],
}
NEEDS_COMMENT = {"descartado"}


def _no_nul(v: str) -> str:
    if "\x00" in v:
        raise ValueError("el texto no puede tener caracteres nulos")
    return v


Txt = Annotated[str, AfterValidator(_no_nul)]


def clean(value) -> str:
    """Texto que viene de un registro (lo controla el atacante): sin caracteres de control."""
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(value))


class IncidentIn(BaseModel):
    title: Txt = Field(min_length=5, max_length=300)
    severity: str = Field(pattern="^(baja|media|alta|critica)$")


class PatchIn(BaseModel):
    owner: Txt | None = None
    severity: str | None = Field(default=None, pattern="^(baja|media|alta|critica)$")
    root_cause: Txt | None = Field(default=None, max_length=4000)
    personal_data: bool | None = None


class StatusIn(BaseModel):
    to: str
    comment: Txt = Field(default="", max_length=800)


class NoteIn(BaseModel):
    kind: str
    text: Txt = Field(min_length=3, max_length=2000)
    occurred_at: str | None = None


class EvidenceIn(BaseModel):
    name: Txt = Field(min_length=1, max_length=200)
    source: Txt = Field(min_length=2, max_length=80)
    description: Txt = Field(default="", max_length=800)
    content_b64: str = Field(max_length=MAX_EVIDENCE * 4 // 3 + 8)


class TransferIn(BaseModel):
    to: str
    reason: Txt = Field(min_length=5, max_length=400)


class RunIn(BaseModel):
    label: str = Field(min_length=1, max_length=120)
    report: dict


def safe_name(name: str) -> str:
    """Solo el nombre del archivo: sin rutas, sin caracteres de control ni invisibles."""
    base = re.split(r"[\\/]", name)[-1]
    return re.sub(r"[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]", "", base).strip(" .")[:200] or "evidencia"


def create_app(database_url: str | None = None, evidence_dir: str | None = None, anchors_path: str | None = None):
    Session = make_session_factory(database_url)
    store = Store(evidence_dir or os.environ.get("INCIDENTHUB_EVIDENCE_DIR", "evidence"))
    anchors = Anchors(anchors_path or os.environ.get("INCIDENTHUB_ANCHORS", "anchors/anchors.jsonl"))
    key = secret("INCIDENTHUB_CUSTODY_KEY").encode()
    if len(key) < 32:
        raise RuntimeError("falta INCIDENTHUB_CUSTODY_KEY (mínimo 32 caracteres): sin ella no hay cadena de custodia")
    app = FastAPI(title="IncidentHub", docs_url=None, redoc_url=None)

    def db():
        with Session() as s:
            yield s

    def names() -> list[str]:
        return sorted(pairs(secret("INCIDENTHUB_ANALYSTS")).values())

    def ingest(authorization: str | None = Header(None)) -> None:
        expected = secret("INCIDENTHUB_INGEST_TOKEN")
        if not expected or not hmac.compare_digest(bearer(authorization).encode(), expected.encode()):
            raise HTTPException(401, "token inválido")

    def analyst(authorization: str | None = Header(None)) -> str:
        tok = bearer(authorization)
        for t, name in pairs(secret("INCIDENTHUB_ANALYSTS")).items():
            if tok and hmac.compare_digest(tok.encode(), t.encode()):
                return name
        raise HTTPException(401, "token de analista inválido")

    # --- cadena de custodia ---
    def lock(s) -> None:
        """Una sola escritura a la vez: dos entradas no pueden enlazarse a la misma anterior."""
        if s.get_bind().dialect.name == "postgresql":
            s.execute(text("SELECT pg_advisory_xact_lock(7315)"))

    def log(s, incident: int | None, action: str, actor: str, evidence: int | None = None, **detail) -> dict:
        lock(s)
        last = s.scalars(select(Custody).order_by(Custody.seq.desc()).limit(1)).first()
        e = new_entry(last.as_dict() if last else None, key, incident=incident, evidence=evidence, action=action,
                      actor=actor, detail=detail)
        s.add(Custody(**e))
        s.flush()
        return e

    def add_evidence(s, incident: int, name: str, data: bytes, source: str, who: str, description: str = "") -> Evidence:
        digest = store.put(data)
        ev = Evidence(incident_id=incident, name=name, description=description, source=source, sha256=digest,
                      size=len(data), collected_by=who, collected_at=now_iso(), custodian=who)
        s.add(ev)
        s.flush()
        log(s, incident, "evidencia_recolectada", who, ev.id, name=name, sha256=digest, size=len(data), source=source)
        return ev

    def add_anchor(s, who: str) -> dict:
        return anchors.add(log(s, None, "ancla", who))

    def check(s) -> dict:
        lock(s)  # sin escrituras a medias: la cadena, las filas y los archivos deben ser del mismo momento
        res = verify([c.as_dict() for c in s.scalars(select(Custody))], [e.as_dict() for e in s.scalars(select(Evidence))],
                     store.read, key, anchors.load(), [i.as_dict() for i in s.scalars(select(Incident))])
        return res.as_dict()

    # --- incidentes ---
    def get(s, iid: int, writable: bool = False) -> Incident:
        if writable:
            lock(s)
        i = s.get(Incident, iid)
        if not i:
            raise HTTPException(404, "no existe")
        if writable and i.status in CLOSED:
            raise HTTPException(409, f"el incidente está {i.status}; hay que reabrirlo para cambiarlo")
        return i

    def group(s, i: Incident) -> list[int]:
        return [i.id, *s.scalars(select(Incident.id).where(Incident.merged_into == i.id))]

    def open_incident(s, who: str, **kw) -> Incident:
        lock(s)
        ts = now_iso()
        i = Incident(code="", status="nuevo", owner=None, created_at=ts, closed_at=None, merged_into=None,
                     personal_data=False, root_cause="", **kw)
        s.add(i)
        s.flush()
        i.code = f"INC-{ts[:4]}-{i.id:04d}"
        log(s, i.id, "incidente_creado", who, code=i.code, title=i.title, severity=i.severity)
        return i

    def merge(s, target: Incident, other: Incident) -> None:
        for child in s.scalars(select(Incident).where(Incident.merged_into == other.id)):
            child.merged_into = target.id
        log(s, other.id, "estado", SYSTEM, **{"from": other.status, "to": "unido", "comment": f"es el mismo ataque que {target.code}"})
        other.status, other.merged_into = "unido", target.id
        absorb(target, other.severity, other.entities, other.techniques, other.first_seen, other.last_seen)

    def absorb(i: Incident, severity: str, ents: dict, techs: list[dict], first: str, last: str) -> None:
        i.severity = worst(i.severity, severity)
        i.entities = merge_entities(i.entities, ents)
        known = {t["id"] for t in i.techniques}
        i.techniques = i.techniques + [t for t in techs if t["id"] not in known]
        i.first_seen, i.last_seen = min(i.first_seen, first), max(i.last_seen, last)

    def summary_of(i: Incident) -> dict:
        d = i.as_dict()
        d["next"] = NEXT[i.status]
        d["sic_deadline"] = report.sic_deadline(i.created_at) if i.personal_data else None
        return d

    def detail(s, i: Incident) -> dict:
        ids = group(s, i)
        alerts = list(s.scalars(select(Alert).where(Alert.incident_id.in_(ids)).order_by(Alert.first_seen, Alert.id)))
        evidence = list(s.scalars(select(Evidence).where(Evidence.incident_id.in_(ids)).order_by(Evidence.id)))
        entries = [c.as_dict() for c in s.scalars(select(Custody).where(Custody.incident.in_(ids)).order_by(Custody.seq))]
        by_id = {e.id: e for e in evidence}
        raw, unreadable = [], []
        for a in alerts:  # la línea de tiempo solo usa alertas cuyo archivo sigue intacto
            ev = by_id.get(a.evidence_id)
            data = store.read_verified(ev.sha256) if ev else None
            raw.append(json.loads(data)) if data else unreadable.append(a.sentinel_id)
        line = timeline.build(raw, entries)
        return {"incident": summary_of(i), "alerts": [a.as_dict() for a in alerts], "unreadable_alerts": unreadable,
                "evidence": [e.as_dict() for e in evidence], "timeline": line, "metrics": timeline.metrics(line),
                "custody": entries}

    def make_report(s, i: Incident, who: str, kind: str) -> list[Evidence]:
        d = detail(s, i)
        d.update(kind=kind, verify=check(s), generated_at=now_iso(), generated_by=who, advice=report.advice(i.techniques),
                 sic_deadline=d["incident"]["sic_deadline"])
        n = 1 + (s.scalar(select(func.count()).select_from(Custody).where(
            Custody.incident == i.id, Custody.action == "informe_generado")) or 0)
        out = [add_evidence(s, i.id, f"informe-{kind}-{i.code}-v{n}.{ext}", body.encode(), "informe", who)
               for ext, body in (("md", report.markdown(d)), ("html", report.html(d)))]
        log(s, i.id, "informe_generado", who, kind=kind, files=[e.id for e in out])
        return out

    # --- rutas ---
    @app.get("/api/health")
    def health(s=Depends(db)):
        s.execute(select(1))
        return {"status": "ok"}

    @app.get("/api/whoami")
    def whoami(who: str = Depends(analyst)):
        return {"name": who, "analysts": names()}

    @app.post("/api/ingest/sentinelsoc", status_code=201)
    def ingest_alert(alert: dict, response: Response, _: None = Depends(ingest), s=Depends(db)):
        try:
            sid, title, rule = int(alert["id"]), clean(alert["title"])[:300], clean(alert["rule"])[:100]
            first, last, level = iso(alert["first_seen"]), iso(alert["last_seen"]), str(alert["level"])
            severity, ents = SEVERITY[level], entities(alert)
            techs = [{k: clean(t.get(k) or "")[:200] for k in ("id", "name", "tactic")} for t in alert.get("techniques_detail") or []]
            for ev in alert.get("events") or []:
                iso(ev["ts"]), str(ev["id"])
        except (KeyError, TypeError, ValueError, AttributeError) as e:
            raise HTTPException(422, f"no parece una alerta de SentinelSOC: {type(e).__name__} {e}") from None
        body = canonical(alert)
        if len(body) > MAX_EVIDENCE:
            raise HTTPException(413, "alerta demasiado grande")
        lock(s)  # dos alertas a la vez no deben abrir dos incidentes
        old = s.scalars(select(Alert).where(Alert.sentinel_id == sid)).first()
        if old:
            response.status_code = 200
            return {"incident": old.incident_id, "new": False}
        rows = {i.id: i for i in s.scalars(select(Incident).where(Incident.status.not_in(CLOSED)))}
        found, merges = choose({**alert, "first_seen": first, "last_seen": last}, [
            {"id": i.id, "status": i.status, "entities": i.entities, "first": i.first_seen, "last": i.last_seen} for i in rows.values()])
        if found:
            inc = rows[found["id"]]
            absorb(inc, severity, ents, techs, first, last)
        else:
            inc = open_incident(s, SYSTEM, title=title, severity=severity, entities=ents, techniques=techs, first_seen=first, last_seen=last)
        for m in merges:
            merge(s, inc, rows[m["id"]])
        ev = add_evidence(s, inc.id, f"sentinelsoc-alerta-{sid}.json", body, SYSTEM, SYSTEM, f"Alerta {sid} completa ({rule})")
        log(s, inc.id, "alerta_recibida", SYSTEM, ev.id, sentinel_id=sid, title=title, level=level)
        s.add(Alert(sentinel_id=sid, incident_id=inc.id, evidence_id=ev.id, rule=rule, title=title, level=level, first_seen=first))
        s.commit()
        return {"incident": inc.id, "new": True}

    @app.get("/api/summary")
    def summary(s=Depends(db)):
        rows = [i for i in s.scalars(select(Incident)) if i.status != "unido"]
        last = s.scalars(select(LabRun).order_by(LabRun.id.desc()).limit(1)).first()
        return {"incidents": len(rows), "open": sum(i.status not in CLOSED for i in rows),
                "by_severity": {x: sum(i.severity == x and i.status not in CLOSED for i in rows) for x in reversed(ORDER)},
                "evidence": s.scalar(select(func.count()).select_from(Evidence)), "verify": check(s),
                "latest_run": last.as_dict() if last else None}

    @app.get("/api/incidents")
    def incidents(s=Depends(db)):
        rows = [i for i in s.scalars(select(Incident)) if i.status != "unido"]
        rows.sort(key=lambda i: (i.status in CLOSED, -ORDER.index(i.severity), -i.id))
        return [summary_of(i) for i in rows]

    @app.get("/api/incidents/{iid}")
    def incident(iid: int, s=Depends(db)):
        return detail(s, get(s, iid))

    @app.post("/api/incidents", status_code=201)
    def create(body: IncidentIn, who: str = Depends(analyst), s=Depends(db)):
        ts = now_iso()
        i = open_incident(s, who, title=body.title, severity=body.severity, entities=merge_entities({}, {}), techniques=[], first_seen=ts, last_seen=ts)
        s.commit()
        return summary_of(i)

    @app.patch("/api/incidents/{iid}")
    def patch(iid: int, body: PatchIn, who: str = Depends(analyst), s=Depends(db)):
        i = get(s, iid, writable=True)
        changes = body.model_dump(exclude_none=True)
        if not changes:
            raise HTTPException(422, "no hay nada que cambiar")
        if "owner" in changes and changes["owner"] not in names():
            raise HTTPException(422, "esa persona no es analista")
        for k, v in changes.items():
            setattr(i, k, v)
        log(s, iid, "actualizacion", who, **changes)
        s.commit()
        return summary_of(i)

    @app.post("/api/incidents/{iid}/status")
    def set_status(iid: int, body: StatusIn, who: str = Depends(analyst), s=Depends(db)):
        lock(s)
        i = get(s, iid)
        s.refresh(i)
        if body.to not in NEXT[i.status]:
            raise HTTPException(409, f"no se puede pasar de {i.status} a {body.to}; opciones: {', '.join(NEXT[i.status]) or 'ninguna'}")
        if (body.to in NEEDS_COMMENT or i.status in CLOSED) and len(body.comment.strip()) < 10:
            raise HTTPException(422, "este cambio necesita un comentario que explique el motivo")
        if body.to == "cerrado":
            if len(i.root_cause.strip()) < 10:
                raise HTTPException(409, "para cerrar falta escribir la causa raíz")
            v = check(s)
            if not v["ok"]:
                raise HTTPException(409, f"no se puede cerrar: la cadena de custodia tiene {len(v['problems'])} problema(s)")
        log(s, iid, "estado", who, **{"from": i.status, "to": body.to, "comment": body.comment.strip()})
        i.status = body.to
        i.closed_at = now_iso() if body.to in CLOSED else None
        s.flush()
        if body.to == "cerrado":
            make_report(s, i, who, "final")
            add_anchor(s, who)
        s.commit()
        return summary_of(i)

    @app.post("/api/incidents/{iid}/notes", status_code=201)
    def note(iid: int, body: NoteIn, who: str = Depends(analyst), s=Depends(db)):
        get(s, iid, writable=True)
        if body.kind not in timeline.NOTE_KINDS:
            raise HTTPException(422, f"tipo no válido; usa uno de: {', '.join(timeline.NOTE_KINDS)}")
        try:
            when = utc(body.occurred_at) if body.occurred_at else datetime.now(timezone.utc)
        except ValueError as e:
            raise HTTPException(422, f"fecha no válida: {e}") from None
        if when > datetime.now(timezone.utc) + timedelta(minutes=1):
            raise HTTPException(422, "la fecha no puede estar en el futuro")
        e = log(s, iid, "nota", who, kind=body.kind, text=body.text, occurred_at=iso(when))
        s.commit()
        return {"seq": e["seq"], "hash": e["hash"]}

    @app.post("/api/incidents/{iid}/evidence", status_code=201)
    def upload(iid: int, body: EvidenceIn, who: str = Depends(analyst), s=Depends(db)):
        get(s, iid, writable=True)
        if body.source in (SYSTEM, "informe"):
            raise HTTPException(422, "ese origen está reservado para el sistema")
        try:
            data = base64.b64decode(body.content_b64, validate=True)
        except (binascii.Error, ValueError):
            raise HTTPException(422, "content_b64 no es base64 válido") from None
        if not 0 < len(data) <= MAX_EVIDENCE:
            raise HTTPException(413, "el archivo debe tener entre 1 byte y 3 MB")
        ev = add_evidence(s, iid, safe_name(body.name), data, body.source, who, body.description)
        s.commit()
        return ev.as_dict()

    @app.get("/api/evidence/{eid}/download")
    def download(eid: int, who: str = Depends(analyst), s=Depends(db)):
        ev = s.get(Evidence, eid)
        if not ev:
            raise HTTPException(404, "no existe")
        data = store.read_verified(ev.sha256)
        if data is None:
            raise HTTPException(409, "el archivo falta o fue alterado: no se entrega")
        log(s, ev.incident_id, "evidencia_accedida", who, eid, name=ev.name)
        s.commit()
        return Response(data, media_type="application/octet-stream", headers={
            "content-disposition": f"attachment; filename*=UTF-8''{quote(ev.name, safe='')}",
            "x-content-type-options": "nosniff", "x-evidence-sha256": ev.sha256, "cache-control": "no-store"})

    @app.post("/api/evidence/{eid}/transfer")
    def transfer(eid: int, body: TransferIn, who: str = Depends(analyst), s=Depends(db)):
        lock(s)
        ev = s.get(Evidence, eid)
        if not ev:
            raise HTTPException(404, "no existe")
        s.refresh(ev)
        if ev.custodian not in (who, SYSTEM):
            raise HTTPException(403, f"solo {ev.custodian} puede entregar esta evidencia")
        if body.to not in names() or body.to == ev.custodian:
            raise HTTPException(422, "el destinatario debe ser otra persona del equipo")
        log(s, ev.incident_id, "evidencia_transferida", who, eid, **{"from": ev.custodian, "to": body.to, "reason": body.reason, "name": ev.name})
        ev.custodian = body.to
        s.commit()
        return ev.as_dict()

    @app.post("/api/incidents/{iid}/report", status_code=201)
    def new_report(iid: int, who: str = Depends(analyst), s=Depends(db)):
        lock(s)
        out = make_report(s, get(s, iid, writable=True), who, "avance")
        add_anchor(s, who)
        s.commit()
        return [e.as_dict() for e in out]

    @app.post("/api/anchors", status_code=201)
    def anchor(who: str = Depends(analyst), s=Depends(db)):
        a = add_anchor(s, who)
        s.commit()
        return a

    @app.get("/api/verify")
    def verify_all(s=Depends(db)):
        return check(s)

    @app.post("/api/runs", status_code=201)
    def add_run(body: RunIn, _: None = Depends(ingest), s=Depends(db)):
        r = LabRun(created_at=now_iso(), label=body.label, report=body.report)
        s.add(r)
        s.commit()
        return {"id": r.id}

    return app
