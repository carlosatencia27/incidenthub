"""Laboratorio: un incidente de principio a fin y 16 formas de alterar la evidencia.

1. Llegan las 7 alertas reales que generó SentinelSOC (`lab/sentinelsoc_alerts.json`): son 2 ataques distintos.
2. Dos analistas trabajan el incidente grave: notas, evidencias, entrega de custodia, estados, informe y cierre.
   Después de CADA paso legítimo se verifica la cadena: si algo sale alterado, es un falso positivo.
3. Se altera la base de datos, los archivos o las anclas **por fuera de la API** (como lo haría alguien de adentro), se
   le pide a la API que verifique y se restaura todo.

El mismo código corre contra Postgres y volúmenes de Docker (`incidenthub lab`) o en memoria con SQLite (`metrics`).
"""
from __future__ import annotations

import base64
import copy
import json
import os
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from sqlalchemy import delete, select

from .correlate import pair_metrics
from .custody import Anchors, Store, entry_hash, seal, sha256
from .db import Custody, Evidence, Incident

HOME = Path(os.environ.get("INCIDENTHUB_HOME", Path(__file__).resolve().parents[2]))
CAMPAIGN = {1: "203.0.113.66", 2: "203.0.113.66", 5: "203.0.113.66", 6: "203.0.113.66", 7: "203.0.113.66",
            3: "198.51.100.23", 4: "198.51.100.23"}


def load_alerts() -> list[dict]:
    return json.loads((HOME / "lab" / "sentinelsoc_alerts.json").read_text(encoding="utf-8"))["alerts"]


# --- estado que un atacante de adentro podría tocar ---

@dataclass
class State:
    entries: list[dict]
    evidence: list[dict]
    incidents: list[dict]
    files: dict[str, bytes]
    anchors: list[dict]


class Insider:
    """Acceso directo a la base de datos y a los volúmenes, sin pasar por la API."""

    def __init__(self, session_factory, evidence_dir: str | Path, anchors_path: str | Path):
        self.Session, self.store, self.anchors = session_factory, Store(evidence_dir), Anchors(anchors_path)

    def load(self) -> State:
        with self.Session() as s:
            ev = [e.as_dict() for e in s.scalars(select(Evidence).order_by(Evidence.id))]
            return State([c.as_dict() for c in s.scalars(select(Custody).order_by(Custody.seq))], ev,
                         [i.as_dict() for i in s.scalars(select(Incident).order_by(Incident.id))],
                         {e["sha256"]: self.store.read(e["sha256"]) for e in ev}, self.anchors.load())

    def save(self, old: State, new: State) -> None:
        with self.Session() as s:
            for model, rows in ((Custody, new.entries), (Evidence, new.evidence), (Incident, new.incidents)):
                s.execute(delete(model))
                s.add_all(model(**r) for r in rows)
                s.flush()
            s.commit()
        for digest in old.files.keys() | new.files.keys():
            p, data = self.store.path(digest), new.files.get(digest)
            if data is None:
                p.unlink(missing_ok=True)
            elif self.store.read(digest) != data:
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(data)
        self.anchors.path.write_text("".join(json.dumps(a) + "\n" for a in new.anchors), encoding="utf-8", newline="\n")


# --- alteraciones ---

def _accesses(st: State) -> list[int]:
    return [i for i, e in enumerate(st.entries) if e["action"] == "evidencia_accedida"]


def _uploaded(st: State) -> dict:
    return next(e for e in st.evidence if e["source"] == "servidor web-01")


def t_file(st: State, key: bytes) -> None:
    ev = _uploaded(st)
    st.files[ev["sha256"]] = st.files[ev["sha256"]].replace(b"203.0.113.66", b"203.0.113.99")


def t_file_gone(st: State, key: bytes) -> None:
    st.files[_uploaded(st)["sha256"]] = None


def t_swap(st: State, key: bytes) -> None:
    ev = _uploaded(st)
    fake = b"registro limpio, aqui no paso nada\n"
    ev["sha256"], ev["size"] = sha256(fake), len(fake)
    st.files[ev["sha256"]] = fake


def t_custodian(st: State, key: bytes) -> None:
    ev = _uploaded(st)
    ev["custodian"] = "camila" if ev["custodian"] == "laura" else "laura"


def t_orphan(st: State, key: bytes) -> None:
    fake = b"prueba sembrada\n"
    st.evidence.append({**_uploaded(st), "id": max(e["id"] for e in st.evidence) + 1, "name": "sembrada.txt",
                        "sha256": sha256(fake), "size": len(fake)})
    st.files[sha256(fake)] = fake


def t_row_gone(st: State, key: bytes) -> None:
    st.evidence.remove(_uploaded(st))


def t_status(st: State, key: bytes) -> None:
    next(i for i in st.incidents if i["status"] == "nuevo")["status"] = "descartado"


def t_edit(st: State, key: bytes) -> None:
    st.entries[_accesses(st)[0]]["actor"] = "camila"


def t_backdate(st: State, key: bytes) -> None:
    st.entries[_accesses(st)[0]]["ts"] = "2026-12-18T11:30:00.000000+00:00"


def t_edit_rehash(st: State, key: bytes) -> None:
    e = st.entries[_accesses(st)[0]]
    e["actor"] = "camila"
    e["hash"] = entry_hash(e)


def t_delete(st: State, key: bytes) -> None:
    del st.entries[_accesses(st)[0]]


def t_reorder(st: State, key: bytes) -> None:
    i = _accesses(st)[0]
    a, b = st.entries[i], st.entries[i + 1]
    a["seq"], b["seq"] = b["seq"], a["seq"]
    st.entries.sort(key=lambda e: e["seq"])


def t_forge(st: State, key: bytes) -> None:
    last = st.entries[-1]
    fake = {**copy.deepcopy(last), "seq": last["seq"] + 1, "prev": last["hash"], "action": "evidencia_accedida", "actor": "laura",
            "evidence": _uploaded(st)["id"], "detail": {"name": "auth.log"}}
    st.entries.append(seal(fake, b"no tengo la llave del servidor"))


def t_truncate(st: State, key: bytes) -> None:
    del st.entries[-2:]


def t_rewrite(st: State, key: bytes) -> None:
    """Alguien que además robó la llave HMAC: rehace todos los hashes y sellos. Solo las anclas lo delatan."""
    i = _accesses(st)[0]
    st.entries[i]["actor"] = "camila"
    for n in range(i, len(st.entries)):
        st.entries[n]["prev"] = st.entries[n - 1]["hash"]
        seal(st.entries[n], key)


def t_anchors(st: State, key: bytes) -> None:
    st.anchors.clear()


TAMPERS: list[tuple[str, str, Callable[[State, bytes], None], set[str]]] = [
    ("archivo-alterado", "Cambia una IP dentro de un registro recolectado", t_file, {"archivo_alterado"}),
    ("archivo-borrado", "Borra el archivo de una evidencia", t_file_gone, {"archivo_faltante"}),
    ("evidencia-reemplazada", "Cambia el archivo y también su hash en la base de datos", t_swap, {"hash_no_coincide_con_cadena"}),
    ("custodio-cambiado", "Cambia quién tiene la evidencia", t_custodian, {"custodio_no_coincide"}),
    ("evidencia-sembrada", "Agrega una evidencia que nadie recolectó", t_orphan, {"evidencia_sin_recoleccion"}),
    ("evidencia-borrada", "Borra la fila de una evidencia", t_row_gone, {"evidencia_borrada"}),
    ("estado-cambiado", "Descarta un incidente sin dejar rastro", t_status, {"estado_no_coincide"}),
    ("entrada-editada", "Culpa a otra persona de un acceso", t_edit, {"entrada_alterada"}),
    ("fecha-cambiada", "Cambia la hora de un acceso", t_backdate, {"entrada_alterada"}),
    ("editada-con-hash", "Edita una entrada y recalcula su hash", t_edit_rehash, {"firma_invalida", "cadena_rota"}),
    ("entrada-borrada", "Borra un acceso de la mitad de la cadena", t_delete, {"cadena_rota"}),
    ("entradas-en-otro-orden", "Intercambia dos entradas", t_reorder, {"entrada_alterada", "cadena_rota"}),
    ("entrada-falsa", "Agrega una entrada sin tener la llave", t_forge, {"firma_invalida"}),
    ("final-cortado", "Corta las últimas entradas", t_truncate, {"ancla_no_coincide"}),
    ("cadena-reescrita", "Roba la llave y rehace toda la cadena", t_rewrite, {"ancla_no_coincide"}),
    ("anclas-borradas", "Borra las anclas externas", t_anchors, {"ancla_faltante"}),
]


# --- recorrido ---

class Lab:
    def __init__(self, client, tokens: dict[str, str], insider: Insider, key: bytes, say: Callable[[str], None] = print):
        self.c, self.tokens, self.insider, self.key, self.say = client, tokens, insider, key, say
        self.clean: list[dict] = []
        self.guards: list[dict] = []

    def call(self, method: str, path: str, who: str | None = None, expect: int | None = None, **body):
        headers = {"Authorization": f"Bearer {self.tokens[who]}"} if who else {}
        r = self.c.request(method, path, json=body or None, headers=headers)
        if expect is None and r.status_code >= 400:
            raise RuntimeError(f"{method} {path}: {r.status_code} {r.text[:300]}")
        return r

    def step(self, label: str, method: str, path: str, who: str, **body):
        """Un paso legítimo; después la cadena tiene que seguir íntegra."""
        r = self.call(method, path, who, **body)
        v = self.call("GET", "/api/verify").json()
        self.clean.append({"step": label, "ok": v["ok"], "codes": sorted({p["code"] for p in v["problems"]})})
        return r

    def denied(self, label: str, expect: int, method: str, path: str, who: str | None, **body) -> None:
        got = self.call(method, path, who, expect=expect, **body).status_code
        self.guards.append({"rule": label, "expected": expect, "got": got, "ok": got == expect})

    def upload(self, iid: int, who: str, name: str, source: str, text: str, description: str) -> dict:
        return self.step(f"evidencia {name}", "POST", f"/api/incidents/{iid}/evidence", who, name=name, source=source,
                         description=description, content_b64=base64.b64encode(text.encode()).decode()).json()

    def scenario(self) -> dict:
        alerts = load_alerts()
        self.say("1) SentinelSOC envía sus 7 alertas")
        groups = {}
        for a in alerts:
            groups[a["id"]] = self.step(f"alerta {a['id']}", "POST", "/api/ingest/sentinelsoc", "ingest", **a).json()["incident"]
        again = self.call("POST", "/api/ingest/sentinelsoc", "ingest", **alerts[0]).json()
        groups = {k: self.call("GET", f"/api/incidents/{v}").json()["incident"]["merged_into"] or v for k, v in groups.items()}
        corr = pair_metrics(groups, CAMPAIGN)
        self.say(f"   {corr['alerts']} alertas → {corr['incidents']} incidentes; repetir una alerta no crea otra: {not again['new']}")

        iid = groups[1]
        base = f"/api/incidents/{iid}"
        self.say("2) Camila y Laura trabajan el incidente grave")
        self.denied("sin token no se cambia nada", 401, "POST", f"{base}/notes", None, kind="hallazgo", text="hola")
        self.denied("no se puede cerrar sin pasar por las etapas", 409, "POST", f"{base}/status", "camila", to="cerrado")
        self.denied("SentinelSOC no puede actuar como analista", 401, "POST", f"{base}/status", "ingest", to="en_analisis")
        self.step("asignar a camila", "PATCH", base, "camila", owner="camila")
        self.step("en análisis", "POST", f"{base}/status", "camila", to="en_analisis")
        logs = {ds: sorted({(e["ts"], e["original"]) for a in alerts if CAMPAIGN[a["id"]] == "203.0.113.66"
                            for e in a["events"] if e["dataset"] == ds}) for ds in ("linux.auth", "nginx.access")}
        auth = self.upload(iid, "camila", "auth.log", "servidor web-01", "\n".join(x for _, x in logs["linux.auth"]) + "\n",
                           "Accesos SSH y sudo de web-01 durante el ataque")
        web = self.upload(iid, "camila", "access.log", "nginx de la tienda", "\n".join(x for _, x in logs["nginx.access"]) + "\n",
                          "Peticiones web del atacante")
        self.step("nota hallazgo", "POST", f"{base}/notes", "camila", kind="hallazgo", occurred_at="2026-12-18T11:15:00+00:00",
                  text="El atacante entró por SSH como deploy tras 40 intentos y abrió una consola de root con sudo.")
        self.step("nota contención", "POST", f"{base}/notes", "camila", kind="contencion", occurred_at="2026-12-18T11:24:00+00:00",
                  text="Se aisló web-01 de la red, se bloqueó 203.0.113.66 y se desactivó la cuenta deploy.")
        self.step("contenido", "POST", f"{base}/status", "camila", to="contenido")
        self.denied("solo el custodio entrega la evidencia", 403, "POST", f"/api/evidence/{auth['id']}/transfer", "laura",
                    to="camila", reason="la necesito para analizar")
        self.step("entregar auth.log a laura", "POST", f"/api/evidence/{auth['id']}/transfer", "camila", to="laura", reason="Análisis forense del acceso SSH")
        self.denied("sin token no se descarga evidencia", 401, "GET", f"/api/evidence/{auth['id']}/download", None)
        got = self.step("laura descarga auth.log", "GET", f"/api/evidence/{auth['id']}/download", "laura").content
        same = sha256(got) == auth["sha256"]
        self.step("laura descarga access.log", "GET", f"/api/evidence/{web['id']}/download", "laura")
        self.step("nota erradicación", "POST", f"{base}/notes", "laura", kind="erradicacion", occurred_at="2026-12-18T14:10:00+00:00",
                  text="web-01 se reinstaló desde una imagen limpia y se corrigió la consulta vulnerable de /api/stock.")
        self.step("erradicado", "POST", f"{base}/status", "laura", to="erradicado")
        self.step("nota recuperación", "POST", f"{base}/notes", "laura", kind="recuperacion", occurred_at="2026-12-18T16:30:00+00:00",
                  text="La tienda volvió a producción con SSH solo por llave; 2 horas de vigilancia sin novedades.")
        self.step("recuperado", "POST", f"{base}/status", "laura", to="recuperado")
        self.denied("no se cierra sin causa raíz", 409, "POST", f"{base}/status", "laura", to="cerrado")
        self.step("causa raíz y datos personales", "PATCH", base, "laura", personal_data=True,
                  root_cause="SSH aceptaba contraseñas y deploy tenía una débil; además /api/stock era vulnerable a inyección SQL.")
        self.step("informe de avance", "POST", f"{base}/report", "camila")
        self.step("cerrar", "POST", f"{base}/status", "camila", to="cerrado")
        self.denied("un incidente cerrado no se modifica", 409, "PATCH", base, "laura", root_cause="otra cosa distinta")
        self.step("ancla después del cierre", "POST", "/api/anchors", "camila")
        d = self.call("GET", base).json()
        final = [e for e in d["evidence"] if e["source"] == "informe" and "final" in e["name"]]
        self.say(f"   {d['incident']['code']}: {d['incident']['status']}, {len(d['evidence'])} evidencias, "
                 f"{d['metrics']['minutes_to_contain']} minutos hasta contener, {len(final)} archivos de informe final")
        return {"correlation": corr, "duplicate_ignored": not again["new"], "download_ok": same, "incident": d["incident"]["code"],
                "metrics": d["metrics"], "final_reports": [e["name"] for e in final], "sic_deadline": d["incident"]["sic_deadline"]}

    def tamper(self) -> tuple[list[dict], bool]:
        self.say("3) Alguien de adentro altera la base de datos, los archivos o las anclas")
        rows, restored = [], True
        for name, what, fn, expected in TAMPERS:
            before = self.insider.load()
            after = copy.deepcopy(before)
            fn(after, self.key)
            try:
                self.insider.save(before, after)
                v = self.call("GET", "/api/verify").json()
            finally:
                self.insider.save(after, before)
            found = {p["code"] for p in v["problems"]}
            rows.append({"case": name, "what": what, "detected": not v["ok"], "codes": sorted(found), "expected": sorted(expected),
                         "exact": found == expected})
            restored &= self.call("GET", "/api/verify").json()["ok"]
            self.say(f"   {'✔' if found == expected else '✘'} {name:24} {', '.join(sorted(found)) or 'NO SE DETECTÓ'}")
        return rows, restored

    def blind_spot(self) -> bool:
        """Límite conocido: lo que se corta DESPUÉS de la última ancla no se detecta. Se comprueba para no ocultarlo."""
        self.call("POST", "/api/incidents", "laura", title="Prueba del límite de las anclas", severity="baja")
        before = self.insider.load()
        after = copy.deepcopy(before)
        gone = after.entries.pop()
        after.incidents = [i for i in after.incidents if i["id"] != gone["incident"]]
        self.insider.save(before, after)  # se deja así: el incidente de prueba desaparece y el laboratorio queda como estaba
        return self.call("GET", "/api/verify").json()["ok"]

    def run(self) -> dict:
        info = self.scenario()
        rows, restored = self.tamper()
        undetected = self.blind_spot()
        tp = sum(r["detected"] for r in rows)
        fp = sum(not c["ok"] for c in self.clean)
        return {**info, "tp": tp, "fn": len(rows) - tp, "fp": fp, "tn": len(self.clean) - fp, "exact": sum(r["exact"] for r in rows),
                "tampers": rows, "clean_steps": len(self.clean), "clean_failures": [c for c in self.clean if not c["ok"]],
                "guards": self.guards, "restored": restored, "known_limit_undetected": undetected}


def passed(m: dict) -> bool:
    c = m["correlation"]
    return (m["fn"] == 0 and m["fp"] == 0 and m["exact"] == len(m["tampers"]) and m["restored"] and all(g["ok"] for g in m["guards"])
            and c["fp"] == 0 and c["fn"] == 0 and m["duplicate_ignored"] and m["download_ok"] and len(m["final_reports"]) == 2)


def in_memory(say: Callable[[str], None] = print, hook: Callable | None = None) -> dict:
    """Todo el laboratorio con SQLite y carpetas temporales, sin Docker."""
    from fastapi.testclient import TestClient

    from .api import create_app
    from .db import make_session_factory

    tokens = {"ingest": "i" * 32, "camila": "c" * 32, "laura": "l" * 32}
    key = "k" * 64
    env = {"INCIDENTHUB_INGEST_TOKEN": tokens["ingest"], "INCIDENTHUB_CUSTODY_KEY": key,
           "INCIDENTHUB_ANALYSTS": f"camila={tokens['camila']},laura={tokens['laura']}"}
    old = {k: os.environ.get(k) for k in env}
    os.environ.update(env)
    tmp = Path(tempfile.mkdtemp(prefix="incidenthub-"))
    try:
        url, ev, an = f"sqlite:///{(tmp / 'lab.db').as_posix()}", tmp / "evidence", tmp / "anchors" / "anchors.jsonl"
        Session = make_session_factory(url)
        lab = Lab(TestClient(create_app(url, str(ev), str(an))), tokens, Insider(Session, ev, an), key.encode(), say)
        if hook:
            hook(lab)
        out = lab.run()
        Session.kw["bind"].dispose()
        return out
    finally:
        for k, v in old.items():
            os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)
        shutil.rmtree(tmp, ignore_errors=True)
