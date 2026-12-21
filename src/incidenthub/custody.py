"""Cadena de custodia: cada acción sobre un incidente o una evidencia queda en un registro encadenado.

Tres capas, cada una contra un atacante distinto:

1. **Hash encadenado**: cada entrada incluye el hash de la anterior. Borrar, insertar o reordenar rompe la cadena.
2. **HMAC con una llave del servidor**: quien solo tiene acceso a la base de datos (p. ej. un DBA) no puede recalcular
   entradas válidas.
3. **Anclas externas**: de vez en cuando se copia (seq, hash) de la última entrada a un almacén aparte (aquí un archivo
   en otro volumen; en producción, almacenamiento WORM o un sello de tiempo RFC 3161). Detecta que alguien con la llave
   reescriba la cadena o corte el final.

Las evidencias se guardan por su SHA-256 y el hash queda en la entrada "evidencia_recolectada": cambiar el archivo o la
fila de la base de datos se detecta al comparar.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

GENESIS = "0" * 64
FIELDS = ("seq", "ts", "incident", "evidence", "action", "actor", "detail", "prev")
ACTIONS = {"incidente_creado", "alerta_recibida", "evidencia_recolectada", "evidencia_accedida", "evidencia_transferida",
           "estado", "nota", "actualizacion", "informe_generado", "ancla"}

PROBLEMS = {
    "entrada_alterada": "el contenido de una entrada no coincide con su hash",
    "firma_invalida": "el sello HMAC de una entrada no es válido (no la escribió el servidor)",
    "cadena_rota": "falta, sobra o cambió de lugar una entrada",
    "ancla_no_coincide": "la cadena no coincide con un ancla externa (se reescribió o se cortó)",
    "ancla_faltante": "la cadena dice que se guardó un ancla externa y ya no está",
    "archivo_alterado": "el archivo de una evidencia cambió",
    "archivo_faltante": "el archivo de una evidencia no está",
    "hash_no_coincide_con_cadena": "el hash de la evidencia en la base de datos no es el que se registró al recolectarla",
    "evidencia_sin_recoleccion": "hay una evidencia que nunca se registró en la cadena",
    "evidencia_borrada": "la cadena registra una evidencia que ya no está en la base de datos",
    "custodio_no_coincide": "el custodio en la base de datos no es el que dice la cadena",
    "estado_no_coincide": "el estado de un incidente en la base de datos no es el que dice la cadena",
}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


def entry_hash(e: dict) -> str:
    return sha256(canonical({k: e[k] for k in FIELDS}))


def entry_mac(key: bytes, h: str) -> str:
    return hmac.new(key, h.encode(), hashlib.sha256).hexdigest()


def seal(e: dict, key: bytes) -> dict:
    e["hash"] = entry_hash(e)
    e["mac"] = entry_mac(key, e["hash"])
    return e


def new_entry(prev: dict | None, key: bytes, *, incident: int | None, action: str, actor: str,
              evidence: int | None = None, detail: dict | None = None, ts: str | None = None) -> dict:
    if action not in ACTIONS:
        raise ValueError(f"acción desconocida: {action}")
    return seal({"seq": (prev["seq"] + 1) if prev else 1, "ts": ts or now_iso(), "incident": incident,
                 "evidence": evidence, "action": action, "actor": actor, "detail": detail or {},
                 "prev": prev["hash"] if prev else GENESIS}, key)


def custodian_from_chain(entries: list[dict], evidence_id: int) -> str | None:
    who = None
    for e in entries:
        if e["evidence"] == evidence_id:
            if e["action"] == "evidencia_recolectada":
                who = e["detail"].get("custodian", e["actor"])
            elif e["action"] == "evidencia_transferida":
                who = e["detail"].get("to")
    return who


class Store:
    """Archivos de evidencia guardados por su SHA-256 (se escriben una sola vez)."""

    def __init__(self, root: str | Path):
        self.root = Path(root)

    def path(self, digest: str) -> Path:
        if not re.fullmatch(r"[a-f0-9]{64}", digest):
            raise ValueError("hash no válido")
        return self.root / digest[:2] / digest

    def put(self, data: bytes) -> str:
        digest = sha256(data)
        p = self.path(digest)
        p.parent.mkdir(parents=True, exist_ok=True)
        if not p.exists():
            tmp = p.with_suffix(".tmp")
            tmp.write_bytes(data)
            tmp.replace(p)
        return digest

    def read(self, digest: str) -> bytes | None:
        try:
            return self.path(digest).read_bytes()
        except (OSError, ValueError):
            return None

    def read_verified(self, digest: str) -> bytes | None:
        data = self.read(digest)
        return data if data is not None and sha256(data) == digest else None


class Anchors:
    """Anclas externas: una línea JSON por ancla, en un almacén distinto al de la base de datos y las evidencias."""

    def __init__(self, path: str | Path):
        self.path = Path(path)

    def add(self, entry: dict) -> dict:
        a = {"ts": entry["ts"], "seq": entry["seq"], "hash": entry["hash"]}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(a) + "\n")
            f.flush()
            os.fsync(f.fileno())
        return a

    def load(self) -> list[dict]:
        if not self.path.exists():
            return []
        out = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            try:
                a = json.loads(line)
                out.append({"ts": str(a["ts"]), "seq": int(a["seq"]), "hash": str(a["hash"])})
            except (ValueError, KeyError, TypeError):
                out.append({"ts": "ilegible", "seq": -1, "hash": ""})  # una línea dañada cuenta como ancla que no coincide
        return out


@dataclass
class Problem:
    code: str
    where: str
    detail: str = ""

    def as_dict(self) -> dict:
        return {"code": self.code, "where": self.where, "detail": self.detail, "meaning": PROBLEMS[self.code]}


@dataclass
class Result:
    entries: int
    evidence: int
    anchors: int
    head: str
    problems: list[Problem] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems

    @property
    def codes(self) -> set[str]:
        return {p.code for p in self.problems}

    def as_dict(self) -> dict:
        return {"ok": self.ok, "entries": self.entries, "evidence": self.evidence, "anchors": self.anchors,
                "head": self.head, "problems": [p.as_dict() for p in self.problems[:200]]}


def verify(entries: list[dict], evidence: list[dict], read_file: Callable[[str], bytes | None], key: bytes,
           anchors: list[dict], incidents: list[dict] | None = None) -> Result:
    """Revisa la cadena completa, las evidencias, las anclas y los estados. No se detiene en el primer problema."""
    entries = sorted(entries, key=lambda e: e["seq"])
    problems: list[Problem] = []
    prev_hash, prev_seq = GENESIS, 0
    for e in entries:
        where = f"entrada #{e['seq']} ({e['action']})"
        if entry_hash(e) != e["hash"]:
            problems.append(Problem("entrada_alterada", where))
        elif not hmac.compare_digest(entry_mac(key, e["hash"]), e.get("mac") or ""):
            problems.append(Problem("firma_invalida", where))
        if e["prev"] != prev_hash or e["seq"] != prev_seq + 1:
            problems.append(Problem("cadena_rota", where, f"esperaba la entrada #{prev_seq + 1} enlazada a {prev_hash[:12]}…"))
        prev_hash, prev_seq = e["hash"], e["seq"]

    by_seq = {e["seq"]: e for e in entries}
    for a in anchors:
        e = by_seq.get(a["seq"])
        if not e or e["hash"] != a["hash"]:
            problems.append(Problem("ancla_no_coincide", f"ancla del {a.get('ts', '?')[:19]}",
                                    f"la entrada #{a['seq']} {'no existe' if not e else 'tiene otro hash'}"))

    anchored = {a["seq"] for a in anchors}
    for e in entries:
        if e["action"] == "ancla" and e["seq"] not in anchored:
            problems.append(Problem("ancla_faltante", f"entrada #{e['seq']} (ancla)"))

    collected = {e["evidence"]: e for e in entries if e["action"] == "evidencia_recolectada"}
    rows = {r["id"]: r for r in evidence}
    for r in evidence:
        where = f"evidencia {r['id']} ({r['name']})"
        c = collected.get(r["id"])
        if not c:
            problems.append(Problem("evidencia_sin_recoleccion", where))
        elif c["detail"].get("sha256") != r["sha256"]:
            problems.append(Problem("hash_no_coincide_con_cadena", where,
                                    f"cadena {c['detail'].get('sha256', '')[:12]}… · base de datos {r['sha256'][:12]}…"))
        data = read_file(r["sha256"])
        if data is None:
            problems.append(Problem("archivo_faltante", where))
        elif sha256(data) != r["sha256"]:
            problems.append(Problem("archivo_alterado", where))
        if c and custodian_from_chain(entries, r["id"]) != r["custodian"]:
            problems.append(Problem("custodio_no_coincide", where,
                                    f"cadena: {custodian_from_chain(entries, r['id'])} · base de datos: {r['custodian']}"))
    for eid, c in collected.items():
        if eid not in rows:
            problems.append(Problem("evidencia_borrada", f"evidencia {eid} ({c['detail'].get('name', '?')})"))
    status = {}
    for e in entries:
        if e["action"] == "incidente_creado":
            status[e["incident"]] = "nuevo"
        elif e["action"] == "estado":
            status[e["incident"]] = e["detail"].get("to")
    for i in incidents or []:
        if status.get(i["id"]) != i["status"]:
            problems.append(Problem("estado_no_coincide", f"incidente {i['code']}",
                                    f"cadena: {status.get(i['id'])} · base de datos: {i['status']}"))
    return Result(len(entries), len(evidence), len(anchors), entries[-1]["hash"] if entries else GENESIS, problems)
