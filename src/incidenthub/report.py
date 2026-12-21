"""Informe automático del incidente en Markdown y HTML.

Los registros vienen del atacante (User-Agent, URLs, nombres de usuario): todo se escapa antes de escribirlo, para que un
registro no pueda meter código ni formato en el informe.
"""
from __future__ import annotations

import re
from datetime import timedelta, timezone
from html import escape

from .correlate import utc
from .festivos import add_business_days
from .timeline import NOTE_KINDS

COLOMBIA = timezone(timedelta(hours=-5))
SIC_DAYS = 15
KIND = {"ataque": "Ataque", "deteccion": "Detección", "equipo": "Equipo", "evidencia": "Evidencia", **NOTE_KINDS}

ADVICE = {
    "T1110": "Desactivar el acceso SSH con contraseña (solo llaves) y limitar intentos con fail2ban o el firewall.",
    "T1078": "Cambiar las credenciales de las cuentas usadas por el atacante y activar segundo factor (MFA).",
    "T1548": "Quitar permisos de sudo generales; permitir solo los comandos necesarios.",
    "T1190": "Corregir la vulnerabilidad de la aplicación web (consultas parametrizadas, validar rutas) y poner reglas de WAF.",
    "T1083": "Validar y normalizar las rutas de archivos en la aplicación web.",
    "T1595": "Limitar la frecuencia de peticiones y bloquear escáneres conocidos en el borde.",
    "T1552": "Sacar archivos sensibles (.env, .git, copias) del directorio público y rotar lo que estuviera expuesto.",
}


def sic_deadline(created_at: str) -> str:
    """15 días hábiles desde que el equipo conoció el incidente (fecha de Colombia)."""
    return add_business_days(utc(created_at).astimezone(COLOMBIA).date(), SIC_DAYS).isoformat()


def advice(techniques: list[dict]) -> list[str]:
    out: list[str] = []
    for t in techniques:
        text = ADVICE.get(t["id"].split(".")[0])
        if text and text not in out:
            out.append(text)
    return out


def _md(text) -> str:
    """Texto seguro para Markdown: una sola línea y sin caracteres con significado especial."""
    s = re.sub(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]+", " ", str(text))
    return re.sub(r"([\\`*_{}\[\]<>|#~!])", r"\\\1", s)


def _when(ts: str | None) -> str:
    return ts[:19].replace("T", " ") if ts else "—"


def sections(d: dict) -> list[tuple[str, str, object]]:
    """Contenido común para Markdown y HTML: (título, tipo, datos)."""
    i, m, v = d["incident"], d["metrics"], d["verify"]
    ent = i["entities"]
    out: list[tuple[str, str, object]] = [
        ("Resumen", "kv", [
            ("Incidente", f"{i['code']} · {i['title']}"), ("Severidad", i["severity"]), ("Estado", i["status"]),
            ("Responsable", i["owner"] or "sin asignar"), ("Abierto", _when(i["created_at"])),
            ("Cerrado", _when(i["closed_at"])),
            ("Inicio del ataque", _when(m["attack_start"])), ("Contención", _when(m["contained_at"])),
            ("Tiempo hasta contener", f"{m['minutes_to_contain']} minutos" if m["minutes_to_contain"] is not None else "—"),
            ("Informe generado", f"{_when(d['generated_at'])} por {d['generated_by']}")]),
        ("Afectados", "kv", [("Direcciones IP del atacante", ", ".join(ent.get("ip") or []) or "—"),
                             ("Usuarios", ", ".join(ent.get("usuario") or []) or "—"),
                             ("Equipos", ", ".join(ent.get("equipo") or []) or "—")]),
        ("Causa raíz", "p", i["root_cause"] or "Aún sin determinar."),
        ("Datos personales", "p",
         f"Este incidente pudo afectar datos personales. La Ley 1581 y la SIC piden reportarlo dentro de los {SIC_DAYS} días "
         f"hábiles siguientes a conocerlo: fecha límite {d['sic_deadline']}." if i["personal_data"] else
         "No se marcó afectación de datos personales."),
        ("Técnicas del atacante (MITRE ATT&CK)", "table",
         (["Técnica", "Nombre", "Táctica"], [[t["id"], t["name"], t["tactic"]] for t in i["techniques"]])),
        ("Línea de tiempo (UTC)", "table",
         (["Hora", "Tipo", "Quién", "Qué pasó"],
          [[_when(x["ts"]), KIND.get(x["kind"], x["kind"]), x["who"],
            x["text"] + (f" ×{x['count']} hasta {_when(x['until'])[11:]}" if x["count"] > 1 else "") +
            (f" — registro: {x['raw']}" if x["raw"] else "")] for x in d["timeline"]])),
        ("Evidencias", "table",
         (["#", "Archivo", "Origen", "SHA-256", "Bytes", "Recolectó", "Custodio"],
          [[e["id"], e["name"], e["source"], e["sha256"], e["size"], e["collected_by"], e["custodian"]] for e in d["evidence"]])),
        ("Verificación de la cadena de custodia", "p",
         (f"Íntegra: {v['entries']} entradas, {v['evidence']} evidencias y {v['anchors']} anclas externas revisadas. "
          f"Hash de la última entrada: {v['head']}." if v["ok"] else
          f"ATENCIÓN: se encontraron {len(v['problems'])} problemas: " +
          "; ".join(f"{p['where']}: {p['meaning']}" for p in v["problems"][:20]))),
        ("Cadena de custodia de este incidente", "table",
         (["#", "Hora (UTC)", "Quién", "Acción", "Evidencia", "Hash"],
          [[e["seq"], _when(e["ts"]), e["actor"], e["action"], e["evidence"] or "—", e["hash"][:16] + "…"] for e in d["custody"]])),
        ("Recomendaciones", "ul", d["advice"] or ["Sin recomendaciones automáticas para estas técnicas."]),
    ]
    return out


def markdown(d: dict) -> str:
    out = [f"# Informe {_md(d['kind'])} · {_md(d['incident']['code'])}", "", "Acme Andina (empresa ficticia, datos sintéticos)", ""]
    for title, kind, data in sections(d):
        out += [f"## {title}", ""]
        if kind == "kv":
            out += [f"- **{k}:** {_md(val)}" for k, val in data]
        elif kind == "p":
            out.append(_md(data))
        elif kind == "ul":
            out += [f"- {_md(x)}" for x in data]
        else:
            head, rows = data
            out += ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
            out += ["| " + " | ".join(_md(c) for c in r) + " |" for r in rows] or ["| " + " | ".join("—" for _ in head) + " |"]
        out.append("")
    return "\n".join(out)


CSS = ("body{font:14px/1.5 system-ui,sans-serif;max-width:1000px;margin:32px auto;padding:0 16px;color:#191919}"
       "table{border-collapse:collapse;width:100%;font-size:12px}td,th{border:1px solid #ddd;padding:4px 6px;text-align:left;"
       "vertical-align:top;overflow-wrap:anywhere}h2{margin-top:28px;font-size:18px}@media print{h2{break-after:avoid}}")


def html(d: dict) -> str:
    def e(x) -> str:
        return escape(str(x), quote=True)
    code = e(d["incident"]["code"])
    out = [f'<!doctype html><html lang="es"><head><meta charset="utf-8"><title>Informe {code}</title><style>{CSS}</style></head><body>',
           f"<h1>Informe {e(d['kind'])} · {code}</h1><p>Acme Andina (empresa ficticia, datos sintéticos)</p>"]
    for title, kind, data in sections(d):
        out.append(f"<h2>{e(title)}</h2>")
        if kind == "kv":
            out.append("<ul>" + "".join(f"<li><b>{e(k)}:</b> {e(val)}</li>" for k, val in data) + "</ul>")
        elif kind == "p":
            out.append(f"<p>{e(data)}</p>")
        elif kind == "ul":
            out.append("<ul>" + "".join(f"<li>{e(x)}</li>" for x in data) + "</ul>")
        else:
            head, rows = data
            out.append("<table><tr>" + "".join(f"<th>{e(h)}</th>" for h in head) + "</tr>" +
                       "".join("<tr>" + "".join(f"<td>{e(c)}</td>" for c in r) + "</tr>" for r in rows) + "</table>")
    return "".join(out) + "</body></html>"
