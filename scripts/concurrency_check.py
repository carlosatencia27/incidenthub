"""30 notas a la vez contra el laboratorio en marcha: la cadena de custodia no se debe bifurcar ni dar falsas alarmas.

Uso: python scripts/concurrency_check.py "$(docker compose exec -T api cat /run/lab-secrets/analysts)"
Solo usa la librería estándar y solo habla con http://127.0.0.1:8088.
"""
import json
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor

BASE = "http://127.0.0.1:8088"
TOKENS = dict(p.split("=", 1) for p in sys.argv[1].strip().split(","))


def call(method, path, who=None, body=None):
    headers = {"content-type": "application/json", **({"authorization": "Bearer " + TOKENS[who]} if who else {})}
    req = urllib.request.Request(BASE + path, method=method, headers=headers, data=json.dumps(body).encode() if body is not None else None)
    with urllib.request.urlopen(req, timeout=30) as r:  # nosemgrep - dirección fija y local
        return json.load(r)


iid = call("POST", "/api/incidents", "laura", {"title": "Escrituras simultáneas", "severity": "baja"})["id"]
with ThreadPoolExecutor(15) as ex:
    notes = [ex.submit(call, "POST", f"/api/incidents/{iid}/notes", ("camila", "laura")[n % 2], {"kind": "hallazgo", "text": f"nota {n}"}) for n in range(30)]
    checks = [ex.submit(call, "GET", "/api/verify") for _ in range(10)]
seqs = {n.result()["seq"] for n in notes}
assert len(seqs) == 30, f"solo {len(seqs)} entradas distintas"
assert all(c.result()["ok"] for c in checks), "falsa alarma mientras se escribía"
assert call("GET", "/api/verify")["ok"], "la cadena quedó rota"
print("OK: 30 notas simultáneas, cadena íntegra y sin falsas alarmas")
