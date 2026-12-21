import base64
import copy

import pytest
from fastapi.testclient import TestClient

from incidenthub.api import create_app, safe_name
from incidenthub.lab import in_memory, load_alerts, passed

TOK = {"ingest": "i" * 32, "camila": "c" * 32, "laura": "l" * 32}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("INCIDENTHUB_INGEST_TOKEN", TOK["ingest"])
    monkeypatch.setenv("INCIDENTHUB_ANALYSTS", f"camila={TOK['camila']},laura={TOK['laura']}")
    monkeypatch.setenv("INCIDENTHUB_CUSTODY_KEY", "k" * 64)
    c = TestClient(create_app(f"sqlite:///{(tmp_path / 't.db').as_posix()}", str(tmp_path / "ev"), str(tmp_path / "an" / "a.jsonl")))
    c.root = tmp_path
    return c


def h(who):
    return {"Authorization": f"Bearer {TOK[who]}"}


def new(c, who="camila"):
    r = c.post("/api/incidents", json={"title": "Correo sospechoso", "severity": "media"}, headers=h(who))
    assert r.status_code == 201
    return r.json()["id"]


def up(c, iid, name="a.txt", data=b"hola", who="camila", **kw):
    return c.post(f"/api/incidents/{iid}/evidence", headers=h(who),
                  json={"name": name, "source": "portatil", "content_b64": base64.b64encode(data).decode(), **kw})


def status(c, iid, to, who="camila", comment=""):
    return c.post(f"/api/incidents/{iid}/status", json={"to": to, "comment": comment}, headers=h(who))


def test_full_lab_in_memory_passes():
    m = in_memory(say=lambda _: None)
    assert passed(m)
    assert (m["tp"], m["fn"], m["fp"], m["exact"]) == (16, 0, 0, 16) and m["tn"] == 25
    assert m["known_limit_undetected"] is True
    assert m["metrics"]["minutes_to_contain"] == 24.0


def test_custody_key_is_mandatory(monkeypatch, tmp_path):
    monkeypatch.delenv("INCIDENTHUB_CUSTODY_KEY", raising=False)
    with pytest.raises(RuntimeError):
        create_app(f"sqlite:///{(tmp_path / 't.db').as_posix()}", str(tmp_path), str(tmp_path / "a"))


def test_every_change_needs_an_analyst(client):
    iid = new(client)
    for method, path in [("POST", "/api/incidents"), ("PATCH", f"/api/incidents/{iid}"), ("POST", f"/api/incidents/{iid}/status"),
                         ("POST", f"/api/incidents/{iid}/notes"), ("POST", f"/api/incidents/{iid}/evidence"),
                         ("POST", f"/api/incidents/{iid}/report"), ("POST", "/api/anchors"), ("GET", "/api/evidence/1/download"),
                         ("POST", "/api/evidence/1/transfer"), ("GET", "/api/whoami")]:
        body = {"title": "Correo raro", "severity": "baja", "to": "camila", "kind": "hallazgo", "text": "abc", "name": "x", "source": "yy",
                "content_b64": "aG9sYQ==", "reason": "motivo"}
        for headers in ({}, h("ingest"), {"Authorization": "Bearer "}):
            assert client.request(method, path, json=None if method == "GET" else body, headers=headers).status_code == 401, path
    assert client.post("/api/ingest/sentinelsoc", json=load_alerts()[0], headers=h("camila")).status_code == 401


def test_two_new_incidents_are_merged_by_a_connecting_alert(client):
    by = {a["id"]: a for a in load_alerts()}
    ids = [client.post("/api/ingest/sentinelsoc", json=by[i], headers=h("ingest")).json()["incident"] for i in (2, 5, 1)]
    assert ids[0] != ids[1] and ids[2] == ids[0]
    d = client.get(f"/api/incidents/{ids[0]}").json()
    assert d["incident"]["severity"] == "critica" and len(d["alerts"]) == 3 and len(d["evidence"]) == 3
    assert [i["id"] for i in client.get("/api/incidents").json()] == [ids[0]]
    assert client.get(f"/api/incidents/{ids[1]}").json()["incident"]["status"] == "unido"
    assert client.get("/api/verify").json()["ok"]


@pytest.mark.parametrize("change", [{"id": "x"}, {"level": "raro"}, {"first_seen": "ayer"}, {"first_seen": "2026-12-18T11:00:00"},
                                    {"entities": ["x"]}, {"events": [{"id": 1}]}, {"title": None, "rule": None, "last_seen": None}])
def test_bad_alerts_are_rejected_without_side_effects(client, change):
    r = client.post("/api/ingest/sentinelsoc", json={**copy.deepcopy(load_alerts()[0]), **change}, headers=h("ingest"))
    assert r.status_code == 422
    assert client.get("/api/summary").json()["incidents"] == 0


def test_control_characters_from_logs_are_cleaned(client):
    a = {**copy.deepcopy(load_alerts()[0]), "title": "raro\x00\x1b[31m título"}
    a["entities"]["user.name"] = ["dep\x00loy"]
    iid = client.post("/api/ingest/sentinelsoc", json=a, headers=h("ingest")).json()["incident"]
    i = client.get(f"/api/incidents/{iid}").json()["incident"]
    assert "\x00" not in i["title"] and i["entities"]["usuario"] == ["dep loy"]


def test_state_machine_and_closing_rules(client):
    iid = new(client)
    assert status(client, iid, "contenido").status_code == 409
    assert status(client, iid, "descartado").status_code == 422          # necesita comentario
    for to in ("en_analisis", "contenido", "erradicado", "recuperado"):
        assert status(client, iid, to).status_code == 200
    assert status(client, iid, "cerrado").status_code == 409             # falta causa raíz
    client.patch(f"/api/incidents/{iid}", json={"root_cause": "Contraseña débil en un equipo"}, headers=h("laura"))
    assert status(client, iid, "cerrado").json()["closed_at"]
    names = [e["name"] for e in client.get(f"/api/incidents/{iid}").json()["evidence"]]
    assert len(names) == 2 and all("informe-final" in n for n in names)
    assert client.patch(f"/api/incidents/{iid}", json={"severity": "baja"}, headers=h("laura")).status_code == 409
    assert up(client, iid).status_code == 409
    assert status(client, iid, "en_analisis").status_code == 422         # reabrir necesita comentario
    assert status(client, iid, "en_analisis", comment="Apareció otro equipo afectado").json()["closed_at"] is None
    assert client.get("/api/verify").json()["ok"]


def test_cannot_close_with_altered_evidence(client):
    iid = new(client)
    ev = up(client, iid).json()
    for to in ("en_analisis", "contenido", "erradicado", "recuperado"):
        status(client, iid, to)
    client.patch(f"/api/incidents/{iid}", json={"root_cause": "Contraseña débil en un equipo"}, headers=h("camila"))
    f = client.root / "ev" / ev["sha256"][:2] / ev["sha256"]
    f.write_bytes(b"alterado")
    assert client.get(f"/api/evidence/{ev['id']}/download", headers=h("camila")).status_code == 409
    r = status(client, iid, "cerrado")
    assert r.status_code == 409 and "cadena de custodia" in r.json()["detail"]
    f.write_bytes(b"hola")
    assert status(client, iid, "cerrado").status_code == 200


def test_download_is_exact_logged_and_safe(client):
    iid = new(client)
    data = bytes(range(256))
    ev = up(client, iid, name="..\\..\\x\r\nSet-Cookie: a=b.html", data=data).json()
    assert "/" not in ev["name"] and "\\" not in ev["name"] and "\n" not in ev["name"]
    r = client.get(f"/api/evidence/{ev['id']}/download", headers=h("laura"))
    assert r.content == data and r.headers["content-type"] == "application/octet-stream"
    assert r.headers["content-disposition"].startswith("attachment") and "set-cookie" not in r.headers
    last = client.get(f"/api/incidents/{iid}").json()["custody"][-1]
    assert (last["action"], last["actor"], last["evidence"]) == ("evidencia_accedida", "laura", ev["id"])


def test_custody_transfer_rules(client):
    ev = up(client, new(client)).json()
    def give(who, to):
        return client.post(f"/api/evidence/{ev['id']}/transfer", json={"to": to, "reason": "análisis"}, headers=h(who)).status_code
    assert give("laura", "laura") == 403 and give("camila", "camila") == 422 and give("camila", "pepe") == 422
    assert give("camila", "laura") == 200 and give("camila", "laura") == 403
    assert client.get("/api/verify").json()["ok"]


def test_input_validation(client):
    iid = new(client)
    def note(**kw):
        return client.post(f"/api/incidents/{iid}/notes", headers=h("camila"), json={"kind": "hallazgo", "text": "algo pasó", **kw}).status_code
    assert note() == 201
    assert note(kind="otro") == 422 and note(occurred_at="2999-01-01T00:00:00Z") == 422 and note(occurred_at="2026-01-01") == 422
    assert note(text="nulo \x00 aquí") == 422
    assert up(client, iid, data=b"").status_code == 413 and up(client, iid, source="informe").status_code == 422
    assert client.post(f"/api/incidents/{iid}/evidence", headers=h("camila"),
                       json={"name": "x", "source": "yy", "content_b64": "%%%"}).status_code == 422
    assert client.patch(f"/api/incidents/{iid}", json={"owner": "pepe"}, headers=h("camila")).status_code == 422
    assert client.patch(f"/api/incidents/{iid}", json={}, headers=h("camila")).status_code == 422
    assert client.get("/api/incidents/999").status_code == 404
    assert safe_name("../..") == "evidencia" and safe_name("C:\\x\\foto.png") == "foto.png"


def test_personal_data_sets_a_deadline(client):
    iid = new(client)
    r = client.patch(f"/api/incidents/{iid}", json={"personal_data": True}, headers=h("camila")).json()
    assert r["sic_deadline"] > r["created_at"][:10]
