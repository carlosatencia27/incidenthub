import pytest

from incidenthub.custody import Anchors, Store, new_entry, sha256, verify

KEY = b"k" * 32


def chain(n=4):
    out = []
    out.append(new_entry(None, KEY, incident=1, action="incidente_creado", actor="camila", detail={"code": "INC-1"}))
    for i in range(n - 1):
        out.append(new_entry(out[-1], KEY, incident=1, action="nota", actor="laura", detail={"text": f"ñ {i}"}))
    return out


def check(entries, key=KEY, anchors=(), evidence=(), files=None, incidents=None):
    return verify(entries, list(evidence), (files or {}).get, key, list(anchors), incidents)


def test_clean_chain_is_ok_and_empty_chain_too():
    assert check(chain()).ok and check([]).ok


def test_another_key_invalidates_every_seal():
    r = check(chain(), key=b"x" * 32)
    assert r.codes == {"firma_invalida"} and len(r.problems) == 4


@pytest.mark.parametrize("field,value", [("actor", "otra"), ("ts", "2020-01-01"), ("detail", {"text": "x"}), ("incident", 9),
                                         ("evidence", 3), ("action", "estado")])
def test_every_field_is_protected(field, value):
    c = chain()
    c[1][field] = value
    assert "entrada_alterada" in check(c).codes


def test_first_entry_cannot_be_dropped():
    assert check(chain()[1:]).codes == {"cadena_rota"}


def test_truncation_needs_an_anchor():
    c = chain()
    a = {"ts": c[-1]["ts"], "seq": c[-1]["seq"], "hash": c[-1]["hash"]}
    assert check(c, anchors=[a]).ok
    assert check(c[:-1], anchors=[a]).codes == {"ancla_no_coincide"}
    assert check(c[:-1]).ok   # límite conocido: sin ancla posterior no hay forma de saberlo


def test_unknown_action_is_rejected():
    with pytest.raises(ValueError):
        new_entry(None, KEY, incident=1, action="borrar_todo", actor="x")


def test_store_is_content_addressed_and_blocks_paths(tmp_path):
    s = Store(tmp_path / "ev")
    d = s.put(b"hola")
    assert d == sha256(b"hola") and s.read_verified(d) == b"hola" and s.put(b"hola") == d
    s.path(d).write_bytes(b"chao")
    assert s.read(d) == b"chao" and s.read_verified(d) is None
    assert s.read("../../secreto") is None
    with pytest.raises(ValueError):
        s.path("../../secreto")


def test_damaged_anchor_file_is_reported(tmp_path):
    a, c = Anchors(tmp_path / "a" / "anchors.jsonl"), chain()
    assert a.load() == []
    a.add(c[-1])
    assert check(c, anchors=a.load()).ok
    a.path.write_text("esto no es un ancla\n", encoding="utf-8")
    assert check(c, anchors=a.load()).codes == {"ancla_no_coincide"}
