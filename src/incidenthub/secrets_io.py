"""Lectura de secretos: variable NAME o archivo NAME_FILE (volumen de Docker). Nunca en el repositorio."""
from __future__ import annotations

import os
from pathlib import Path


def secret(name: str) -> str:
    if os.environ.get(name):
        return os.environ[name]
    p = os.environ.get(f"{name}_FILE")
    return Path(p).read_text(encoding="utf-8").strip() if p and Path(p).exists() else ""


def pairs(raw: str, min_len: int = 16) -> dict[str, str]:
    """"nombre=token,nombre2=token2" → {token: nombre}; ignora tokens cortos."""
    out = {}
    for pair in filter(None, (x.strip() for x in raw.split(","))):
        name, _, tok = pair.partition("=")
        if name.strip() and len(tok.strip()) >= min_len:
            out[tok.strip()] = name.strip()
    return out


def bearer(authorization: str | None) -> str:
    return authorization[7:].strip() if authorization and authorization[:7].lower() == "bearer " else ""
