"""Genera secretos aleatorios para el laboratorio local (una sola vez) en un volumen de Docker.

Así `docker compose up` funciona sin contraseñas fijas en el repositorio. Ver los tokens de analista:
    docker compose exec api cat /run/lab-secrets/analysts
"""
import os
import secrets
import sys
from pathlib import Path


def main(directory: str) -> int:
    d = Path(directory)
    d.mkdir(parents=True, exist_ok=True)
    files = {
        "ingest": lambda: secrets.token_urlsafe(32),        # lo usa SentinelSOC (o el laboratorio) para enviar alertas
        "analysts": lambda: f"camila={secrets.token_urlsafe(24)},laura={secrets.token_urlsafe(24)}",
        "custody_key": lambda: secrets.token_hex(32),       # sella cada entrada de la cadena de custodia (HMAC)
    }
    for name, make in files.items():
        p = d / name
        if not p.exists():
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(make())
            print(f"generado {p}")
        else:
            print(f"ya existe {p}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1] if len(sys.argv) > 1 else "/run/lab-secrets"))
