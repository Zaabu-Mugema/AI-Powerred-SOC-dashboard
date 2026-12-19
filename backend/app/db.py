"""Local PostgreSQL connections, always using the restricted app role."""
from contextlib import contextmanager
import os
from pathlib import Path

import psycopg
from psycopg.rows import dict_row

ROOT = Path(os.environ.get("LOCALAPPDATA", ".")) / "SocLabBackend" / "pg18"


def read_secret(role):
    import win32crypt
    value = (ROOT / (role + ".dpapi")).read_bytes()
    return win32crypt.CryptUnprotectData(value, None, None, None, 1)[1].decode()


def connection(user="soc_api", dbname="soc_dashboard", **options):
    return psycopg.connect(host="127.0.0.1", port=5432, dbname=dbname, user=user,
        password=read_secret(user), connect_timeout=4, sslmode="disable",
        application_name="soc_lab", row_factory=dict_row,
        options="-c timezone=UTC -c statement_timeout=15000 -c lock_timeout=3000", **options)


@contextmanager
def database():
    from fastapi import HTTPException
    try:
        with connection() as conn:
            yield conn
    except (OSError, psycopg.Error) as exc:
        raise HTTPException(503, "PostgreSQL unavailable. Run python manage_db.py start.") from exc
