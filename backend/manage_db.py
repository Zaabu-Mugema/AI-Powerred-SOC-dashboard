"""Provision and operate the lab cluster as the current Windows user."""
import argparse
from tempfile import NamedTemporaryFile
from pathlib import Path
import secrets
import subprocess

from psycopg import sql
from app.db import ROOT, connection, read_secret

BIN = ROOT / "pgsql" / "bin"
DATA = ROOT / "data"


def create_secret(role):
    import win32crypt
    path = ROOT / (role + ".dpapi")
    if not path.exists():
        with path.open("xb") as file:
            file.write(win32crypt.CryptProtectData(secrets.token_urlsafe(36).encode(),
                       "SOC PostgreSQL " + role, None, None, None, 1))


def ctl(*args, check=True):
    return subprocess.run([BIN / "pg_ctl.exe", "-D", DATA, *args], check=check).returncode


def start():
    if not (DATA / "PG_VERSION").exists():
        raise SystemExit("Run manage_db.py init first")
    if ctl("status",check=False):
        ctl("-w", "-l", ROOT / "postgres.log", "start")


def setup():
    if not (DATA / "PG_VERSION").exists():
        create_secret("soc_owner")
        with NamedTemporaryFile(mode="w", dir=ROOT, delete_on_close=False) as secret:
            secret.write(read_secret("soc_owner")+"\n")
            secret.close()
            subprocess.run([BIN / "initdb.exe", "-D", DATA, "--username=soc_owner",
                "--auth=scram-sha-256", "--encoding=UTF8", "--locale=C",
                "--pwfile="+secret.name], check=True)
        with (DATA / "postgresql.conf").open("a",encoding="ascii") as conf:
            conf.write("\nlisten_addresses = '127.0.0.1'\nport = 5432\npassword_encryption = 'scram-sha-256'\n")
    start()
    with connection("soc_owner","postgres",autocommit=True) as c:
        if not c.execute("SELECT 1 FROM pg_roles WHERE rolname='soc_api'").fetchone():
            create_secret("soc_api")
            c.execute(sql.SQL("CREATE ROLE soc_api LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD {}")
                      .format(sql.Literal(read_secret("soc_api"))))
        if not c.execute("SELECT 1 FROM pg_database WHERE datname='soc_dashboard'").fetchone():
            c.execute("CREATE DATABASE soc_dashboard OWNER soc_owner")
        c.execute("REVOKE ALL ON DATABASE soc_dashboard FROM PUBLIC")
        c.execute("GRANT CONNECT ON DATABASE soc_dashboard TO soc_api")
        c.execute("ALTER ROLE soc_api IN DATABASE soc_dashboard SET search_path TO soc,pg_catalog")
    with connection("soc_owner") as c:
        c.execute(Path(__file__).with_name("schema.sql").read_text(encoding="utf8"))
    with connection() as c:
        print(c.execute("SELECT current_database(),current_user,count(*) FROM soc.alerts").fetchone())


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("action",choices=["init","start","stop","status"])
    action = parser.parse_args().action
    if action == "init":
        setup()
    elif action == "start":
        start()
    elif action == "stop":
        ctl("-m","fast","-w","stop")
    else:
        ctl("status")
