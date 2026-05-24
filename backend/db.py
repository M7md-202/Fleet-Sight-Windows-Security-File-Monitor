import os
from pathlib import Path
from sqlalchemy import create_engine, text, inspect
from sqlalchemy.orm import sessionmaker, DeclarativeBase

_BACKEND_DIR = Path(__file__).resolve().parent
_DEFAULT_SQLITE = "sqlite:///" + (_BACKEND_DIR / "monitor.db").as_posix()


def _database_url() -> str:
    env = os.environ.get("DATABASE_URL", "").strip()
    return env if env else _DEFAULT_SQLITE


DB_URL = _database_url()

_connect_args = {"check_same_thread": False} if DB_URL.startswith("sqlite") else {}
_engine_kwargs = {"connect_args": _connect_args} if _connect_args else {"pool_pre_ping": True}

engine = create_engine(DB_URL, **_engine_kwargs)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


class Base(DeclarativeBase):
    pass


def ensure_schema() -> None:
    """Add columns introduced after first deploy (SQLite)."""
    if not DB_URL.startswith("sqlite"):
        return
    try:
        inspector = inspect(engine)
        cols = {c["name"] for c in inspector.get_columns("agent_reports")}
    except Exception:
        return
    with engine.connect() as conn:
        if "alerts_detail" not in cols:
            conn.execute(text("ALTER TABLE agent_reports ADD COLUMN alerts_detail TEXT DEFAULT '[]'"))
            conn.commit()
        try:
            ucols = {c["name"] for c in inspector.get_columns("user_accounts")}
        except Exception:
            ucols = set()
        if ucols and "username" not in ucols:
            conn.execute(text("ALTER TABLE user_accounts ADD COLUMN username VARCHAR"))
            conn.commit()
            conn.execute(
                text(
                    "UPDATE user_accounts SET username = lower(substr(email, 1, "
                    "case when instr(email, '@') > 0 then instr(email, '@') - 1 else length(email) end)) "
                    "WHERE username IS NULL OR username = ''"
                )
            )
            conn.commit()
        try:
            dcols = {c["name"] for c in inspector.get_columns("monitored_devices")}
        except Exception:
            dcols = set()
        if dcols and "watched_folders" not in dcols:
            conn.execute(text("ALTER TABLE monitored_devices ADD COLUMN watched_folders TEXT DEFAULT '[]'"))
            conn.commit()
        if dcols and "display_name" not in dcols:
            conn.execute(text("ALTER TABLE monitored_devices ADD COLUMN display_name VARCHAR"))
            conn.commit()
            conn.execute(text("UPDATE monitored_devices SET display_name = hostname WHERE display_name IS NULL OR display_name = ''"))
            conn.commit()
