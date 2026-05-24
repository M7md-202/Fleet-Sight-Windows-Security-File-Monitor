"""Fleet-wide FIM policy (watch paths, ignored extensions) persisted in SQLite."""

from __future__ import annotations



import json

from datetime import datetime



from sqlalchemy.orm import Session



from models import FimGlobalPolicy



POLICY_ROW_ID = 1



DEFAULT_IGNORE_EXTENSIONS = [".tmp", ".log", ".temp", ".bak", ".swp"]





def default_policy_dict() -> dict:

    return {"watch_paths": [], "ignore_extensions": list(DEFAULT_IGNORE_EXTENSIONS)}





def _parse_json_list(raw: str | None, fallback: list[str]) -> list[str]:

    if not raw:

        return list(fallback)

    try:

        data = json.loads(raw)

        if isinstance(data, list):

            return [str(x).strip() for x in data if str(x).strip()]

    except Exception:

        pass

    return list(fallback)





def load_policy_dict(db: Session) -> dict:

    row = db.get(FimGlobalPolicy, POLICY_ROW_ID)

    if not row:

        return default_policy_dict()

    return {

        "watch_paths": _parse_json_list(row.watch_paths, []),

        "ignore_extensions": _parse_json_list(row.ignore_extensions, DEFAULT_IGNORE_EXTENSIONS),

    }





def ensure_policy_row(db: Session) -> FimGlobalPolicy:

    row = db.get(FimGlobalPolicy, POLICY_ROW_ID)

    if row is None:

        d = default_policy_dict()

        row = FimGlobalPolicy(

            id=POLICY_ROW_ID,

            watch_paths=json.dumps(d["watch_paths"]),

            ignore_extensions=json.dumps(d["ignore_extensions"]),

            updated_at=datetime.utcnow(),

        )

        db.add(row)

        db.commit()

        db.refresh(row)

    return row





def save_policy_dict(db: Session, watch_paths: list[str], ignore_extensions: list[str]) -> dict:

    row = ensure_policy_row(db)

    row.watch_paths = json.dumps(watch_paths)

    row.ignore_extensions = json.dumps(ignore_extensions)

    row.updated_at = datetime.utcnow()

    db.commit()

    db.refresh(row)

    return load_policy_dict(db)
