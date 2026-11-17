"""Per-asset analyst metadata: free-text notes, labels/tags and a watchlist. Keyed by the asset's primary identifier
(its IP where it has one, else its hostname) so it follows the asset across the console. No external side effects —
everything is stored locally and read back on the Asset 360 page and the watchlist."""
from datetime import datetime, timezone

from fastapi import APIRouter, Body, HTTPException, Request

from . import db

router = APIRouter()


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def ensure(c):
    c.executescript("""
    CREATE TABLE IF NOT EXISTS asset_notes (id INTEGER PRIMARY KEY AUTOINCREMENT, asset_key TEXT, label TEXT, body TEXT,
        author TEXT, created_at TEXT);
    CREATE INDEX IF NOT EXISTS ix_anotes_key ON asset_notes(asset_key);
    CREATE TABLE IF NOT EXISTS asset_tags (asset_key TEXT, tag TEXT, created_at TEXT, PRIMARY KEY (asset_key, tag));
    CREATE INDEX IF NOT EXISTS ix_atags_tag ON asset_tags(tag);
    CREATE TABLE IF NOT EXISTS asset_watch (asset_key TEXT PRIMARY KEY, label TEXT, note TEXT, added_by TEXT, added_at TEXT);
    """)


def _key(p):
    k = (p.get("key") or "").strip()
    if not k:
        raise HTTPException(400, "An asset key (IP or hostname) is required")
    return k


def _meta(c, key):
    ensure(c)
    return {"key": key,
            "notes": db.rows(c, "SELECT id, body, author, created_at FROM asset_notes WHERE asset_key=? ORDER BY created_at DESC, id DESC", (key,)),
            "tags": [r["tag"] for r in db.rows(c, "SELECT tag FROM asset_tags WHERE asset_key=? ORDER BY tag", (key,))],
            "watched": bool(c.execute("SELECT 1 FROM asset_watch WHERE asset_key=?", (key,)).fetchone())}


@router.get("/api/asset/meta")
def asset_meta(request: Request):
    key = _key(dict(request.query_params))
    with db.get_conn() as c:
        return _meta(c, key)


@router.post("/api/asset/notes")
def add_note(data: dict = Body(...)):
    key = _key(data)
    body = (data.get("body") or "").strip()
    if not body:
        raise HTTPException(400, "The note is empty")
    with db.get_conn() as c:
        ensure(c)
        c.execute("INSERT INTO asset_notes(asset_key, label, body, author, created_at) VALUES (?,?,?,?,?)",
                  (key, (data.get("label") or "").strip(), body[:4000], (data.get("author") or "You").strip()[:60], now()))
        return _meta(c, key)


@router.delete("/api/asset/notes/{note_id}")
def delete_note(note_id: int, request: Request):
    with db.get_conn() as c:
        ensure(c)
        row = c.execute("SELECT asset_key FROM asset_notes WHERE id=?", (note_id,)).fetchone()
        if not row:
            raise HTTPException(404, "No such note")
        c.execute("DELETE FROM asset_notes WHERE id=?", (note_id,))
        return _meta(c, row[0])


@router.post("/api/asset/tags")
def add_tag(data: dict = Body(...)):
    key = _key(data)
    tag = (data.get("tag") or "").strip()[:40]
    if not tag:
        raise HTTPException(400, "The tag is empty")
    with db.get_conn() as c:
        ensure(c)
        c.execute("INSERT OR IGNORE INTO asset_tags(asset_key, tag, created_at) VALUES (?,?,?)", (key, tag, now()))
        return _meta(c, key)


@router.delete("/api/asset/tags")
def delete_tag(request: Request):
    p = dict(request.query_params)
    key, tag = _key(p), (p.get("tag") or "").strip()
    with db.get_conn() as c:
        ensure(c)
        c.execute("DELETE FROM asset_tags WHERE asset_key=? AND tag=?", (key, tag))
        return _meta(c, key)


@router.put("/api/asset/watch")
def set_watch(data: dict = Body(...)):
    key = _key(data)
    with db.get_conn() as c:
        ensure(c)
        if data.get("on"):
            c.execute("""INSERT INTO asset_watch(asset_key, label, note, added_by, added_at) VALUES (?,?,?,?,?)
                         ON CONFLICT(asset_key) DO UPDATE SET label=excluded.label, note=excluded.note""",
                      (key, (data.get("label") or "").strip(), (data.get("note") or "").strip()[:200], (data.get("author") or "You").strip()[:60], now()))
        else:
            c.execute("DELETE FROM asset_watch WHERE asset_key=?", (key,))
        return _meta(c, key)


@router.get("/api/asset/watchlist")
def watchlist():
    """Watched assets, joined to the registry for live status (EDR, exposure, open crit/high) and tag counts."""
    with db.get_conn() as c:
        ensure(c)
        rows = db.rows(c, """SELECT w.asset_key, w.label, w.note, w.added_at,
            r.name, r.lobs, r.edr_status, r.exposed, r.crit, r.high,
            (SELECT COUNT(*) FROM asset_notes n WHERE n.asset_key=w.asset_key) notes,
            (SELECT GROUP_CONCAT(t.tag, ',') FROM asset_tags t WHERE t.asset_key=w.asset_key) tags
            FROM asset_watch w LEFT JOIN asset_registry r ON r.ip=w.asset_key ORDER BY w.added_at DESC""")
    for r in rows:
        r["tags"] = [t for t in (r["tags"] or "").split(",") if t]
    return {"rows": rows}


@router.get("/api/asset/tags/all")
def all_tags():
    """Every tag in use with how many assets carry it — for autocomplete and a tag cloud."""
    with db.get_conn() as c:
        ensure(c)
        return {"tags": db.rows(c, "SELECT tag, COUNT(*) n FROM asset_tags GROUP BY tag ORDER BY n DESC, tag")}
