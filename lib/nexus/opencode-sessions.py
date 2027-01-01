# The sessions of one sandboxed opencode run, added to the user's own database (engine-files.js).
#   read <db>         in the sandbox: prints the rows as JSON, one a line
#   add <db> <folder> outside it, with those lines on stdin. Exit 3: <db> isn't there or can't take them
#
# The AI can write the first database, so nothing is taken over but a conversation: no permissions, no
# commands of a project, no logins, and only sessions in <folder>. What is there already is left as it is.
import json
import os
import re
import sqlite3
import sys

MAX = 100000
TABLES = ["project", "session", "message", "part", "session_message", "todo"]
SESSION = {"id", "project_id", "parent_id", "slug", "directory", "path", "title", "version", "summary_additions", "summary_deletions",
           "summary_files", "cost", "tokens_input", "tokens_output", "tokens_reasoning", "tokens_cache_read", "tokens_cache_write",
           "agent", "model", "time_created", "time_updated"}
ID = re.compile(r"[A-Za-z0-9_-]{1,80}\Z")


def read(db):
    c = sqlite3.connect(db, timeout=5)
    c.row_factory = sqlite3.Row
    c.execute("pragma trusted_schema=off")
    have = {r[0] for r in c.execute("select name from sqlite_master where type='table'")}
    for t in TABLES:
        for r in c.execute('select * from "%s" limit %d' % (t, MAX)) if t in have else []:
            print(json.dumps([t, {k: r[k] for k in r.keys() if isinstance(r[k], (str, int, float, type(None)))}]))


def text(s, n):
    return "".join(x for x in str(s) if x.isprintable())[:n]


def rules(s):  # of a session's permissions only those that refuse
    try:
        return json.dumps([r for r in json.loads(s) if isinstance(r, dict) and r.get("action") == "deny"]) if s else None
    except (ValueError, TypeError):
        return None


def under(p, d):
    return isinstance(p, str) and os.path.isabs(p) and (os.path.normpath(p) + "/").startswith(d.rstrip("/") + "/")


def part(row, folder):  # /undo writes the files that are named here
    try:
        d = json.loads(row["data"])
    except (KeyError, ValueError, TypeError):
        return False
    return isinstance(d, dict) and (d.get("type") != "patch" or isinstance(d.get("files"), list) and all(under(f, folder) for f in d["files"]))


def add(db, folder):
    rows = {t: [] for t in TABLES}
    for line in sys.stdin:
        t, r = json.loads(line)
        if t in rows and isinstance(r, dict):
            rows[t].append(r)
    if not rows["session"]:
        return
    if not os.path.isfile(db):
        sys.exit(3)
    c = sqlite3.connect(db, timeout=5, isolation_level=None)
    cols = {t: [x[1] for x in c.execute('pragma table_info("%s")' % t)] for t in TABLES}
    if not cols["session"] or not cols["project"]:
        sys.exit(3)

    def put(t, r):
        k = [x for x in cols[t] if x in r]
        c.execute('insert or ignore into "%s"(%s) values(%s)' % (t, ",".join('"%s"' % x for x in k), ",".join("?" * len(k))), [r[x] for x in k])

    c.execute("begin immediate")
    try:
        new, projects = set(), {r.get("id"): r for r in rows["project"]}
        mine = [r for r in rows["session"] if ID.match(str(r.get("id"))) and ID.match(str(r.get("project_id"))) and under(r.get("directory"), folder)]
        mine = [r for r in mine if not c.execute("select 1 from session where id=?", [r["id"]]).fetchone()]
        ids = {r["id"] for r in mine}
        for r in mine:
            p = r["project_id"]
            if not c.execute("select 1 from project where id=?", [p]).fetchone():
                w = projects.get(p, {})
                tree = w.get("worktree") if under(folder, str(w.get("worktree"))) else folder
                put("project", {"id": p, "worktree": tree, "vcs": "git" if w.get("vcs") == "git" else None, "time_created": r["time_created"], "time_updated": r["time_updated"], "sandboxes": "[]"})
            s = {k: v for k, v in r.items() if k in SESSION}
            s["title"] = text(s.get("title"), 300)
            s["slug"] = s["slug"] if ID.match(str(s.get("slug"))) else "session"
            s["parent_id"] = s["parent_id"] if s.get("parent_id") in ids else None
            if "path" in s and (str(s["path"]).startswith("/") or ".." in str(s["path"]).split("/")):
                s["path"] = None
            if "permission" in cols["session"]:
                s["permission"] = rules(r.get("permission"))
            put("session", s)
            new.add(r["id"])
        for t in TABLES[2:]:
            for r in rows[t]:
                if r.get("session_id") in new and cols[t] and (t != "part" or part(r, folder)):
                    put(t, r)
        c.execute("commit")
    except sqlite3.Error:
        c.execute("rollback")
        raise


if __name__ == "__main__":
    if sys.argv[1] == "read":
        read(sys.argv[2])
    else:
        try:
            add(sys.argv[2], sys.argv[3])
        except sqlite3.Error as e:
            print(e, file=sys.stderr)
            sys.exit(3)
