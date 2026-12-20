import os, sqlite3, secrets
from functools import wraps
from flask import Flask, g, render_template, request, redirect, url_for, session, flash, abort
from werkzeug.security import generate_password_hash, check_password_hash

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.environ.get("INCIDENT_DB", os.path.join(BASE, "incident_log.db"))
STATUSES = ["New", "Investigating", "Contained", "Resolved", "Closed"]

app = Flask(__name__)
key_file = os.path.join(BASE, ".secret_key")
if not os.path.exists(key_file):
    with open(key_file, "w") as f: f.write(secrets.token_hex(32))
app.secret_key = open(key_file).read()
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db

@app.teardown_appcontext
def close_db(_):
    d = g.pop("db", None)
    if d: d.close()

def init_db():
    if os.path.exists(DB): return
    c = sqlite3.connect(DB)
    c.executescript(open(os.path.join(BASE, "schema.sql")).read())
    for n, e, p, r in [("Demo Admin", "admin@example.com", "admin123", "admin"),
                       ("Demo Analyst", "analyst@example.com", "analyst123", "analyst"),
                       ("Demo Manager", "manager@example.com", "manager123", "manager")]:
        c.execute("INSERT INTO users(name,email,password_hash,role) VALUES (?,?,?,?)", (n, e, generate_password_hash(p), r))
    c.executemany("INSERT INTO assets(name,type,owner) VALUES (?,?,?)",
                  [("Mail Server", "Server", "IT"), ("HR Database", "Database", "HR"), ("Web Portal", "Application", "Web Team")])
    c.commit(); c.close()


@app.before_request
def load_user():
    g.user = None
    if session.get("uid"):
        g.user = db().execute("SELECT * FROM users WHERE user_id=? AND is_active=1", (session["uid"],)).fetchone()
    if request.method == "POST":   # CSRF check on every form
        tok = session.get("csrf", "")
        if not tok or not secrets.compare_digest(tok, request.form.get("csrf", "")): abort(400)

@app.context_processor
def inject():
    if "csrf" not in session: session["csrf"] = secrets.token_hex(16)
    return dict(csrf=session["csrf"], user=g.user, STATUSES=STATUSES)

def need(roles=None):
    def deco(f):
        @wraps(f)
        def w(*a, **k):
            if not g.user: return redirect(url_for("login"))
            if roles and g.user["role"] not in roles: abort(403)
            return f(*a, **k)
        return w
    return deco


# ---- Function 1: log in with roles -------------------------------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = db().execute("SELECT * FROM users WHERE email=? AND is_active=1",
                         (request.form.get("email", "").strip().lower(),)).fetchone()
        if u and check_password_hash(u["password_hash"], request.form.get("password", "")):
            session.clear(); session["uid"] = u["user_id"]
            return redirect(url_for("incidents"))
        flash("Wrong email or password.")
    return render_template("login.html")

@app.route("/logout", methods=["POST"])
def logout():
    session.clear(); return redirect(url_for("login"))

@app.route("/users", methods=["GET", "POST"])
@need(["admin"])
def users():
    d = db()
    if request.method == "POST":
        f = request.form; email = f.get("email", "").strip().lower()
        if not f.get("name", "").strip() or "@" not in email or len(f.get("password", "")) < 8 or f.get("role") not in ("admin", "analyst", "manager"):
            flash("Fill every field. The password needs at least 8 characters.")
        elif d.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
            flash("That email already has an account.")
        else:
            d.execute("INSERT INTO users(name,email,password_hash,role) VALUES (?,?,?,?)",
                      (f["name"].strip(), email, generate_password_hash(f["password"]), f["role"]))
            d.commit(); flash("Account created.")
    return render_template("users.html", rows=d.execute("SELECT * FROM users ORDER BY role, name").fetchall())


# ---- Incident list -------------------------------------------------------------------
BASE_SQL = """SELECT i.*, c.name AS category, s.name AS severity, s.rank AS rank, a.name AS assignee, r.name AS reporter
              FROM incidents i LEFT JOIN categories c ON c.category_id=i.category_id
              LEFT JOIN severity_levels s ON s.severity_id=i.severity_id
              LEFT JOIN users a ON a.user_id=i.assigned_to LEFT JOIN users r ON r.user_id=i.reported_by"""

@app.route("/")
@need()
def incidents():
    status = request.args.get("status", ""); sql, args = BASE_SQL, []
    if status in STATUSES: sql += " WHERE i.status=?"; args.append(status)
    rows = db().execute(sql + " ORDER BY COALESCE(s.rank,0) DESC, i.date_detected DESC", args).fetchall()
    counts = {r["status"]: r["n"] for r in db().execute("SELECT status, COUNT(*) n FROM incidents GROUP BY status")}
    return render_template("incidents.html", rows=rows, status=status, counts=counts)


# ---- Function 2: log an incident -----------------------------------------------------
@app.route("/incidents/new", methods=["GET", "POST"])
@need(["analyst", "manager"])
def new_incident():
    d = db()
    if request.method == "POST":
        f = request.form
        title, desc, date = f.get("title", "").strip(), f.get("description", "").strip(), f.get("date_detected", "")
        if not (title and desc and date):
            flash("Title, description, and date detected are required.")
        else:
            iid = d.execute("INSERT INTO incidents(title,description,date_detected,detection_method,source,reported_by) VALUES (?,?,?,?,?,?)",
                            (title, desc, date, f.get("detection_method", "").strip(), f.get("source", "").strip(), g.user["user_id"])).lastrowid
            valid = {r[0] for r in d.execute("SELECT asset_id FROM assets")}
            ids = {int(x) for x in f.getlist("assets") if x.isdigit()} & valid
            if f.get("new_asset", "").strip():
                ids.add(d.execute("INSERT INTO assets(name,type) VALUES (?,?)",
                                  (f["new_asset"].strip(), f.get("new_asset_type", "").strip() or "Other")).lastrowid)
            for a in ids: d.execute("INSERT INTO incident_assets VALUES (?,?)", (iid, a))
            d.execute("INSERT INTO status_history(incident_id,old_status,new_status,changed_by) VALUES (?,NULL,'New',?)", (iid, g.user["user_id"]))
            d.commit(); flash("Incident logged. Next: classify it and assign an analyst.")
            return redirect(url_for("detail", iid=iid))
    return render_template("new.html", assets=d.execute("SELECT * FROM assets ORDER BY name").fetchall())


# ---- Incident page + Functions 3 and 4 --------------------------------------------
def load_incident(iid):
    row = db().execute(BASE_SQL + " WHERE i.incident_id=?", (iid,)).fetchone()
    if not row: abort(404)
    return row

@app.route("/incidents/<int:iid>")
@need()
def detail(iid):
    d = db(); i = load_incident(iid); me = g.user; closed = i["status"] == "Closed"
    return render_template("detail.html", i=i, closed=closed,
        assets=d.execute("SELECT a.* FROM assets a JOIN incident_assets x ON x.asset_id=a.asset_id WHERE x.incident_id=?", (iid,)).fetchall(),
        history=d.execute("SELECT h.*, u.name AS who FROM status_history h JOIN users u ON u.user_id=h.changed_by WHERE incident_id=? ORDER BY history_id DESC", (iid,)).fetchall(),
        categories=d.execute("SELECT * FROM categories").fetchall(),
        severities=d.execute("SELECT * FROM severity_levels ORDER BY rank").fetchall(),
        analysts=d.execute("SELECT * FROM users WHERE role='analyst' AND is_active=1 ORDER BY name").fetchall(),
        can_classify=not closed and me["role"] in ("analyst", "manager"),
        can_assign=not closed and me["role"] == "manager",
        can_status=not closed and (me["role"] == "manager" or (me["role"] == "analyst" and i["assigned_to"] == me["user_id"])))

def open_incident(iid):
    i = load_incident(iid)
    if i["status"] == "Closed":
        flash("Closed incidents are read-only."); return None
    return i

@app.route("/incidents/<int:iid>/classify", methods=["POST"])
@need(["analyst", "manager"])
def classify(iid):
    d = db()
    if open_incident(iid):
        c, s = request.form.get("category_id", ""), request.form.get("severity_id", "")
        if d.execute("SELECT 1 FROM categories WHERE category_id=?", (c,)).fetchone() and d.execute("SELECT 1 FROM severity_levels WHERE severity_id=?", (s,)).fetchone():
            d.execute("UPDATE incidents SET category_id=?, severity_id=?, updated_at=datetime('now') WHERE incident_id=?", (c, s, iid))
            d.commit(); flash("Classification saved.")
        else: flash("Choose a category and a severity.")
    return redirect(url_for("detail", iid=iid))

@app.route("/incidents/<int:iid>/assign", methods=["POST"])
@need(["manager"])
def assign(iid):
    d = db()
    if open_incident(iid):
        a = d.execute("SELECT * FROM users WHERE user_id=? AND role='analyst' AND is_active=1", (request.form.get("analyst_id", ""),)).fetchone()
        if a:
            d.execute("UPDATE incidents SET assigned_to=?, updated_at=datetime('now') WHERE incident_id=?", (a["user_id"], iid))
            d.commit(); flash(f"Assigned to {a['name']}.")
        else: flash("Choose an analyst.")
    return redirect(url_for("detail", iid=iid))

@app.route("/incidents/<int:iid>/status", methods=["POST"])
@need(["analyst", "manager"])
def set_status(iid):
    d = db(); i = open_incident(iid); new = request.form.get("status", "")
    if i:
        me = g.user
        if new not in STATUSES: flash("Unknown status.")
        elif not (me["role"] == "manager" or i["assigned_to"] == me["user_id"]): abort(403)
        elif new == "Closed" and me["role"] != "manager": flash("Only a manager can close an incident.")
        elif new == i["status"]: flash("The incident already has that status.")
        else:
            d.execute("UPDATE incidents SET status=?, updated_at=datetime('now') WHERE incident_id=?", (new, iid))
            d.execute("INSERT INTO status_history(incident_id,old_status,new_status,changed_by) VALUES (?,?,?,?)", (iid, i["status"], new, me["user_id"]))
            d.commit(); flash(f"Status changed to {new}.")
    return redirect(url_for("detail", iid=iid))


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=False)
