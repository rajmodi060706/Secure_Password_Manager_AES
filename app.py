import os
import sqlite3
import secrets
import string
import io
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, flash, session, send_file
from cryptography.fernet import Fernet, InvalidToken
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
import base64

APP_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(APP_DIR, "vault.db")
SALT_PATH = os.path.join(APP_DIR, "vault.salt")
ITERATIONS = 600_000

app = Flask(__name__)
app.secret_key = os.environ.get("SPM_FLASK_SECRET", secrets.token_hex(32))
# The encryption key is kept only in server memory while the vault is unlocked.
# Restarting the app automatically locks the vault again.
UNLOCKED_KEYS = {}

def connect_db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con

def initialize():
    with connect_db() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS settings (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            master_hash TEXT NOT NULL
        )""")
        con.execute("""CREATE TABLE IF NOT EXISTS entries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            site_enc TEXT NOT NULL,
            username_enc TEXT NOT NULL,
            password_enc TEXT NOT NULL,
            notes_enc TEXT NOT NULL DEFAULT ''
        )""")

def vault_exists():
    with connect_db() as con:
        return con.execute("SELECT 1 FROM settings WHERE id=1").fetchone() is not None

def get_salt():
    if not os.path.exists(SALT_PATH):
        with open(SALT_PATH, "wb") as f:
            f.write(os.urandom(16))
    with open(SALT_PATH, "rb") as f:
        return f.read()

def derive_key(master_password):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=get_salt(),
        iterations=ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(master_password.encode("utf-8")))

def cipher():
    sid = session.get("sid")
    key = UNLOCKED_KEYS.get(sid)
    if not key:
        return None
    return Fernet(key)

def encrypt(value):
    return cipher().encrypt((value or "").encode("utf-8")).decode("ascii")

def decrypt(value):
    return cipher().decrypt(value.encode("ascii")).decode("utf-8")

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not cipher():
            flash("Please unlock your vault first.", "warning")
            return redirect(url_for("unlock" if vault_exists() else "setup"))
        return fn(*args, **kwargs)
    return wrapper

@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    return response

@app.route("/")
def index():
    if not vault_exists():
        return redirect(url_for("setup"))
    if not cipher():
        return redirect(url_for("unlock"))
    return redirect(url_for("dashboard"))

@app.route("/setup", methods=["GET", "POST"])
def setup():
    if vault_exists():
        return redirect(url_for("unlock"))
    if request.method == "POST":
        master = request.form.get("master_password", "")
        confirm = request.form.get("confirm_password", "")
        if len(master) < 12:
            flash("Use a master password with at least 12 characters.", "danger")
        elif master != confirm:
            flash("Passwords do not match.", "danger")
        else:
            key = derive_key(master)
            with connect_db() as con:
                con.execute("INSERT INTO settings (id, master_hash) VALUES (1, ?)",
                            (generate_password_hash(master),))
            session["sid"] = secrets.token_urlsafe(32)
            UNLOCKED_KEYS[session["sid"]] = key
            flash("Vault created. Keep your master password safe; it cannot be recovered.", "success")
            return redirect(url_for("dashboard"))
    return render_template("setup.html")

@app.route("/unlock", methods=["GET", "POST"])
def unlock():
    if not vault_exists():
        return redirect(url_for("setup"))
    if request.method == "POST":
        master = request.form.get("master_password", "")
        with connect_db() as con:
            row = con.execute("SELECT master_hash FROM settings WHERE id=1").fetchone()
        if row and check_password_hash(row["master_hash"], master):
            session["sid"] = secrets.token_urlsafe(32)
            UNLOCKED_KEYS[session["sid"]] = derive_key(master)
            flash("Vault unlocked.", "success")
            return redirect(url_for("dashboard"))
        flash("Incorrect master password.", "danger")
    return render_template("unlock.html")

@app.route("/dashboard")
@login_required
def dashboard():
    search = request.args.get("q", "").strip().lower()
    items = []
    with connect_db() as con:
        rows = con.execute("SELECT * FROM entries ORDER BY id DESC").fetchall()
    for row in rows:
        try:
            item = {
                "id": row["id"],
                "site": decrypt(row["site_enc"]),
                "username": decrypt(row["username_enc"]),
                "password": decrypt(row["password_enc"]),
                "notes": decrypt(row["notes_enc"]) if row["notes_enc"] else "",
            }
        except (InvalidToken, ValueError):
            continue
        if not search or search in item["site"].lower() or search in item["username"].lower():
            items.append(item)
    return render_template("dashboard.html", items=items, search=search)

@app.route("/add", methods=["GET", "POST"])
@login_required
def add_entry():
    if request.method == "POST":
        site = request.form.get("site", "").strip()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        notes = request.form.get("notes", "").strip()
        if not site or not username or not password:
            flash("Website, username/email, and password are required.", "danger")
        else:
            with connect_db() as con:
                con.execute("INSERT INTO entries (site_enc, username_enc, password_enc, notes_enc) VALUES (?, ?, ?, ?)",
                            (encrypt(site), encrypt(username), encrypt(password), encrypt(notes)))
            flash("Credential saved with encryption.", "success")
            return redirect(url_for("dashboard"))
    return render_template("entry_form.html", mode="Add", item=None)

@app.route("/edit/<int:entry_id>", methods=["GET", "POST"])
@login_required
def edit_entry(entry_id):
    with connect_db() as con:
        row = con.execute("SELECT * FROM entries WHERE id=?", (entry_id,)).fetchone()
    if not row:
        flash("Entry not found.", "danger")
        return redirect(url_for("dashboard"))
    item = {"id": row["id"], "site": decrypt(row["site_enc"]), "username": decrypt(row["username_enc"]),
            "password": decrypt(row["password_enc"]), "notes": decrypt(row["notes_enc"]) if row["notes_enc"] else ""}
    if request.method == "POST":
        site = request.form.get("site", "").strip()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        notes = request.form.get("notes", "").strip()
        if not site or not username or not password:
            flash("Website, username/email, and password are required.", "danger")
        else:
            with connect_db() as con:
                con.execute("UPDATE entries SET site_enc=?, username_enc=?, password_enc=?, notes_enc=? WHERE id=?",
                            (encrypt(site), encrypt(username), encrypt(password), encrypt(notes), entry_id))
            flash("Entry updated.", "success")
            return redirect(url_for("dashboard"))
    return render_template("entry_form.html", mode="Edit", item=item)

@app.route("/delete/<int:entry_id>", methods=["POST"])
@login_required
def delete_entry(entry_id):
    with connect_db() as con:
        con.execute("DELETE FROM entries WHERE id=?", (entry_id,))
    flash("Entry deleted.", "success")
    return redirect(url_for("dashboard"))

@app.route("/generate")
@login_required
def generate_password():
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    generated = "".join(secrets.choice(alphabet) for _ in range(20))
    return {"password": generated}

@app.route("/lock")
def lock():
    sid = session.pop("sid", None)
    if sid:
        UNLOCKED_KEYS.pop(sid, None)
    session.clear()
    flash("Vault locked.", "success")
    return redirect(url_for("unlock" if vault_exists() else "setup"))

@app.route("/export-pdf")
@login_required
def export_pdf():
    # This intentionally exports only a safe inventory, not actual passwords.
    # Avoid creating an unencrypted document containing credentials.
    from reportlab.lib.pagesizes import A4
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import cm
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, rightMargin=1.5*cm, leftMargin=1.5*cm)
    styles = getSampleStyleSheet()
    story = [Paragraph("Secure Password Manager — Vault Inventory", styles["Title"]),
             Spacer(1, 10),
             Paragraph("For safety, this PDF lists website and username only. Passwords and notes are not exported.", styles["BodyText"]),
             Spacer(1, 14)]
    data = [["Website / Service", "Username / Email"]]
    with connect_db() as con:
        rows = con.execute("SELECT * FROM entries ORDER BY id").fetchall()
    for row in rows:
        data.append([decrypt(row["site_enc"]), decrypt(row["username_enc"])])
    table = Table(data, colWidths=[8*cm, 8*cm], repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#17324d")),
        ("TEXTCOLOR", (0,0), (-1,0), colors.white),
        ("GRID", (0,0), (-1,-1), 0.5, colors.grey),
        ("PADDING", (0,0), (-1,-1), 7),
        ("VALIGN", (0,0), (-1,-1), "TOP"),
    ]))
    story.append(table)
    doc.build(story)
    buffer.seek(0)
    return send_file(buffer, as_attachment=True, download_name="vault_inventory.pdf", mimetype="application/pdf")

initialize()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
