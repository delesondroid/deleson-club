import sqlite3
import datetime
from functools import wraps
from flask import (Flask, render_template, request, redirect,
                   url_for, session, flash, g)
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

DATABASE = "deleson.db"

import os
import secrets
from flask import abort

KEY_FILE = "secret.key"
if not os.path.exists(KEY_FILE):
    with open(KEY_FILE, "w") as f:
        f.write(secrets.token_hex(32))
with open(KEY_FILE) as f:
    app.secret_key = os.environ.get("SECRET_KEY") or f.read().strip()

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)


@app.before_request
def csrf_protect():
    if request.method == "POST":
        token = session.get("csrf_token")
        if not token or token != request.form.get("csrf_token"):
            abort(400)


@app.context_processor
def inject_csrf():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    return {"csrf_token": session["csrf_token"]}


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    return response


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DATABASE)
    db.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        full_name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'member',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    admin = db.execute("SELECT id FROM users WHERE email = ?",
                       ("admin@deleson.com",)).fetchone()
    if not admin:
        db.execute(
            "INSERT INTO users (full_name, email, password_hash, role) VALUES (?, ?, ?, ?)",
            ("Club Admin", "admin@deleson.com",
             generate_password_hash("Admin@123"), "admin"))
    db.execute("""CREATE TABLE IF NOT EXISTS facilities (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT UNIQUE NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS bookings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        facility_id INTEGER NOT NULL,
        booking_date TEXT NOT NULL,
        start_time TEXT NOT NULL,
        end_time TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'confirmed',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id),
        FOREIGN KEY (facility_id) REFERENCES facilities(id))""")
    for name in ("Football Pitch", "Tennis Court", "Basketball Court",
                 "Swimming Pool", "Gym Hall"):
        db.execute("INSERT OR IGNORE INTO facilities (name) VALUES (?)", (name,))
    db.commit()
    db.close()


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


@app.route("/")
def home():
    return redirect(url_for("dashboard" if "user_id" in session else "login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form["full_name"].strip()
        email = request.form["email"].strip().lower()
        password = request.form["password"]
        if not name or not email or len(password) < 8:
            flash("Fill in all fields. Password must be at least 8 characters.")
            return render_template("register.html")
        db = get_db()
        try:
            db.execute(
                "INSERT INTO users (full_name, email, password_hash) VALUES (?, ?, ?)",
                (name, email, generate_password_hash(password)))
            db.commit()
        except sqlite3.IntegrityError:
            flash("That email is already registered.")
            return render_template("register.html")
        flash("Account created. Please log in.")
        return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form["email"].strip().lower()
        password = request.form["password"]
        user = get_db().execute(
            "SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["name"] = user["full_name"]
            session["role"] = user["role"]
            return redirect(url_for("dashboard"))
        flash("Invalid email or password.")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    uid = session["user_id"]
    today = datetime.date.today().isoformat()
    stats = {}
    if session["role"] == "admin":
        stats["members"] = db.execute(
            "SELECT COUNT(*) FROM users WHERE role = 'member'").fetchone()[0]
        stats["upcoming"] = db.execute(
            """SELECT COUNT(*) FROM bookings
               WHERE status = 'confirmed' AND booking_date >= ?""",
            (today,)).fetchone()[0]
        stats["out"] = db.execute(
            "SELECT COUNT(*) FROM equipment_loans WHERE status = 'borrowed'"
        ).fetchone()[0]
        stats["money"] = db.execute(
            "SELECT COALESCE(SUM(amount), 0) FROM payments").fetchone()[0]
        stats["next"] = None
    else:
        stats["upcoming"] = db.execute(
            """SELECT COUNT(*) FROM bookings
               WHERE user_id = ? AND status = 'confirmed' AND booking_date >= ?""",
            (uid, today)).fetchone()[0]
        stats["out"] = db.execute(
            """SELECT COUNT(*) FROM equipment_loans
               WHERE user_id = ? AND status = 'borrowed'""",
            (uid,)).fetchone()[0]
        stats["money"] = db.execute(
            "SELECT COALESCE(SUM(amount), 0) FROM payments WHERE user_id = ?",
            (uid,)).fetchone()[0]
        stats["next"] = db.execute(
            """SELECT b.booking_date, b.start_time, b.end_time, f.name AS facility
               FROM bookings b JOIN facilities f ON f.id = b.facility_id
               WHERE b.user_id = ? AND b.status = 'confirmed' AND b.booking_date >= ?
               ORDER BY b.booking_date, b.start_time LIMIT 1""",
            (uid, today)).fetchone()
    return render_template("dashboard.html", stats=stats)


@app.route("/bookings")
@login_required
def bookings():
    db = get_db()
    query = """SELECT b.id, b.booking_date, b.start_time, b.end_time, b.status,
                      f.name AS facility, u.full_name AS member
               FROM bookings b
               JOIN facilities f ON f.id = b.facility_id
               JOIN users u ON u.id = b.user_id"""
    if session["role"] == "admin":
        rows = db.execute(
            query + " ORDER BY b.booking_date DESC, b.start_time").fetchall()
    else:
        rows = db.execute(
            query + " WHERE b.user_id = ? ORDER BY b.booking_date DESC, b.start_time",
            (session["user_id"],)).fetchall()
    return render_template("bookings.html", bookings=rows)


@app.route("/bookings/new", methods=["GET", "POST"])
@login_required
def new_booking():
    db = get_db()
    facilities = db.execute("SELECT * FROM facilities ORDER BY name").fetchall()
    if request.method == "POST":
        facility_id = request.form["facility_id"]
        booking_date = request.form["booking_date"]
        start = request.form["start_time"]
        end = request.form["end_time"]
        if not booking_date or not start or not end or end <= start:
            flash("Fill in all fields. End time must be after start time.")
            return render_template("new_booking.html", facilities=facilities)
        if booking_date < datetime.date.today().isoformat():
            flash("You cannot book a date in the past.")
            return render_template("new_booking.html", facilities=facilities)
        clash = db.execute(
            """SELECT id FROM bookings
               WHERE facility_id = ? AND booking_date = ? AND status = 'confirmed'
               AND start_time < ? AND end_time > ?""",
            (facility_id, booking_date, end, start)).fetchone()
        if clash:
            flash("That facility is already booked for that time. Choose another slot.")
            return render_template("new_booking.html", facilities=facilities)
        db.execute(
            """INSERT INTO bookings
               (user_id, facility_id, booking_date, start_time, end_time)
               VALUES (?, ?, ?, ?, ?)""",
            (session["user_id"], facility_id, booking_date, start, end))
        db.commit()
        flash("Booking confirmed.")
        return redirect(url_for("bookings"))
    return render_template("new_booking.html", facilities=facilities)


@app.route("/bookings/<int:booking_id>/cancel", methods=["POST"])
@login_required
def cancel_booking(booking_id):
    db = get_db()
    booking = db.execute(
        "SELECT * FROM bookings WHERE id = ?", (booking_id,)).fetchone()
    if booking and (booking["user_id"] == session["user_id"]
                    or session["role"] == "admin"):
        db.execute(
            "UPDATE bookings SET status = 'cancelled' WHERE id = ?", (booking_id,))
        db.commit()
        flash("Booking cancelled.")
    else:
        flash("You cannot cancel that booking.")
    return redirect(url_for("bookings"))


def init_equipment():
    db = sqlite3.connect(DATABASE)
    db.execute("""CREATE TABLE IF NOT EXISTS equipment (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT UNIQUE NOT NULL,
        total_qty INTEGER NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS equipment_loans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        equipment_id INTEGER NOT NULL,
        status TEXT NOT NULL DEFAULT 'borrowed',
        borrowed_at TEXT DEFAULT CURRENT_TIMESTAMP,
        returned_at TEXT,
        FOREIGN KEY (user_id) REFERENCES users(id),
        FOREIGN KEY (equipment_id) REFERENCES equipment(id))""")
    for name, qty in (("Footballs", 10), ("Tennis Rackets", 8),
                      ("Basketballs", 6), ("Swimming Goggles", 12),
                      ("Training Cones (sets)", 5)):
        db.execute(
            "INSERT OR IGNORE INTO equipment (name, total_qty) VALUES (?, ?)",
            (name, qty))
    db.commit()
    db.close()


@app.route("/equipment")
@login_required
def equipment():
    db = get_db()
    items = db.execute(
        """SELECT e.id, e.name, e.total_qty,
                  e.total_qty - (SELECT COUNT(*) FROM equipment_loans l
                                 WHERE l.equipment_id = e.id
                                 AND l.status = 'borrowed') AS available
           FROM equipment e ORDER BY e.name""").fetchall()
    loan_query = """SELECT l.id, l.status, l.borrowed_at, l.returned_at,
                           e.name AS item, u.full_name AS member
                    FROM equipment_loans l
                    JOIN equipment e ON e.id = l.equipment_id
                    JOIN users u ON u.id = l.user_id"""
    if session["role"] == "admin":
        loans = db.execute(loan_query + " ORDER BY l.id DESC").fetchall()
    else:
        loans = db.execute(
            loan_query + " WHERE l.user_id = ? ORDER BY l.id DESC",
            (session["user_id"],)).fetchall()
    return render_template("equipment.html", items=items, loans=loans)


@app.route("/equipment/add", methods=["POST"])
@login_required
def add_equipment():
    if session["role"] != "admin":
        flash("Only admins can add equipment.")
        return redirect(url_for("equipment"))
    name = request.form["name"].strip()
    try:
        qty = int(request.form["total_qty"])
    except ValueError:
        qty = 0
    if not name or qty < 1:
        flash("Enter a name and a quantity of at least 1.")
        return redirect(url_for("equipment"))
    db = get_db()
    try:
        db.execute("INSERT INTO equipment (name, total_qty) VALUES (?, ?)",
                   (name, qty))
        db.commit()
        flash("Equipment added.")
    except sqlite3.IntegrityError:
        flash("That item already exists.")
    return redirect(url_for("equipment"))


@app.route("/equipment/<int:item_id>/borrow", methods=["POST"])
@login_required
def borrow_equipment(item_id):
    db = get_db()
    item = db.execute(
        "SELECT * FROM equipment WHERE id = ?", (item_id,)).fetchone()
    if not item:
        flash("Item not found.")
        return redirect(url_for("equipment"))
    out = db.execute(
        """SELECT COUNT(*) FROM equipment_loans
           WHERE equipment_id = ? AND status = 'borrowed'""",
        (item_id,)).fetchone()[0]
    if out >= item["total_qty"]:
        flash("None of that item are available right now.")
    else:
        db.execute(
            "INSERT INTO equipment_loans (user_id, equipment_id) VALUES (?, ?)",
            (session["user_id"], item_id))
        db.commit()
        flash("Item borrowed. Please return it when you are done.")
    return redirect(url_for("equipment"))


@app.route("/equipment/loans/<int:loan_id>/return", methods=["POST"])
@login_required
def return_equipment(loan_id):
    db = get_db()
    loan = db.execute(
        "SELECT * FROM equipment_loans WHERE id = ?", (loan_id,)).fetchone()
    if (loan and loan["status"] == "borrowed"
            and (loan["user_id"] == session["user_id"]
                 or session["role"] == "admin")):
        db.execute(
            """UPDATE equipment_loans
               SET status = 'returned', returned_at = CURRENT_TIMESTAMP
               WHERE id = ?""", (loan_id,))
        db.commit()
        flash("Item returned.")
    else:
        flash("You cannot return that item.")
    return redirect(url_for("equipment"))

def init_payments():
    db = sqlite3.connect(DATABASE)
    db.execute("""CREATE TABLE IF NOT EXISTS payments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        amount REAL NOT NULL,
        method TEXT NOT NULL,
        reference TEXT,
        paid_on TEXT NOT NULL,
        recorded_by INTEGER NOT NULL,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id),
        FOREIGN KEY (recorded_by) REFERENCES users(id))""")
    db.commit()
    db.close()


@app.route("/payments")
@login_required
def payments():
    db = get_db()
    query = """SELECT p.id, p.amount, p.method, p.reference, p.paid_on,
                      u.full_name AS member, r.full_name AS recorder
               FROM payments p
               JOIN users u ON u.id = p.user_id
               JOIN users r ON r.id = p.recorded_by"""
    members = []
    if session["role"] == "admin":
        rows = db.execute(query + " ORDER BY p.paid_on DESC, p.id DESC").fetchall()
        members = db.execute(
            "SELECT id, full_name, email FROM users WHERE role = 'member' ORDER BY full_name"
        ).fetchall()
        total = db.execute("SELECT COALESCE(SUM(amount), 0) FROM payments").fetchone()[0]
    else:
        rows = db.execute(
            query + " WHERE p.user_id = ? ORDER BY p.paid_on DESC, p.id DESC",
            (session["user_id"],)).fetchall()
        total = db.execute(
            "SELECT COALESCE(SUM(amount), 0) FROM payments WHERE user_id = ?",
            (session["user_id"],)).fetchone()[0]
    return render_template("payments.html", payments=rows, members=members,
                           total=total, today=datetime.date.today().isoformat())


@app.route("/payments/add", methods=["POST"])
@login_required
def add_payment():
    if session["role"] != "admin":
        flash("Only admins can record payments.")
        return redirect(url_for("payments"))
    try:
        amount = float(request.form["amount"])
    except ValueError:
        amount = 0
    user_id = request.form["user_id"]
    method = request.form["method"]
    reference = request.form["reference"].strip()
    paid_on = request.form["paid_on"]
    if amount <= 0 or not paid_on or method not in ("Cash", "M-Pesa", "Bank"):
        flash("Enter a valid amount, date and payment method.")
        return redirect(url_for("payments"))
    db = get_db()
    db.execute(
        """INSERT INTO payments
           (user_id, amount, method, reference, paid_on, recorded_by)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (user_id, amount, method, reference, paid_on, session["user_id"]))
    db.commit()
    flash("Payment recorded.")
    return redirect(url_for("payments"))

AUDIT_LABELS = {
    "login": "Login",
    "register": "Registration",
    "new_booking": "Booking",
    "cancel_booking": "Cancel booking",
    "borrow_equipment": "Borrow equipment",
    "return_equipment": "Return equipment",
    "add_equipment": "Add equipment",
    "add_payment": "Record payment",
}


def init_audit():
    db = sqlite3.connect(DATABASE)
    db.execute("""CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        user_name TEXT,
        action TEXT NOT NULL,
        detail TEXT,
        ip TEXT,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    db.commit()
    db.close()


@app.after_request
def audit(response):
    try:
        if request.method != "POST" or request.endpoint not in AUDIT_LABELS:
            return response
        action = AUDIT_LABELS[request.endpoint]
        flashes = session.get("_flashes", [])
        detail = flashes[-1][1] if flashes else ""
        if response.status_code == 400:
            action, detail = "Blocked request", "Invalid or missing CSRF token"
        elif request.endpoint == "login" and not session.get("user_id"):
            action, detail = "Failed login", "Wrong email or password"
        elif response.status_code not in (301, 302, 303):
            return response
        elif request.endpoint == "login":
            detail = "Successful login"
        if request.endpoint in ("login", "register"):
            detail += " [" + request.form.get("email", "")[:100] + "]"
        db = get_db()
        db.execute(
            """INSERT INTO audit_log (user_id, user_name, action, detail, ip)
               VALUES (?, ?, ?, ?, ?)""",
            (session.get("user_id"), session.get("name"), action,
             detail, request.remote_addr))
        db.commit()
    except Exception:
        pass
    return response


@app.route("/audit")
@login_required
def audit_log():
    if session["role"] != "admin":
        abort(403)
    rows = get_db().execute(
        "SELECT * FROM audit_log ORDER BY id DESC LIMIT 200").fetchall()
    return render_template("audit.html", logs=rows)

if __name__ == "__main__":
    init_db()
    init_equipment()
    init_payments()
    init_audit()
    app.run(debug=True)