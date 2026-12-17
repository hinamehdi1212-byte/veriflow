"""
app.py  -  The main file of the Veriflow website (the "back end").

Run it with:   python app.py
Then open:     http://127.0.0.1:5000

Pages
  /                 Home page
  /register         Create a borrower account
  /login            Log in (borrowers and lenders)
  /verify           Borrower verification (details + ID + selfie)
  /verify/status    Borrower sees the status of the application
  /dashboard        Lender dashboard (only for lenders)
  /applications/N   Lender reviews one applicant
  /privacy /terms   Legal pages
"""
import csv
import io
import json
from datetime import datetime

from flask import (Flask, Response, abort, flash, g, jsonify, redirect,
                   render_template, request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

import db as database
import risk
import security
from config import Config

# A fixed fake hash so that "unknown email" and "wrong password" take the same time.
DUMMY_HASH = generate_password_hash("not-a-real-password")

BUSINESS_TYPES = [
    "Grocery / General store", "Tailoring / Garments", "Food stall / Restaurant",
    "Beauty parlour / Salon", "Mobile / Electronics shop", "Poultry / Dairy / Farming",
    "Online business", "Transport / Rickshaw", "Handicrafts", "Education / Tuition", "Other",
]


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)

    database.init_db(app)
    app.teardown_appcontext(database.close_db)
    app.before_request(security.check_csrf)
    app.after_request(security.add_security_headers)

    # ------------------------------------------------------------------ helpers
    @app.before_request
    def load_user():
        """Load the logged-in user (if any) and refresh the idle timer."""
        g.user = None
        if "user_id" in session:
            row = database.get_db().execute(
                "SELECT id, full_name, email, role FROM users WHERE id = ?", (session["user_id"],)
            ).fetchone()
            if row is None:
                session.clear()
            else:
                g.user = row
                session.permanent = True

    @app.context_processor
    def inject():
        return {"csrf_token": security.csrf_token, "user": g.get("user"), "year": datetime.now().year}

    @app.template_filter("pkr")
    def pkr(value):
        return f"PKR {int(value):,}"

    @app.template_filter("when")
    def when(value):
        try:
            return datetime.strptime(value, "%Y-%m-%d %H:%M:%S").strftime("%d %b %Y, %H:%M")
        except (TypeError, ValueError):
            return value or ""

    def audit(action, detail=""):
        database.log_action(session.get("user_id"), action, detail, request.remote_addr or "")

    # ------------------------------------------------------------------ public pages
    @app.route("/")
    def home():
        return render_template("home.html")

    @app.route("/privacy")
    def privacy():
        return render_template("privacy.html")

    @app.route("/terms")
    def terms():
        return render_template("terms.html")

    @app.route("/healthz")
    def healthz():
        return jsonify(status="ok")

    # ------------------------------------------------------------------ register / login
    @app.route("/register", methods=["GET", "POST"])
    @security.rate_limit("register", 10, 3600)
    def register():
        if g.user:
            return redirect(url_for("after_login"))
        form = {}
        if request.method == "POST":
            form = {
                "full_name": security.clean(request.form.get("full_name"), 80),
                "email": security.clean(request.form.get("email"), 120).lower(),
            }
            password = request.form.get("password", "")
            confirm = request.form.get("confirm", "")
            errors = []
            if len(form["full_name"]) < 3:
                errors.append("Please enter your full name.")
            if not security.EMAIL_RE.match(form["email"]):
                errors.append("Please enter a valid email address.")
            errors += security.password_problems(password, form["email"])
            if password != confirm:
                errors.append("The two passwords do not match.")
            if not request.form.get("agree"):
                errors.append("Please accept the Privacy Policy and Terms.")
            db = database.get_db()
            if not errors and db.execute("SELECT 1 FROM users WHERE email = ?", (form["email"],)).fetchone():
                errors.append("An account with this email already exists. Please log in.")
            if errors:
                for e in errors:
                    flash(e, "error")
            else:
                cur = db.execute(
                    "INSERT INTO users (full_name, email, password_hash, role, created_at) VALUES (?,?,?,?,?)",
                    (form["full_name"], form["email"], generate_password_hash(password), "borrower", database.now()),
                )
                db.commit()
                session.clear()                      # new session = no session-fixation
                session["user_id"] = cur.lastrowid
                session["role"] = "borrower"
                audit("register")
                flash("Welcome to Veriflow! Your account is ready.", "success")
                return redirect(url_for("verify"))
        return render_template("register.html", form=form)

    @app.route("/login", methods=["GET", "POST"])
    @security.rate_limit("login", 20, 300)
    def login():
        if g.user:
            return redirect(url_for("after_login"))
        email = ""
        if request.method == "POST":
            email = security.clean(request.form.get("email"), 120).lower()
            password = request.form.get("password", "")
            db = database.get_db()
            u = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
            generic = "Incorrect email or password."

            if u and u["locked_until"] and u["locked_until"] > database.now():
                flash("Too many wrong attempts. This account is locked for a few minutes.", "error")
            elif not check_password_hash(u["password_hash"] if u else DUMMY_HASH, password) or not u:
                if u:
                    fails = u["failed_logins"] + 1
                    locked = None
                    if fails >= app.config["MAX_FAILED_LOGINS"]:
                        from datetime import timedelta, timezone
                        locked = (datetime.now(timezone.utc) + timedelta(minutes=app.config["LOCK_MINUTES"])).strftime("%Y-%m-%d %H:%M:%S")
                        fails = 0
                    db.execute("UPDATE users SET failed_logins=?, locked_until=? WHERE id=?", (fails, locked, u["id"]))
                    db.commit()
                database.log_action(u["id"] if u else None, "login_failed", "", request.remote_addr or "")
                flash(generic, "error")
            else:
                db.execute("UPDATE users SET failed_logins=0, locked_until=NULL WHERE id=?", (u["id"],))
                db.commit()
                session.clear()
                session["user_id"] = u["id"]
                session["role"] = u["role"]
                audit("login")
                return redirect(url_for("after_login"))
        return render_template("login.html", email=email)

    @app.route("/after-login")
    @security.login_required()
    def after_login():
        if session.get("role") == "lender":
            return redirect(url_for("dashboard"))
        return redirect(url_for("verify_status"))

    @app.route("/logout", methods=["POST"])
    def logout():
        audit("logout")
        session.clear()
        flash("You have been logged out safely.", "info")
        return redirect(url_for("home"))

    # ------------------------------------------------------------------ borrower: verification
    @app.route("/verify", methods=["GET", "POST"])
    @security.login_required("borrower")
    @security.rate_limit("verify", 15, 3600)
    def verify():
        db = database.get_db()
        existing = db.execute("SELECT * FROM applications WHERE user_id = ?", (g.user["id"],)).fetchone()
        if existing and existing["status"] != "rejected":
            return redirect(url_for("verify_status"))

        form = {}
        if request.method == "POST":
            form = {k: security.clean(request.form.get(k), 600 if k == "business_idea" else 80)
                    for k in ("full_name", "cnic", "phone", "city", "business_type", "business_idea", "loan_amount")}
            errors = []
            if len(form["full_name"]) < 3:
                errors.append("Please enter your full name as written on your CNIC.")
            if not security.CNIC_RE.match(form["cnic"]):
                errors.append("CNIC must look like 42201-1234567-1.")
            phone = security.normalize_phone(form["phone"])
            if not security.PHONE_RE.match(phone):
                errors.append("Phone number must look like 0300-1234567.")
            if len(form["city"]) < 2:
                errors.append("Please enter your city.")
            if form["business_type"] not in BUSINESS_TYPES:
                errors.append("Please choose a business type.")
            if len(form["business_idea"]) < 20:
                errors.append("Please describe your business idea in at least 20 characters.")
            try:
                loan = int(form["loan_amount"])
                if not 5_000 <= loan <= 5_000_000:
                    raise ValueError
            except ValueError:
                errors.append("Loan amount must be between PKR 5,000 and PKR 5,000,000.")
                loan = 0
            if not request.form.get("consent"):
                errors.append("You must agree to the identity-verification consent.")

            saved = []
            quality = {}
            if not errors:
                try:
                    for field, label, size in (("id_front", "front of your ID card", (400, 250)),
                                               ("id_back", "back of your ID card", (400, 250)),
                                               ("selfie", "selfie", (240, 240))):
                        name, q = security.save_secure_image(request.files.get(field), label, size)
                        saved.append(name)
                        quality[field] = q
                except security.ImageError as e:
                    errors.append(str(e))
                    for n in saved:
                        security.delete_secure_image(n)

            if errors:
                for e in errors:
                    flash(e, "error")
            else:
                cnic_hash = security.hash_identity(form["cnic"])
                score, level, signals = risk.assess(
                    db, form["cnic"], cnic_hash, phone, loan, request.remote_addr,
                    request.headers.get("User-Agent", ""), g.user["id"],
                    quality["id_front"], quality["id_back"], quality["selfie"])
                row = (form["full_name"], security.encrypt_text(form["cnic"]), form["cnic"].replace("-", "")[-4:], cnic_hash,
                       phone, form["city"], form["business_type"], form["business_idea"], loan,
                       saved[0], saved[1], saved[2], request.remote_addr or "",
                       request.headers.get("User-Agent", "")[:300], score, level, json.dumps(signals))
                if existing:                              # re-submission after a rejection
                    for old in (existing["id_front"], existing["id_back"], existing["selfie"]):
                        security.delete_secure_image(old)
                    db.execute(
                        "UPDATE applications SET full_name=?, cnic_encrypted=?, cnic_last4=?, cnic_hash=?, phone=?, city=?, "
                        "business_type=?, business_idea=?, loan_amount=?, id_front=?, id_back=?, selfie=?, ip_address=?, "
                        "user_agent=?, risk_score=?, risk_level=?, signals=?, status='pending', reviewer_notes=NULL, "
                        "updated_at=? WHERE id=?", row + (database.now(), existing["id"]))
                else:
                    db.execute(
                        "INSERT INTO applications (user_id, full_name, cnic_encrypted, cnic_last4, cnic_hash, phone, city, "
                        "business_type, business_idea, loan_amount, id_front, id_back, selfie, ip_address, user_agent, "
                        "risk_score, risk_level, signals, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (g.user["id"],) + row + (database.now(), database.now()))
                db.commit()
                audit("application_submitted")
                flash("Your verification was submitted successfully.", "success")
                return redirect(url_for("verify_status"))
        return render_template("verify.html", form=form, business_types=BUSINESS_TYPES)

    @app.route("/verify/status")
    @security.login_required("borrower")
    def verify_status():
        a = database.get_db().execute("SELECT * FROM applications WHERE user_id = ?", (g.user["id"],)).fetchone()
        return render_template("status.html", a=a)

    @app.route("/account/delete", methods=["POST"])
    @security.login_required("borrower")
    def delete_account():
        """The borrower can erase ALL of their data."""
        db = database.get_db()
        u = db.execute("SELECT * FROM users WHERE id = ?", (g.user["id"],)).fetchone()
        if not check_password_hash(u["password_hash"], request.form.get("password", "")):
            flash("Wrong password. Your data was not deleted.", "error")
            return redirect(url_for("verify_status"))
        a = db.execute("SELECT * FROM applications WHERE user_id = ?", (u["id"],)).fetchone()
        if a:
            for f in (a["id_front"], a["id_back"], a["selfie"]):
                security.delete_secure_image(f)
        audit("account_deleted")
        db.execute("DELETE FROM users WHERE id = ?", (u["id"],))
        db.commit()
        session.clear()
        flash("Your account and all your data have been permanently deleted.", "success")
        return redirect(url_for("home"))

    # ------------------------------------------------------------------ lender: dashboard
    @app.route("/dashboard")
    @security.login_required("lender")
    def dashboard():
        db = database.get_db()
        q = security.clean(request.args.get("q"), 60)
        status = request.args.get("status", "")
        level = request.args.get("risk", "")
        sort = request.args.get("sort", "new")
        page = max(1, request.args.get("page", 1, type=int))

        where, args = [], []
        if q:
            where.append("(full_name LIKE ? OR city LIKE ? OR business_type LIKE ? OR cnic_last4 = ?)")
            args += [f"%{q}%", f"%{q}%", f"%{q}%", q]
        if status in ("pending", "in_review", "approved", "rejected"):
            where.append("status = ?"); args.append(status)
        if level in ("Low", "Medium", "High"):
            where.append("risk_level = ?"); args.append(level)
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        order = {"new": "created_at DESC", "risk": "risk_score DESC", "loan": "loan_amount DESC"}.get(sort, "created_at DESC")

        total = db.execute(f"SELECT COUNT(*) AS c FROM applications{clause}", args).fetchone()["c"]
        size = app.config["PAGE_SIZE"]
        pages = max(1, -(-total // size))
        page = min(page, pages)
        rows = db.execute(
            f"SELECT id, full_name, cnic_last4, city, business_type, loan_amount, risk_score, risk_level, status, created_at "
            f"FROM applications{clause} ORDER BY {order} LIMIT ? OFFSET ?", args + [size, (page - 1) * size]).fetchall()

        stats = db.execute(
            "SELECT COUNT(*) AS total, "
            "SUM(status='pending') AS pending, SUM(status='in_review') AS in_review, "
            "SUM(status='approved') AS approved, SUM(status='rejected') AS rejected, "
            "SUM(risk_level='Low') AS low, SUM(risk_level='Medium') AS medium, SUM(risk_level='High') AS high, "
            "COALESCE(SUM(CASE WHEN status='approved' THEN loan_amount END),0) AS approved_amount "
            "FROM applications").fetchone()
        return render_template("dashboard.html", rows=rows, stats=stats, q=q, status=status, level=level,
                               sort=sort, page=page, pages=pages, total=total)

    @app.route("/applications/<int:app_id>")
    @security.login_required("lender")
    def application_detail(app_id):
        a = database.get_db().execute("SELECT * FROM applications WHERE id = ?", (app_id,)).fetchone()
        if a is None:
            abort(404)
        audit("view_application", f"application {app_id}")
        return render_template("application.html", a=a, cnic=security.decrypt_text(a["cnic_encrypted"]),
                               signals=json.loads(a["signals"]))

    @app.route("/applications/<int:app_id>/decision", methods=["POST"])
    @security.login_required("lender")
    def decision(app_id):
        status = request.form.get("status")
        if status not in ("approved", "rejected", "in_review"):
            abort(400)
        notes = security.clean(request.form.get("notes"), 500)
        db = database.get_db()
        if not db.execute("SELECT 1 FROM applications WHERE id = ?", (app_id,)).fetchone():
            abort(404)
        db.execute("UPDATE applications SET status=?, reviewer_notes=?, reviewed_by=?, updated_at=? WHERE id=?",
                   (status, notes, g.user["id"], database.now(), app_id))
        db.commit()
        audit("decision", f"application {app_id} -> {status}")
        flash(f"Application marked as {status.replace('_', ' ')}.", "success")
        return redirect(url_for("application_detail", app_id=app_id))

    @app.route("/files/<int:app_id>/<kind>")
    @security.login_required()
    def files(app_id, kind):
        """Photos are NEVER public: only the owner or a lender can open them."""
        if kind not in ("id_front", "id_back", "selfie"):
            abort(404)
        a = database.get_db().execute("SELECT user_id, id_front, id_back, selfie FROM applications WHERE id = ?", (app_id,)).fetchone()
        if a is None:
            abort(404)
        if session.get("role") != "lender" and a["user_id"] != session.get("user_id"):
            abort(403)
        return Response(security.read_secure_image(a[kind]), mimetype="image/jpeg")

    @app.route("/export.csv")
    @security.login_required("lender")
    def export_csv():
        rows = database.get_db().execute(
            "SELECT id, full_name, cnic_last4, phone, city, business_type, loan_amount, risk_score, risk_level, status, created_at "
            "FROM applications ORDER BY id").fetchall()
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["ID", "Name", "CNIC (last 4)", "Phone", "City", "Business", "Loan PKR", "Risk score", "Risk level", "Status", "Submitted"])
        for r in rows:
            # A leading = + - @ could run as a formula in Excel, so we neutralise it.
            w.writerow([("'" + str(c)) if str(c)[:1] in "=+-@" else c for c in tuple(r)])
        audit("export_csv")
        return Response(buf.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": "attachment; filename=veriflow-applicants.csv"})

    # ------------------------------------------------------------------ errors
    messages = {400: "That request could not be processed.", 403: "You do not have permission to open this page.",
                404: "We could not find that page.", 413: "The files you uploaded are too large.",
                429: "Too many requests. Please wait a little and try again."}

    def make_handler(code):
        def handler(error):
            text = getattr(error, "description", None) if code == 400 else None
            return render_template("error.html", code=code, message=text or messages[code]), code
        return handler

    for c in messages:
        app.register_error_handler(c, make_handler(c))

    @app.errorhandler(500)
    def server_error(_e):
        return render_template("error.html", code=500, message="Something went wrong on our side. Please try again."), 500

    return app


app = create_app()

if __name__ == "__main__":
    # debug=False is important for security (debug mode can expose your code).
    app.run(host="127.0.0.1", port=5000, debug=False)
