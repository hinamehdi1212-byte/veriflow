"""
Automatic tests: run with   python -m pytest   (or)   python tests/test_app.py
They check that the main features and the security protections really work.
"""
import io
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from PIL import Image, ImageDraw
import app as appmod
from config import UPLOAD_DIR

tmp = tempfile.mkdtemp()
flask_app = appmod.create_app({"DATABASE": os.path.join(tmp, "test.db"), "TESTING": True, "TESTING_NO_LIMIT": True})


def csrf(client, url):
    html = client.get(url).get_data(as_text=True)
    return re.search(r'name="_csrf" value="([^"]+)"', html).group(1)


def photo(color=(200, 200, 200), size=(800, 500)):
    import random
    img = Image.new("RGB", size, color)
    d = ImageDraw.Draw(img)
    for _ in range(400):
        x, y = random.randrange(size[0]), random.randrange(size[1])
        d.rectangle((x, y, x + 30, y + 12), fill=tuple(random.randrange(256) for _ in range(3)))
    b = io.BytesIO(); img.save(b, "JPEG"); b.seek(0)
    return b


def register(c, email="sara@example.com", pw="Strong#Pass2026"):
    return c.post("/register", data={"_csrf": csrf(c, "/register"), "full_name": "Sara Khan", "email": email,
                                     "password": pw, "confirm": pw, "agree": "on"}, follow_redirects=True)


def test_pages_load():
    c = flask_app.test_client()
    for url in ("/", "/login", "/register", "/privacy", "/terms", "/healthz"):
        assert c.get(url).status_code == 200, url


def test_security_headers():
    r = flask_app.test_client().get("/")
    assert "default-src 'self'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["X-Content-Type-Options"] == "nosniff"


def test_csrf_blocks_forged_post():
    r = flask_app.test_client().post("/login", data={"email": "a@b.com", "password": "x"})
    assert r.status_code == 400


def test_weak_password_rejected():
    c = flask_app.test_client()
    r = register(c, "weak@example.com", "password")
    assert b"at least 10 characters" in r.data


def test_private_pages_need_login():
    c = flask_app.test_client()
    assert c.get("/dashboard").status_code == 302
    assert c.get("/verify").status_code == 302
    assert c.get("/files/1/selfie").status_code == 302


def test_full_borrower_and_lender_flow():
    c = flask_app.test_client()
    r = register(c)
    assert b"Your account is ready" in r.data
    assert c.get("/dashboard").status_code == 403          # borrowers cannot open the lender dashboard
    data = {"_csrf": csrf(c, "/verify"), "full_name": "Sara Khan", "cnic": "42201-1234567-1", "phone": "0300-1234567",
            "city": "Lahore", "business_type": "Tailoring / Garments", "loan_amount": "90000",
            "business_idea": "I will open a small tailoring shop for local families.", "consent": "on",
            "id_front": (photo(), "f.jpg"), "id_back": (photo(), "b.jpg"), "selfie": (photo((180, 190, 210), (600, 600)), "s.jpg")}
    r = c.post("/verify", data=data, content_type="multipart/form-data", follow_redirects=True)
    assert b"submitted successfully" in r.data, r.data[:2000]
    # photos on disk are encrypted (not readable JPEGs)
    first = sorted(UPLOAD_DIR.glob("*.enc"), key=os.path.getmtime)[-1].read_bytes()
    assert not first.startswith(b"\xff\xd8")
    # CNIC is encrypted in the database
    with flask_app.app_context():
        row = appmod.database.get_db().execute("SELECT * FROM applications").fetchone()
        assert "42201-1234567-1" not in row["cnic_encrypted"]
        app_id = row["id"]
    assert c.get(f"/files/{app_id}/selfie").status_code == 200   # owner can see own photo

    # another borrower cannot open it
    other = flask_app.test_client(); register(other, "other@example.com")
    assert other.get(f"/files/{app_id}/selfie").status_code == 403

    # lender reviews
    from werkzeug.security import generate_password_hash
    with flask_app.app_context():
        db = appmod.database.get_db()
        db.execute("INSERT INTO users (full_name,email,password_hash,role,created_at) VALUES (?,?,?,?,?)",
                   ("Lena Lender", "lender@example.com", generate_password_hash("Lender#Pass2026"), "lender", appmod.database.now()))
        db.commit()
    l = flask_app.test_client()
    r = l.post("/login", data={"_csrf": csrf(l, "/login"), "email": "lender@example.com", "password": "Lender#Pass2026"}, follow_redirects=True)
    assert b"Applicants" in r.data and b"Sara Khan" in r.data
    assert b"42201-1234567-1" not in r.data                          # list shows only the last 4 digits
    r = l.get(f"/applications/{app_id}")
    assert b"42201-1234567-1" in r.data and b"Risk indicators" in r.data
    r = l.post(f"/applications/{app_id}/decision", data={"_csrf": csrf(l, f"/applications/{app_id}"), "status": "approved", "notes": "Looks good"}, follow_redirects=True)
    assert b"marked as approved" in r.data
    assert l.get("/export.csv").status_code == 200


def test_fake_image_rejected():
    c = flask_app.test_client(); register(c, "fake@example.com")
    data = {"_csrf": csrf(c, "/verify"), "full_name": "Fake Person", "cnic": "42201-1234567-9", "phone": "0300-1234567",
            "city": "Lahore", "business_type": "Handicrafts", "loan_amount": "50000", "business_idea": "A" * 30, "consent": "on",
            "id_front": (io.BytesIO(b"<script>alert(1)</script>" * 200), "evil.jpg"), "id_back": (photo(), "b.jpg"), "selfie": (photo(), "s.jpg")}
    r = c.post("/verify", data=data, content_type="multipart/form-data")
    assert b"not a valid photo" in r.data


def test_account_lockout():
    c = flask_app.test_client(); register(c, "lock@example.com")
    c.post("/logout", data={"_csrf": csrf(c, "/")})
    c2 = flask_app.test_client()
    for _ in range(5):
        c2.post("/login", data={"_csrf": csrf(c2, "/login"), "email": "lock@example.com", "password": "wrong"})
    r = c2.post("/login", data={"_csrf": csrf(c2, "/login"), "email": "lock@example.com", "password": "Strong#Pass2026"})
    assert b"locked" in r.data


def test_sql_injection_and_xss_are_harmless():
    c = flask_app.test_client()
    r = c.post("/login", data={"_csrf": csrf(c, "/login"), "email": "' OR 1=1 --", "password": "x"})
    assert b"Incorrect email or password" in r.data
    r = c.post("/login", data={"_csrf": csrf(c, "/login"), "email": "<script>alert(1)</script>", "password": "x"})
    assert b"<script>alert(1)</script>" not in r.data


if __name__ == "__main__":
    fns = [v for k, v in list(globals().items()) if k.startswith("test_")]
    for f in fns:
        f(); print("PASS", f.__name__)
    print(f"\nAll {len(fns)} tests passed.")
