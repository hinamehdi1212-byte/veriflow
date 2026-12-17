"""
manage.py  -  Helper commands for the Veriflow website.

  python manage.py setup            Creates the database (run once)
  python manage.py create-lender    Creates a lender (admin) account - asks for a password
  python manage.py seed-demo        Adds a demo lender + 14 sample applicants for presentations
  python manage.py reset            Deletes ALL data (asks first)

The sample applicants are made-up people with made-up CNIC numbers and drawn
(fake) ID cards - never use real people's data in a public demo.
"""
import getpass
import io
import random
import sys
from datetime import datetime, timedelta, timezone

from PIL import Image, ImageDraw, ImageFilter, ImageFont
from werkzeug.datastructures import FileStorage
from werkzeug.security import generate_password_hash

import db as database
import risk
import security
from app import BUSINESS_TYPES, create_app
from config import BASE_DIR, UPLOAD_DIR

app = create_app()

DEMO_LENDER_EMAIL = "lender@veriflow.demo"
DEMO_LENDER_PASSWORD = "Veriflow@Demo2026"       # DEMO ONLY - change it or delete the account after the show!


def ask_password():
    while True:
        pw = getpass.getpass("Password: ")
        problems = security.password_problems(pw)
        if problems:
            print("  Too weak: " + " ".join(problems))
            continue
        if pw != getpass.getpass("Repeat password: "):
            print("  Passwords do not match.")
            continue
        return pw


def create_lender():
    name = input("Lender full name: ").strip()
    email = input("Email: ").strip().lower()
    with app.app_context():
        pw = ask_password()
        db = database.get_db()
        if db.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
            print("That email already exists.")
            return
        db.execute("INSERT INTO users (full_name,email,password_hash,role,created_at) VALUES (?,?,?,?,?)",
                   (name, email, generate_password_hash(pw), "lender", database.now()))
        db.commit()
        print("Lender account created. You can log in now.")


# ---------------------------------------------------------------- demo data
def _font(size):
    for p in ("/usr/share/fonts/truetype/google-fonts/Poppins-Bold.ttf",
              "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", "C:/Windows/Fonts/arialbd.ttf"):
        try:
            return ImageFont.truetype(p, size)
        except OSError:
            continue
    return ImageFont.load_default()


def _noise(img, amount, rng):
    """Add fine texture so the picture counts as 'sharp' like a real photo."""
    px = img.load()
    for _ in range(int(img.width * img.height * amount)):
        x, y = rng.randrange(img.width), rng.randrange(img.height)
        r, g, b = px[x, y]
        d = rng.randint(-40, 40)
        px[x, y] = (max(0, min(255, r + d)), max(0, min(255, g + d)), max(0, min(255, b + d)))
    return img


def _avatar(size, color, rng):
    img = Image.new("RGB", size, (226, 232, 240))
    d = ImageDraw.Draw(img)
    w, h = size
    d.ellipse((w * .3, h * .12, w * .7, h * .52), fill=(214, 170, 140))
    d.pieslice((w * .1, h * .5, w * .9, h * 1.4), 180, 360, fill=color)
    return img


def _to_file(img, name):
    buf = io.BytesIO()
    img.save(buf, "JPEG", quality=92)
    buf.seek(0)
    return FileStorage(buf, filename=name)


def fake_id(name, cnic, color, rng, back=False, blur=False):
    img = Image.new("RGB", (1000, 630), (236, 245, 236))
    d = ImageDraw.Draw(img)
    d.rectangle((0, 0, 1000, 90), fill=(30, 110, 60))
    d.text((30, 22), "SAMPLE ID CARD - NOT REAL", fill="white", font=_font(40))
    if not back:
        img.paste(_avatar((260, 320), color, rng), (40, 140))
        d.text((340, 160), "Name", fill=(90, 90, 90), font=_font(26))
        d.text((340, 195), name, fill=(10, 10, 10), font=_font(46))
        d.text((340, 290), "Identity Number", fill=(90, 90, 90), font=_font(26))
        d.text((340, 325), cnic, fill=(10, 10, 10), font=_font(46))
        d.text((340, 420), "Date of Birth   01.01.1990", fill=(60, 60, 60), font=_font(30))
    else:
        for i in range(7):
            d.line((60, 160 + i * 55, 940, 160 + i * 55), fill=(120, 150, 120), width=3)
        d.rectangle((60, 540, 940, 590), fill=(30, 110, 60))
    img = _noise(img, 0.12, rng)
    return img.filter(ImageFilter.GaussianBlur(7)) if blur else img


def fake_selfie(color, rng, blur=False):
    img = _avatar((700, 800), color, rng)
    img = _noise(img, 0.15, rng)
    return img.filter(ImageFilter.GaussianBlur(8)) if blur else img


DEMO_PEOPLE = [
    # name, cnic, city, business, amount, status, extra
    ("Ali Raza", "42201-1234567-1", "Karachi", "Mobile / Electronics shop", 150000, "pending", {}),
    ("Ayesha Khan", "35202-7654321-4", "Lahore", "Tailoring / Garments", 80000, "approved", {}),
    ("Bilal Ahmed", "61101-2345678-9", "Islamabad", "Grocery / General store", 250000, "in_review", {}),
    ("Fatima Noor", "37405-3456789-2", "Rawalpindi", "Beauty parlour / Salon", 120000, "approved", {}),
    ("Usman Tariq", "33100-4567890-5", "Multan", "Poultry / Dairy / Farming", 600000, "pending", {}),
    ("Sana Malik", "42101-5678901-3", "Karachi", "Online business", 95000, "pending", {}),
    ("Hamza Sheikh", "35201-6789012-7", "Lahore", "Food stall / Restaurant", 300000, "in_review", {}),
    ("Zainab Hussain", "38403-7890123-6", "Faisalabad", "Handicrafts", 60000, "approved", {}),
    ("Kamran Ali", "00000-0000000-0", "Peshawar", "Transport / Rickshaw", 1800000, "pending", {"note": "watchlist"}),
    ("Nida Farooq", "34101-8901234-8", "Gujranwala", "Education / Tuition", 70000, "rejected", {"blur": True}),
    ("Imran Saeed", "42301-9012345-0", "Hyderabad", "Grocery / General store", 900000, "pending", {}),
    ("Mariam Yousaf", "36302-0123456-2", "Bahawalpur", "Tailoring / Garments", 110000, "pending", {}),
    ("Tahir Mehmood", "44103-1234509-3", "Sukkur", "Poultry / Dairy / Farming", 450000, "approved", {}),
    ("Rabia Iqbal", "54401-2345098-5", "Quetta", "Handicrafts", 55000, "pending", {"blur": True}),
]
COLORS = [(30, 80, 160), (160, 60, 60), (40, 120, 90), (120, 80, 150), (200, 120, 40), (60, 60, 90)]
IDEAS = ["I want to open a small shop in my neighbourhood and serve regular customers.",
         "I have the skills and customers already; the loan will buy machines and stock.",
         "I will start from my home, grow slowly and repay every month from the profits."]


def seed_demo():
    rng = random.Random(7)
    with app.app_context():
        db = database.get_db()
        if not db.execute("SELECT 1 FROM users WHERE email=?", (DEMO_LENDER_EMAIL,)).fetchone():
            db.execute("INSERT INTO users (full_name,email,password_hash,role,created_at) VALUES (?,?,?,?,?)",
                       ("Demo Lender", DEMO_LENDER_EMAIL, generate_password_hash(DEMO_LENDER_PASSWORD), "lender", database.now()))
        lender_id = db.execute("SELECT id FROM users WHERE email=?", (DEMO_LENDER_EMAIL,)).fetchone()["id"]
        added = 0
        for i, (name, cnic, city, biz, amount, status, extra) in enumerate(DEMO_PEOPLE):
            email = f"demo{i + 1}@example.com"
            if db.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
                continue
            stamp = (datetime.now(timezone.utc) - timedelta(hours=i * 7 + 2)).strftime("%Y-%m-%d %H:%M:%S")
            uid = db.execute("INSERT INTO users (full_name,email,password_hash,role,created_at) VALUES (?,?,?,?,?)",
                             (name, email, generate_password_hash(random_pw(rng)), "borrower", stamp)).lastrowid
            color = COLORS[i % len(COLORS)]
            blur = extra.get("blur", False)
            f1, q1 = security.save_secure_image(_to_file(fake_id(name, cnic, color, rng, blur=blur), "f.jpg"), "id", (400, 250))
            f2, q2 = security.save_secure_image(_to_file(fake_id(name, cnic, color, rng, back=True), "b.jpg"), "id", (400, 250))
            f3, q3 = security.save_secure_image(_to_file(fake_selfie(color, rng, blur=blur), "s.jpg"), "selfie", (240, 240))
            phone = f"03{rng.randint(0, 4)}{rng.randint(0, 9)}-{rng.randint(1000000, 9999999)}"
            h = security.hash_identity(cnic)
            score, level, signals = risk.assess(db, cnic, h, phone, amount, f"10.0.{i}.1", "Mozilla/5.0 (demo)", uid, q1, q2, q3)
            import json
            db.execute(
                "INSERT INTO applications (user_id,full_name,cnic_encrypted,cnic_last4,cnic_hash,phone,city,business_type,"
                "business_idea,loan_amount,id_front,id_back,selfie,ip_address,user_agent,risk_score,risk_level,signals,status,"
                "reviewer_notes,reviewed_by,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (uid, name, security.encrypt_text(cnic), cnic.replace("-", "")[-4:], h, phone, city, biz, IDEAS[i % 3], amount,
                 f1, f2, f3, f"10.0.{i}.1", "Mozilla/5.0 (demo)", score, level, json.dumps(signals), status,
                 "Documents checked by a lender." if status in ("approved", "rejected") else None,
                 lender_id if status in ("approved", "rejected") else None, stamp, stamp))
            added += 1
        db.commit()
        print(f"Demo data ready: {added} sample applicants added.")
        print(f"Lender login ->  {DEMO_LENDER_EMAIL}   /   {DEMO_LENDER_PASSWORD}")
        print("(Demo password only. Change it or delete this account after your presentation.)")


def random_pw(rng):
    return "Tmp!" + "".join(rng.choice("abcdefghjkmnpqrstuvwxyz23456789") for _ in range(14))


def reset():
    if input("This deletes ALL users, applications and photos. Type YES to continue: ") != "YES":
        print("Cancelled.")
        return
    import os
    for f in UPLOAD_DIR.glob("*.enc"):
        f.unlink()
    for ext in ("", "-wal", "-shm"):
        p = BASE_DIR / "instance" / f"veriflow.db{ext}"
        if p.exists():
            os.remove(p)
    database.init_db(app)
    print("All data deleted. A fresh empty database was created.")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "setup":
        print("Database is ready.")
    elif cmd == "create-lender":
        create_lender()
    elif cmd == "seed-demo":
        seed_demo()
    elif cmd == "reset":
        reset()
    else:
        print(__doc__)
