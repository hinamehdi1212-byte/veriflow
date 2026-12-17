"""
risk.py  -  The illustrative, rules-based risk score (the same idea shown in
the Veriflow video: "Applicant Risk Overview").

IMPORTANT: this is a DEMO score made of simple rules. Real face matching,
liveness detection and official ID-database checks are on the Roadmap.
That is why every application still goes to a HUMAN reviewer.
"""
from datetime import datetime, timedelta, timezone

from flask import current_app

POINTS = {"Low": 0, "Medium": 15, "High": 30}


def _image_signal(name, q):
    """Judge one photo from its brightness and sharpness."""
    if q["sharpness"] < 40:
        return {"name": name, "level": "Medium", "note": "Photo looks blurry - ask for a clearer one."}
    if q["brightness"] < 45 or q["brightness"] > 225:
        return {"name": name, "level": "Medium", "note": "Photo is too dark or too bright."}
    return {"name": name, "level": "Low", "note": "Clear and readable."}


def assess(db, cnic, cnic_hash, phone, loan_amount, ip, user_agent, user_id, q_front, q_back, q_selfie):
    """Return (score 0-100, level, list_of_signals)."""
    cfg = current_app.config
    signals = []

    # 1. ID document quality (front + back)
    front = _image_signal("ID Document (front)", q_front)
    back = _image_signal("ID Document (back)", q_back)
    worst = "Medium" if "Medium" in (front["level"], back["level"]) else "Low"
    note = front["note"] if front["level"] != "Low" else back["note"]
    signals.append({"name": "ID Document", "level": worst, "note": note})

    # 2. Selfie quality
    selfie = _image_signal("Selfie", q_selfie)
    signals.append({"name": "Selfie Quality", "level": selfie["level"], "note": selfie["note"]})

    # 3. Watchlist (demo list only)
    if cnic in cfg["DEMO_WATCHLIST"]:
        signals.append({"name": "Watchlist", "level": "High", "note": "CNIC matches the demo watchlist."})
    else:
        signals.append({"name": "Watchlist", "level": "Low", "note": "No match in the demo watchlist."})

    # 4. Duplicate identity (same CNIC used by another account)
    dup = db.execute(
        "SELECT COUNT(*) AS c FROM applications WHERE cnic_hash = ? AND user_id != ?",
        (cnic_hash, user_id),
    ).fetchone()["c"]
    signals.append({
        "name": "Duplicate Identity",
        "level": "High" if dup else "Low",
        "note": "This CNIC is already used by another account." if dup else "CNIC is unique.",
    })

    # 5. Velocity (many applications from the same phone/IP in 24 hours)
    since = (datetime.now(timezone.utc) - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    fast = db.execute(
        "SELECT COUNT(*) AS c FROM applications WHERE created_at >= ? AND user_id != ? "
        "AND (phone = ? OR (ip_address = ? AND ip_address != ''))",
        (since, user_id, phone, ip or ""),
    ).fetchone()["c"]
    level = "High" if fast >= 3 else "Medium" if fast >= 1 else "Low"
    signals.append({"name": "Velocity", "level": level,
                    "note": f"{fast} other application(s) from this phone/IP in 24 hours." if fast else "Normal activity."})

    # 6. Device risk (looks like a bot or script?)
    ua = (user_agent or "").lower()
    if not ua:
        dev = ("High", "No browser information sent.")
    elif any(w in ua for w in ("bot", "curl", "python-requests", "scrapy", "headless")):
        dev = ("High", "Looks like an automated tool.")
    else:
        dev = ("Low", "Normal web browser.")
    signals.append({"name": "Device Risk", "level": dev[0], "note": dev[1]})

    # 7. Loan size
    if loan_amount >= cfg["LOAN_HIGH_PKR"]:
        lvl, nt = "High", "Large amount for a small business start-up."
    elif loan_amount >= cfg["LOAN_MEDIUM_PKR"]:
        lvl, nt = "Medium", "Above-average amount - check the business plan."
    else:
        lvl, nt = "Low", "Typical small-business amount."
    signals.append({"name": "Loan Amount", "level": lvl, "note": nt})

    score = min(100, 5 + sum(POINTS[s["level"]] for s in signals))
    level = "Low" if score < 20 else "Medium" if score < 45 else "High"
    return score, level, signals
