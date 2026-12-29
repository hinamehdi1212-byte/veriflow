# Veriflow – Verify · Trust · Grow

A complete, secure website for **lenders who fund small businesses** (front end + back end + database), written in Python (Flask).

## What is inside

| Page | Address | Who uses it |
|---|---|---|
| Home (about, how it works, security, roadmap) | `/` | everyone |
| Create account / Log in | `/register`, `/login` | borrowers and lenders |
| **Borrower Verification** – details, ID front/back, selfie, review, consent | `/verify` | borrowers |
| My verification status + **Delete my data** | `/verify/status` | borrowers |
| **Lender Dashboard** – stats, risk chart, search, filters, pages, CSV export | `/dashboard` | lenders |
| Applicant review – photos, risk indicators, approve / reject / needs review | `/applications/<number>` | lenders |
| Privacy & Security, Terms | `/privacy`, `/terms` | everyone |

## Run it on your computer (Windows, step by step)

1. Install **Python 3.10 or newer** from python.org (tick **"Add Python to PATH"**).
2. Unzip this folder. Open it, click the address bar, type `cmd`, press Enter.
3. Type these commands one by one (press Enter after each):

```
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python manage.py setup
python manage.py seed-demo
python app.py
```

4. Open your browser at **http://127.0.0.1:5000**

Next time you only need: `.venv\Scripts\activate` then `python app.py` (or double-click `run.bat`).

*Mac / Linux:* use `python3 -m venv .venv`, `source .venv/bin/activate`, and `python3` instead of `python` (or run `./run.sh`).

## Demo logins (for your presentation)

* **Lender:** `lender@veriflow.demo` / `Veriflow@Demo2026`  *(demo only – change or delete after the show)*
* **Borrower:** click **Get started** and create your own account live in front of the judges.
* `python manage.py seed-demo` adds 14 made-up applicants with drawn sample ID cards, so the dashboard looks full. They are NOT real people.
* Make your own lender account: `python manage.py create-lender`
* Start again from zero: `python manage.py reset`

## Where the data is stored

Everything is saved in the **`instance`** folder (created automatically):

* `veriflow.db` – the database (SQLite): users, applications, audit log. It can hold hundreds of thousands of applicants.
* `uploads/` – ID and selfie photos, **encrypted**.
* `secret.key`, `data.key` – your private keys. **Never share or upload this folder.** If you lose `data.key`, the encrypted photos can no longer be opened – back it up.

## Security built in

* Passwords stored as salted hashes; strong-password rules; account lock after 5 wrong tries (15 min); auto-logout after 30 idle minutes
* CNIC numbers and all photos **encrypted at rest** (AES, Fernet); lenders see only the last 4 digits in lists
* CSRF protection on every form, strict Content-Security-Policy, secure cookie flags, clickjacking and sniffing protection
* Safe uploads: real-image check, size limit, hidden data (EXIF/GPS) removed, random file names, photos never public
* Role-based access (borrower cannot open lender pages or other people's photos)
* Rate limiting on login, register and upload; SQL-injection safe (parameterised queries); XSS safe (auto-escaping)
* Audit log of logins, views and decisions; duplicate-identity detection; CSV-injection protection
* Borrowers can delete all their own data

Run the automatic checks any time: `python tests/test_app.py` (9 tests – all should say PASS).

## Honest notes (say this to the judges – it builds trust)

* The risk score is an **illustrative, rules-based demo score** (ID/selfie quality, demo watchlist, duplicate identity, velocity, device, loan size). **Face matching, liveness detection and official ID-database checks are on the roadmap, not live.** Every application goes to a human reviewer.
* Do not enter real CNIC numbers during a public demo.

## Going live on the internet (later)

1. Use a host with **HTTPS**, and set `VERIFLOW_PRODUCTION=1` (turns on Secure cookies + HSTS).
2. Do not use `python app.py` in production. Install `waitress` (`pip install waitress`) and run `waitress-serve --port=8000 app:app`.
3. Change/delete the demo lender, back up the `instance` folder regularly.
4. For very large scale, move the database to PostgreSQL – the SQL used is simple and portable.

## Files

```
app.py        all pages and logic (back end)         risk.py      the demo risk rules
security.py   encryption, CSRF, uploads, limits      db.py        database tables
config.py     settings                               manage.py    setup / demo data / lender accounts
templates/    HTML pages                             static/      CSS, JavaScript, logo, fonts
tests/        automatic tests                        instance/    your data (private!)
```


## Deploy on Render (free plan)

This repo ships `render.yaml`. In Render, create a new Web Service from this repo, keep the blueprint defaults, and set two secret values when asked: `VERIFLOW_SECRET_KEY` and `VERIFLOW_DATA_KEY` (any long random text works). The site then runs with gunicorn and gets a public HTTPS URL.
