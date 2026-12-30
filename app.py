"""Roberton yhteinen kalenteri."""

import os
import secrets
import sqlite3
import time
from datetime import datetime
from pathlib import Path

from flask import Flask, g, jsonify, render_template, request, session
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = os.environ["ROBERTO_SECRET_KEY"]
app.config.update(MAX_CONTENT_LENGTH=16384, SESSION_COOKIE_SAMESITE="Lax")

DATABASE = Path(__file__).with_name("scheduler.db")
CODES = {"vaimo": "WIFE_CODE", "roberto": "ROBERTO_CODE"}


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE, timeout=10)
        g.db.row_factory = sqlite3.Row

    return g.db


@app.teardown_appcontext
def close_db(error):
    connection = g.pop("db", None)
    if connection is not None:
        connection.close()


def initialize():
    # Vanha vaimo-tili edellytti jo rekisteröitymiskoodia.
    # Vanha roberto-tili vahvistetaan seuraavalla kirjautumisella.
    db().executescript("""
        BEGIN IMMEDIATE;
        CREATE TABLE IF NOT EXISTS users (
            name TEXT PRIMARY KEY, password TEXT
        );
        CREATE TABLE IF NOT EXISTS bookings (
            id INTEGER PRIMARY KEY, owner TEXT, title TEXT,
            start TEXT, end TEXT
        );
        CREATE TABLE IF NOT EXISTS accounts (
            name TEXT PRIMARY KEY, role TEXT, token TEXT
        );
        INSERT OR IGNORE INTO accounts
            SELECT name, CASE WHEN name='vaimo' THEN 'root' ELSE 'user' END,
                   hex(randomblob(16)) FROM users;
        CREATE TABLE IF NOT EXISTS code_failures (name TEXT, stamp INTEGER);
        COMMIT;
    """)


with app.app_context():
    initialize()


def error(message, status=400):
    return jsonify(error=message), status


def account(name):
    return (
        db()
        .execute(
            """
        SELECT name, password, role, token
        FROM users JOIN accounts USING(name) WHERE name=?
    """,
            (name,),
        )
        .fetchone()
    )


def field(key):
    value = g.data.get(key)
    return value if isinstance(value, str) else ""


@app.before_request
def prepare_request():
    if request.method == "POST":
        csrf = session.get("csrf")
        if not csrf or request.headers.get("X-CSRF") != csrf:
            return error("Päivitä sivu ja yritä uudelleen.", 403)

        g.data = request.get_json(silent=True)
        if not isinstance(g.data, dict):
            return error("Virheellinen pyyntö")

        # Tarkistukset ja muutokset samassa tapahtumassa.
        db().execute("BEGIN IMMEDIATE")

    g.user = account(session.get("user"))
    if g.user and g.user["token"] != session.get("token"):
        g.user = None

    if request.endpoint not in {
        "index",
        "state",
        "login",
        "register",
        "logout",
    }:
        if not g.user:
            return error("Kirjaudu uudelleen.", 401)


@app.after_request
def finish_request(response):
    response.headers["Cache-Control"] = "no-store"
    if "db" in g and g.db.in_transaction:
        if response.status_code < 400:
            g.db.commit()
        else:
            g.db.rollback()

    return response


@app.get("/")
def index():
    session.setdefault("csrf", secrets.token_hex(32))
    return render_template("index.html", csrf=session["csrf"])


@app.get("/api/state")
def state():
    if not g.user:
        return jsonify(user=None, admin=False, role=None, bookings=[])

    role = g.user["role"]
    rows = db().execute("SELECT * FROM bookings ORDER BY start")
    return jsonify(
        user=g.user["name"],
        role=role,
        admin=role in ("sudo", "root"),
        bookings=[dict(row) for row in rows],
    )


def check_code(name):
    now = int(time.time())
    db().execute("DELETE FROM code_failures WHERE stamp <= ?", (now - 600,))
    failures = (
        db()
        .execute("SELECT count(*) FROM code_failures WHERE name=?", (name,))
        .fetchone()[0]
    )

    if failures >= 5:
        return error("Liian monta koodiyritystä. Odota 10 minuuttia.", 429)

    expected = os.environ.get(CODES[name])
    if not expected or not field("code"):
        return error("Tarvitset tilin vahvistuskoodin.", 403)

    if not secrets.compare_digest(expected.encode(), field("code").encode()):
        db().execute("INSERT INTO code_failures VALUES (?,?)", (name, now))
        db().commit()
        return error("Virheellinen vahvistuskoodi.", 403)

    db().execute("DELETE FROM code_failures WHERE name=?", (name,))


def sign_in(name):
    session.update(user=name, token=account(name)["token"])
    return jsonify(ok=True)


@app.post("/api/register")
def register():
    name = field("name").strip().lower()
    password = field("password")

    if not 1 <= len(name) <= 40 or not 8 <= len(password) <= 256:
        return error("Nimi 1–40 merkkiä ja salasana 8–256 merkkiä.")
    if account(name):
        return error("Nimi on jo käytössä.", 409)

    role = "user"
    if name in CODES:
        failure = check_code(name)
        if failure:
            return failure
        role = "root" if name == "vaimo" else "sudo"

    db().execute(
        "INSERT INTO users(name,password) VALUES (?,?)",
        (name, generate_password_hash(password)),
    )
    db().execute(
        "INSERT INTO accounts VALUES (?,?,?)",
        (name, role, secrets.token_hex(16)),
    )
    return sign_in(name)


@app.post("/api/login")
def login():
    name = field("name").strip().lower()
    user = account(name)

    if not user or not check_password_hash(
        user["password"], field("password")
    ):
        return error("Virheelliset tunnukset.", 401)

    if name == "roberto" and user["role"] == "user":
        failure = check_code(name)
        if failure:
            return failure

        db().execute(
            "UPDATE accounts SET role='sudo', token=? WHERE name=?",
            (secrets.token_hex(16), name),
        )

    return sign_in(name)


@app.post("/api/logout")
def logout():
    session.pop("user", None)
    session.pop("token", None)
    return jsonify(ok=True)


# Käyttäjähallinta


@app.get("/api/users")
def users():
    if g.user["role"] != "root":
        return error("Ei oikeutta.", 403)

    rows = db().execute("""
        SELECT name, role, count(bookings.id) AS total
        FROM accounts LEFT JOIN bookings ON owner=name
        GROUP BY name ORDER BY name
    """)
    return jsonify(users=[dict(row) for row in rows])


@app.post("/api/password")
@app.post("/api/remove_user")
def manage_account():
    name = field("target")
    own = name == g.user["name"]
    deleting = request.path == "/api/remove_user"

    if deleting and own:
        return error("Et voi poistaa omaa tiliäsi.", 403)
    if not own and g.user["role"] != "root":
        return error("Ei oikeutta.", 403)
    if not check_password_hash(g.user["password"], field("current")):
        return error("Oma salasanasi on virheellinen.", 403)

    target = account(name)
    if not target:
        return error("Käyttäjää ei löydy.", 404)

    if deleting:
        total = (
            db()
            .execute("SELECT count(*) FROM bookings WHERE owner=?", (name,))
            .fetchone()[0]
        )
        if total != g.data.get("total"):
            return error(
                "Varausmäärä muuttui. Avaa käyttäjälista uudelleen.", 409
            )

        db().execute("DELETE FROM bookings WHERE owner=?", (name,))
        db().execute("DELETE FROM accounts WHERE name=?", (name,))
        db().execute("DELETE FROM users WHERE name=?", (name,))
        return jsonify(ok=True)

    password = field("new")
    if not 8 <= len(password) <= 256:
        return error("Salasanan pituuden tulee olla 8–256 merkkiä.")

    token = secrets.token_hex(16)
    db().execute(
        "UPDATE users SET password=? WHERE name=?",
        (generate_password_hash(password), name),
    )
    db().execute("UPDATE accounts SET token=? WHERE name=?", (token, name))

    if own:
        session["token"] = token

    return jsonify(ok=True)


# Varaukset


def can_manage(owner):
    if owner == g.user["name"] or g.user["role"] == "root":
        return True

    return g.user["role"] == "sudo" and owner != "vaimo"


@app.post("/api/delete")
@app.post("/api/book")
def booking():
    booking_id = g.data.get("id")
    deleting = request.path == "/api/delete"

    if booking_id is not None or deleting:
        if type(booking_id) is not int or not 0 < booking_id < 2**63:
            return error("Virheellinen varausnumero.")

        row = (
            db()
            .execute("SELECT owner FROM bookings WHERE id=?", (booking_id,))
            .fetchone()
        )
        if not row or not can_manage(row["owner"]):
            return error("Varausta ei löydy tai sinulla ei ole oikeutta.", 403)

    if deleting:
        db().execute("DELETE FROM bookings WHERE id=?", (booking_id,))
        return jsonify(ok=True)

    try:
        start = datetime.fromisoformat(field("start")).isoformat(
            timespec="minutes"
        )
        end = datetime.fromisoformat(field("end")).isoformat(
            timespec="minutes"
        )
    except ValueError:
        return error("Virheellinen aika.")

    title = field("title").strip()
    if (
        not 1 <= len(title) <= 150
        or start >= end
        or len(start) != 16
        or len(end) != 16
    ):
        return error("Tarkista kuvaus ja ajat.")

    overlaps = (
        db()
        .execute(
            """
        SELECT id, owner FROM bookings
        WHERE start < ? AND end > ? AND id != ?
    """,
            (end, start, booking_id or -1),
        )
        .fetchall()
    )

    if overlaps and (
        g.user["role"] == "user"
        or any(not can_manage(row["owner"]) for row in overlaps)
    ):
        return error("Aika on jo varattu.", 409)

    db().executemany(
        "DELETE FROM bookings WHERE id=?", [(row["id"],) for row in overlaps]
    )

    if booking_id:
        db().execute(
            "UPDATE bookings SET title=?, start=?, end=? WHERE id=?",
            (title, start, end, booking_id),
        )
    else:
        db().execute(
            "INSERT INTO bookings(owner,title,start,end) VALUES(?,?,?,?)",
            (g.user["name"], title, start, end),
        )

    return jsonify(ok=True)


if __name__ == "__main__":
    app.run(port=8080)
