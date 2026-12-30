import io, os, secrets, sqlite3
from flask import Flask, abort, flash, redirect, render_template, request, send_file, session, url_for
from PIL import Image
from werkzeug.security import check_password_hash, generate_password_hash
import crypto_core

app = Flask(__name__)
if not os.path.exists("secret.key"):
    with open("secret.key", "w") as f:
        f.write(secrets.token_hex(32))
with open("secret.key") as f:
    app.secret_key = f.read()
app.config.update(MAX_CONTENT_LENGTH=40 * 1024 * 1024, SESSION_COOKIE_SAMESITE="Lax")
Image.MAX_IMAGE_PIXELS = 12_000_000

def db(sql, *args):
    con = sqlite3.connect("users.db")
    with con:
        row = con.execute(sql, args).fetchone()
    con.close()
    return row

db("CREATE TABLE IF NOT EXISTS users (name TEXT PRIMARY KEY, pw TEXT NOT NULL)")

@app.before_request
def csrf():
    session.setdefault("csrf", secrets.token_hex(16))
    if request.method == "POST":
        sent = request.form.get("csrf") or request.headers.get("X-CSRF")
        if sent != session["csrf"]:
            abort(400)

@app.route("/")
def home():
    return render_template("index.html", user=session.get("user"))

@app.post("/signup")
def signup():
    name, pw = request.form["name"].strip().lower(), request.form["password"]
    if len(name) < 3 or len(pw) < 8:
        flash("Use a username of 3+ characters and a password of 8+.")
    else:
        try:
            db("INSERT INTO users VALUES (?, ?)", name, generate_password_hash(pw))
            session["user"] = name
        except sqlite3.IntegrityError:
            flash("That username is taken. Choose another or log in.")
    return redirect(url_for("home"))

@app.post("/login")
def login():
    name = request.form["name"].strip().lower()
    row = db("SELECT pw FROM users WHERE name = ?", name)
    if row and check_password_hash(row[0], request.form["password"]):
        session["user"] = name
    else:
        flash("Username or password is incorrect.")
    return redirect(url_for("home"))

@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))

@app.post("/process/<mode>")
def process(mode):
    if "user" not in session:
        return "Log in again to continue.", 401
    file, key = request.files.get("image"), request.form.get("key", "")
    if mode not in ("encrypt", "decrypt") or not file or len(key) < 6:
        return "Choose an image and enter a key of at least 6 characters.", 400
    try:
        data = getattr(crypto_core, mode)(file.stream, key)
    except ValueError as e:
        return str(e), 400
    except (OSError, Image.DecompressionBombError):
        return "That image could not be read, or it is too large.", 400
    return send_file(io.BytesIO(data), mimetype="image/png")

if __name__ == "__main__":
    app.run(debug=False)
