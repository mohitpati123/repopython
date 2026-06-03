import sqlite3
from flask import Flask, g, redirect, render_template, request, url_for, flash
from werkzeug.security import generate_password_hash, check_password_hash

DATABASE = "users.db"

app = Flask(__name__)
app.config["SECRET_KEY"] = "change-me-please"


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)

    if db is not None:
        db.close()


def init_db():
    db = get_db()
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS user (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        );
        """
    )
    db.commit()


def ensure_db():
    init_db()
@app.before_request
def ensure_db():
    # Ensure the database is initialized before handling any request.
    # Flask 3 removed before_first_request, so use before_request instead.
    init_db()


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            flash("Username and password are required.", "error")
            return render_template("register.html")

        db = get_db()
        existing = db.execute("SELECT id FROM user WHERE username = ?", (username,)).fetchone()
        if existing is not None:
            flash("Username is already taken. Please choose another.", "error")
            return render_template("register.html")

        password_hash = generate_password_hash(password)
        db.execute("INSERT INTO user (username, password_hash) VALUES (?, ?)", (username, password_hash))
        db.commit()

        flash("Registration successful! Please log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            flash("Username and password are required.", "error")
            return render_template("login.html")

        db = get_db()
        user = db.execute("SELECT * FROM user WHERE username = ?", (username,)).fetchone()
        if user is None or not check_password_hash(user["password_hash"], password):
            flash("Invalid username or password.", "error")
            return render_template("login.html")

        flash(f"Welcome back, {username}!", "success")
        return redirect(url_for("index"))

    return render_template("login.html")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)


