import os
import sqlite3
from flask import (Flask, render_template_string, request, redirect,
                   url_for, flash, g)
from flask_login import (LoginManager, UserMixin, login_user, logout_user,
                         login_required, current_user)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, "profiles.db")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "static", "uploads")
ALLOWED_EXTENSIONS = {"jpg", "jpeg", "png"}
ALLOWED_MIMETYPES = {"image/jpeg", "image/png"}

app = Flask(__name__)
app.config["SECRET_KEY"] = "change-this-secret-key"
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  # 2 MB
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

login_manager = LoginManager()
login_manager.login_view = "login"
login_manager.init_app(app)


# ---------- Database helpers ----------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            display_name TEXT NOT NULL,
            image_filename TEXT NOT NULL DEFAULT 'default.png'
        )
    """)
    db.commit()
    db.close()


# ---------- User model ----------
class User(UserMixin):
    def __init__(self, row):
        self.id = row["id"]
        self.username = row["username"]
        self.display_name = row["display_name"]
        self.image_filename = row["image_filename"]


@login_manager.user_loader
def load_user(user_id):
    row = get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return User(row) if row else None


# ---------- Validation ----------
def allowed_file(file):
    ext_ok = "." in file.filename and \
        file.filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    mime_ok = file.mimetype in ALLOWED_MIMETYPES
    return ext_ok and mime_ok


# ---------- Templates ----------
BASE = """
<!doctype html>
<title>Profile Manager</title>
<body style="font-family: sans-serif; max-width: 480px; margin: 2rem auto;">
<nav>
  {% if current_user.is_authenticated %}
    <a href="{{ url_for('dashboard') }}">Dashboard</a> |
    <a href="{{ url_for('profile') }}">Edit Profile</a> |
    <a href="{{ url_for('logout') }}">Logout</a>
  {% else %}
    <a href="{{ url_for('login') }}">Login</a> |
    <a href="{{ url_for('register') }}">Register</a>
  {% endif %}
</nav>
<hr>
{% with messages = get_flashed_messages() %}
  {% for m in messages %}<p style="background:#e8f5e9;padding:6px;">{{ m }}</p>{% endfor %}
{% endwith %}
{% block content %}{% endblock %}
</body>
"""

DASHBOARD = """
<h2>Welcome, {{ user.display_name }}</h2>
<img src="{{ url_for('static', filename='uploads/' + user.image_filename) }}"
     alt="Profile picture" width="160" height="160" style="object-fit:cover;border-radius:50%;">
<p>Username: {{ user.username }}</p>
"""

PROFILE = """
<h2>Edit Profile</h2>
<form method="post" enctype="multipart/form-data">
  <p><label>Display name<br>
     <input type="text" name="display_name" value="{{ user.display_name }}" required></label></p>
  <p><label>Profile picture (.jpg, .jpeg, .png)<br>
     <input type="file" name="image" accept=".jpg,.jpeg,.png"></label></p>
  <button type="submit">Save</button>
</form>
"""

AUTH = """
<h2>{{ title }}</h2>
<form method="post">
  <p><input type="text" name="username" placeholder="Username" required></p>
  {% if title == 'Register' %}
  <p><input type="text" name="display_name" placeholder="Display name" required></p>
  {% endif %}
  <p><input type="password" name="password" placeholder="Password" required></p>
  <button type="submit">{{ title }}</button>
</form>
"""


def render(body, **ctx):
    page = BASE.replace("{% block content %}{% endblock %}", body)
    return render_template_string(page, **ctx)


# ---------- Routes ----------
@app.route("/")
def index():
    return redirect(url_for("dashboard"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"].strip()
        display_name = request.form["display_name"].strip()
        password = request.form["password"]
        db = get_db()
        try:
            db.execute(
                "INSERT INTO users (username, password_hash, display_name) VALUES (?, ?, ?)",
                (username, generate_password_hash(password), display_name))
            db.commit()
            flash("Account created. Please log in.")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("Username already taken.")
    return render(AUTH, title="Register")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        row = get_db().execute("SELECT * FROM users WHERE username = ?",
                               (request.form["username"].strip(),)).fetchone()
        if row and check_password_hash(row["password_hash"], request.form["password"]):
            login_user(User(row))
            return redirect(url_for("dashboard"))
        flash("Invalid username or password.")
    return render(AUTH, title="Login")


@app.route("/logout")
@login_required
def logout():
    logout_user()
    flash("Logged out.")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    return render(DASHBOARD, user=current_user)


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    if request.method == "POST":
        display_name = request.form["display_name"].strip()
        file = request.files.get("image")
        image_filename = current_user.image_filename

        if file and file.filename:
            if not allowed_file(file):
                flash("Invalid file. Only .jpg, .jpeg, and .png images are allowed.")
                return redirect(url_for("profile"))
            safe_name = secure_filename(file.filename)
            image_filename = f"user_{current_user.id}_{safe_name}"
            file.save(os.path.join(app.config["UPLOAD_FOLDER"], image_filename))

        db = get_db()
        # Only the logged-in user's own record can be updated
        db.execute("UPDATE users SET display_name = ?, image_filename = ? WHERE id = ?",
                   (display_name, image_filename, current_user.id))
        db.commit()
        flash("Profile updated successfully!")
        return redirect(url_for("dashboard"))
    return render(PROFILE, user=current_user)


init_db()

if __name__ == "__main__":
    app.run(debug=True)
