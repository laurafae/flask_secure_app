from flask import render_template, request, redirect, url_for, flash, Blueprint
from werkzeug.security import generate_password_hash, check_password_hash
from db import get_db
from security import validate_csrf_token, validate_registration

auth_bp = Blueprint("auth", __name__)

@auth_bp.route("/registra", methods= ["GET", "POST"])
def registra():
    if request.method == "POST":
        validate_csrf_token()
        username = request.form.get("username", "").strip().lower()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        errors = validate_registration(username, email, password, confirm_password)

        conn, cur = get_db()
        cur.execute("""SELECT id FROM users WHERE email = ?""", (email,))
        if cur.fetchone():
            errors.append("Utente già registrato")

        cur.execute("""SELECT id FROM users WHERE username = ?""", (username,))
        if cur.fetchone():
            errors.append("Username non disponibile")

        if errors:
            conn.close()
            for error in errors:
                flash(error, "danger")
            return render_template("register.html", username = username, email = email)

        hash_password = generate_password_hash(password)
        cur.execute("""SELECT id FROM roles WHERE name = ?""", ("user",))
        role_id = cur.fetchone()[0]

        cur.execute("""
        INSERT INTO users (username, email, hash_password, role_id) VALUES (?, ?, ?, ?)
        """, (username, email, hash_password , role_id)
    )

        conn.commit()
        conn.close()

        flash("Registrazione avvenuta con successo!", "success")
        return redirect(url_for("auth.login"))

    return render_template("register.html")