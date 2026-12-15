from flask import Blueprint, render_template, request, redirect, url_for, flash, session, abort
from db import get_db
from security import login_required, validate_csrf_token
import re

main_bp = Blueprint("main", __name__)

@main_bp.route("/")
def index():
    return render_template("index.html")

@main_bp.route("/profile")
@login_required
def profile():
    conn, cur = get_db()
    cur.execute("""
    SELECT users.id, users.username, users.email, users.created_at, roles.name FROM users JOIN roles ON users.role_id = roles.id WHERE users.id = ?""",(session["user_id"],))
    user = cur.fetchone()
    conn.close()
    return render_template("profile.html", user=user)

@main_bp.route("/users/<int:user_id>/edit", methods=["POST"])
@login_required
def edit_user(user_id):
    validate_csrf_token()
    if session["user_id"] != user_id and session.get("role") != "admin":
        abort(403)

    new_email = request.form.get("email","").strip().lower()
    if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", new_email):
        flash("Inserisci un'email valida", "danger")
        return redirect(url_for("main.profile"))

    conn, cur = get_db()
    cur.execute("""SELECT id FROM users WHERE email = ? AND id != ?""", (new_email, user_id))
    if cur.fetchone():
        conn.close()
        flash ("Email già in uso da un altro account", "danger")
        return redirect(url_for("main.profile"))

    cur.execute("""UPDATE users SET email = ? WHERE id = ?""", (new_email, user_id))
    conn.commit()
    conn.close()

    flash("Profilo aggiornato con successo!", "success")
    return redirect(url_for("main.profile"))


@main_bp.route("/users/<int:user_id>/delete", methods=["POST"])
@login_required
def delete_user(user_id):
    validate_csrf_token()
    if session["user_id"] != user_id and session.get("role") != "admin":
        abort(403)

    conn, cur = get_db()

    cur.execute("""DELETE FROM users WHERE id = ?""", (user_id,))
    conn.commit()
    conn.close()

    if session["user_id"] == user_id:
        session.clear()
        flash("Profilo eliminato con successo!", "success")
        return redirect(url_for("main.index"))

    flash("Account eliminato con successo!", "success")
    return redirect(url_for("admin.dashboard"))