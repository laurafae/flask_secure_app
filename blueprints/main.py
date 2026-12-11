from flask import Blueprint, render_template, request, redirect, url_for, flash, session, abort
from db import get_db
from security import login_required, validate_csrf_token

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