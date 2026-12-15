from flask import Blueprint, render_template
from db import get_db
from security import admin_required

admin_bp = Blueprint("admin", __name__, url_prefix="/admin")

@admin_bp.route("/dashboard")
@admin_required
def dashboard():
    conn, cur = get_db()
    cur.execute("""SELECT users.id, users.username, users.email, roles.name, users.created_at FROM users JOIN roles ON users.role_id = roles.id ORDER BY users.id ASC""")
    users = cur.fetchall()
    conn.close()
    return render_template("admin_dashboard.html", users = users)