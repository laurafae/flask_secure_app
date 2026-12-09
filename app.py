import os
from flask import Flask, session
from dotenv import load_dotenv
import db
from datetime import timedelta
load_dotenv()


def create_app():
    app=Flask(__name__)
    app.secret_key = os.getenv("SECRET_KEY")
    conn, cur = db.get_db()
    db.roles(conn, cur)
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SESSION_COOKIE_SECURE"] = False
    return app

app = create_app()
if __name__ == "__main__":
    app.run(debug=True)
