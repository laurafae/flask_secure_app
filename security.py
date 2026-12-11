import secrets
import hmac
import re
from flask import session, request, abort, redirect, url_for, flash
import time
from functools import wraps

#GENERARE E VALIDARE TOKEN CSRF PER LA SICUREZZA:

def generate_csrf_token():
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(32)
    return session["_csrf_token"]

def validate_csrf_token():
    token = request.form.get("csrf_token", "")
    expected = session.get("_csrf_token", "")
    if not token or not expected or not hmac.compare_digest(token, expected):
        abort(403)


#CONFIGURARE E VALIDARE LA REGISTRAZIONE:

def validate_registration(username, email, password, confirm_password):
        errors = []

        if len(username) < 3 or not re.match(r"^[a-zA-Z0-9 ]+$", username):
            errors.append("Username deve contenere almeno 3 caratteri, solo numeri, lettere e spazi")

        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
            errors.append("Inserisci un'email valida")

        if not re.search(r"[A-Z]", password) or not re.search(r"[a-z]", password) or not re.search(r"\d", password) or not re.search(r"[!@#\$%^&*()_+\-=\[\]{}:,.<>?/|\\~]", password):
            errors.append("La password deve contenere almeno una maiuscola, una minuscola, un numero e un carattere speciale")
        for bad in ["'", '"', "--", ";"]:
            if bad in password:
                errors.append("La password contiene caratteri non consentiti (', \", --, ;).")
                break

        if password != confirm_password:
            errors.append("Le password non coincidono.")

        return errors

# LIMITARE I TENTATIVI DI LOGIN

login_attempts = {}

def is_rate_limited(ip):
    now = time.time()
    attempts = login_attempts.get(ip, [])
    valid = [t for t in attempts if now - t < 60]
    login_attempts[ip] = valid
    return len(valid) >= 3

def record_attempt(ip):
    login_attempts.setdefault(ip, []).append(time.time())

# --> spiegazione delle due funzioni sopra:
#1. is_rate_limited(ip):
# 	• Prende l'ora attuale (now = time.time()).
# 	• Recupera la lista dei tentativi per quell'IP (attempts = login_attempts.get(ip, [])).
# 	• Filtra la lista tenendo solo i tentativi avvenuti negli ultimi 60 secondi (valid = [t for t in attempts if now - t < 60]) e aggiorna login_attempts[ip] = valid.
# 	• Restituisce True se len(valid) >= 3, altrimenti False.
# 2. record_attempt(ip):
# Aggiunge time.time() alla lista login_attempts.setdefault(ip, [])

#IMPOSTARE MESSAGGI DI AVVISO DI LOGIN PER UTENTI E ADMIN ATTRAVERSO DECORATORI CHE AVVOLGONO LE RISPETTIVE FUNZIONI:

def login_required(view):
    @wraps(view)
    def wrapped_view(**kwargs):
        if "user_id" not in session:
            flash("Devi effettuare il login", "warning")
            return redirect(url_for("auth.login"))
        else:
            return view(**kwargs)
    return wrapped_view

def admin_required(view):
    @wraps(view)
    def wrapped_view(**kwargs):
        if "user_id" not in session:
            flash("Devi effettuare il login", "Warning")
            return redirect(url_for("auth.login"))
        elif session.get("role") != "admin":
            abort(403)
        else:
            return view(**kwargs)
    return wrapped_view
