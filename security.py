import secrets
import hmac
import re
from flask import session, request, abort

def generate_csrf_token():
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(32)
    return session["_csrf_token"]

def validate_csrf_token():
    token = request.form.get("csrf_token", "")
    expected = session.get("_csrf_token", "")
    if not token or not expected or not hmac.compare_digest(token, expected):
        abort(403)



def validate_registration(username, email, password, conferma_password):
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

        if password != conferma_password:
            errors.append("Le password non coincidono.")

        return errors