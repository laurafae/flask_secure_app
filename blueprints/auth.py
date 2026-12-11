from flask import render_template, request, redirect, url_for, flash, Blueprint, session, abort
from werkzeug.security import generate_password_hash, check_password_hash
from db import get_db
from security import validate_csrf_token, validate_registration, is_rate_limited, record_attempt

# Creiamo il Blueprint per raggruppare tutte le rotte legate all'autenticazione

auth_bp = Blueprint("auth", __name__)

# Precalcoliamo un hash fittizio all'avvio del server. 
# Serve nel login per simulare la verifica della password anche quando l'utente non esiste nel DB:
# in questo modo i tempi di risposta restano uguali (difesa da Timing Attack).
DUMMY_HASH = generate_password_hash("DummyP@ss1!")

# ROTTA DI REGISTRAZIONE:
@auth_bp.route("/registra", methods= ["GET", "POST"])
def registra():  # Se l'utente ha inviato il modulo (cliccando sul tasto Registrati)
    if request.method == "POST":
        validate_csrf_token()  # Controlla che il modulo arrivi davvero dal nostro sito (anti-CSRF)
        
        # Legge e pulisce gli input. Normalizziamo (.strip().lower()) SOLO username ed email, MAI le password:
        username = request.form.get("username", "").strip().lower()  # Legge e pulisce gli input. Normalizziamo (.strip().lower()) SOLO username ed email, MAI le password
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

         # Controlla regole di formato e complessità (definita in security.py):
        errors = validate_registration(username, email, password, confirm_password)

        # Controlla sul database se email o username sono già occupati
        # Usiamo i segnaposto (?) per prevenire attacchi di SQL Injection:
        conn, cur = get_db()
        cur.execute("""SELECT id FROM users WHERE email = ?""", (email,))
        if cur.fetchone():
            errors.append("Utente già registrato")

        cur.execute("""SELECT id FROM users WHERE username = ?""", (username,))
        if cur.fetchone():
            errors.append("Username non disponibile")

        # Se c'è almeno un errore, interrompe il salvataggio, mostra gli avvisi 
        # e ricarica il form precompilando username ed email per comodità dell'utente:
        if errors:
            conn.close()
            for error in errors:
                flash(error, "danger")
            return render_template("register.html", username = username, email = email)

        # Cifra (esegue l'hashing) della password prima di salvarla.
        # le password non vanno MAI salvate in chiaro nel database!:
        hash_password = generate_password_hash(password)
        # Recupera l'ID numerico del ruolo base ('user'):
        cur.execute("""SELECT id FROM roles WHERE name = ?""", ("user",))
        role_id = cur.fetchone()[0]

        # Inserisce finalmente il nuovo utente nella tabella 'users':
        cur.execute("""
        INSERT INTO users (username, email, hash_password, role_id) VALUES (?, ?, ?, ?)
        """, (username, email, hash_password , role_id)
    )
        
        # Salva definitivamente le modifiche su file e chiude la connessione:
        conn.commit()
        conn.close()

        # Avvisa l'utente e lo manda alla pagina di login
        flash("Registrazione avvenuta con successo!", "success")
        return redirect(url_for("auth.login"))

    # Se la richiesta è GET (identazione fuori dal "if request.method = POST") (l'utente ha appena aperto la pagina), mostra il form vuoto:
    return render_template("register.html")

# ROTTA DI LOGIN:
@auth_bp.route("/login", methods= ["GET", "POST"])
def login():
    if request.method == "POST":
        validate_csrf_token() #Protezione anti-CSRF

        # Protezione Brute Force (Rate Limiting):
        # Recupera l'IP dell'utente e blocca con errore 429 se supera 3 tentativi al minuto:
        ip = request.remote_addr or "127.0.0.1"
        if is_rate_limited(ip):
            abort(429)
        record_attempt(ip) # Registra questo tentativo nel contatore

        # Legge gli input (identifier può essere sia lo username che l'email):
        identifier = request.form.get("identifier", "").strip().lower()
        password = request.form.get("password", "")

        # Cerca l'utente nel DB unendo (JOIN) la tabella 'roles' per sapere subito se è user o admin:
        conn, cur = get_db()
        cur.execute("""SELECT users.id, users.username, users.hash_password, roles.name FROM users
        JOIN roles ON users.role_id = roles.id WHERE users.username = ? OR users.email = ?""", (identifier, identifier))
        user = cur.fetchone() #Restituisce una tupla: (id, username, hash_password, role_name) o None
        conn.close()

        # Verifica della password + Difesa da Timing Attack:
        if user is None:
            # Se l'utente NON esiste, eseguiamo comunque un calcolo fittizio sull'hash dummy
            # per perdere lo stesso tempo di una verifica reale e non far capire se l'account esiste:
            check_password_hash(DUMMY_HASH, password)
            valid = False
        else:
            # Se l'utente esiste, confronta la password inserita con l'hash salvato (indice 2 della tupla):
            valid = check_password_hash(user[2], password)
        # Se il login fallisce (utente inesistente O password sbagliata), mostra SEMPRE
        # lo stesso messaggio generico per impedire la User Enumeration:
        if not valid:
            flash("Credenziali non valide", "danger")
            return render_template("login.html", identifier = identifier)
        
# identifier = identifier serve a "passare il testimone" da Python (backend) al file HTML (frontend), così l'utente non deve riscrivere da zero il suo username o la sua email se sbaglia la password.
# Quando si fa render_template("login.html", identifier=identifier), quei due nomi identici ai lati dell'uguale (=) hanno ruoli diversi:
# • A sinistra dell'uguale (identifier=): è il nome che inventiamo per la variabile che diventerà disponibile dentro il file HTML Jinja2 ({{ identifier }}).
# • A destra dell'uguale (=identifier): è la variabile Python che abbiamo appena letto dal form (identifier = request.form.get("identifier", ...)), cioè quello che l'utente aveva digitato prima di premere "Accedi".
        
            # Se il login ha successo:
        if valid: 
            session.clear() # Pulisce vecchie sessioni per sicurezza (anti-Session Fixation)
            # Salva i dati identificativi nel cookie di sessione firmato:
            session["user_id"] = user[0]
            session["username"] = user[1]
            session["role"] = user[3]
            # ([0], [1], [3] indicano la posizione (l'indice) delle colonne estratte dalla query SQL)
            flash("Benvenuto!", "success")
            return redirect(url_for("main.profile"))
        
        # Se la richiesta è GET, mostra la pagina con il form di login:
    if request.method == "GET":
        return render_template("login.html")

# ROTTA DI LOGOUT:
@auth_bp.route("/logout", methods= ["POST"])
def logout():
        # Accettiamo solo richieste POST con token CSRF valido per evitare che un sito esterno
        # possa disconnettere l'utente a sua insaputa
        validate_csrf_token()
        session.clear() # Distrugge i dati della sessione
        flash("Disconnessione effettuata", "info")
        return redirect(url_for("main.index"))
        
