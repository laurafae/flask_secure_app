import os
from flask import Flask, session
from dotenv import load_dotenv
import db
from datetime import timedelta
from blueprints.main import main_bp
from blueprints.auth import auth_bp
from blueprints.admin import admin_bp
from security import generate_csrf_token

load_dotenv()


def create_app():
    app=Flask(__name__)
    app.secret_key = os.getenv("SECRET_KEY") # recupera la secret key
    conn, cur = db.get_db() # apre connessione al database
    db.roles(conn, cur) #esegue script SQL per creare le tabelle se non esistono

    app.config["SESSION_COOKIE_HTTPONLY"] = True # impedisce a javascript di leggere il cookie di sessione, offrendo protezione in caso di attacco XSS
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax" # limita l'invio del cookie nelle richieste provenienti da siti esterni, proteggendo dagli attacchi CSRF (consente l'invio solo durante la navigazione normale, come cliccare su un link).
    app.config["SESSION_COOKIE_SECURE"] = False # stabilisce se il cookie può viaggiare solo su connessioni crittografate HTTPS. Va tenuto a False in sviluppo locale (http://127.0.0.1), mentre in produzione va impostato a True per evitare intercettazioni sulla rete.
    app.register_blueprint(main_bp) # collega il Blueprint principale (main) con la Home page e il profilo.
    app.register_blueprint(auth_bp)# collega il Blueprint auth con la Home page e il profilo.
    app.register_blueprint(admin_bp)
    app.jinja_env.globals["csrf_token"] = generate_csrf_token # rende la funzione generate_csrf_token() utilizzabile direttamente dentro tutti i template HTML (Jinja2) come {{ csrf_token() }}
    return app

app = create_app()


if __name__ == "__main__":
    app.run(debug=True)
