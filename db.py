import sqlite3
from pathlib import Path
from flask import g


BASE_DIR = Path(__file__).parent.resolve()

def get_db():
    connection = sqlite3.connect(BASE_DIR / "database.db")
    connection.execute("PRAGMA foreign_keys = ON;")
    cursor = connection.cursor()
   

    return connection, cursor

def roles(connection: sqlite3.Connection, cursor: sqlite3.Cursor):
    cursor.executescript(
        """
        CREATE TABLE IF NOT EXISTS roles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE
            );

        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            email TEXT NOT NULL UNIQUE,
            hash_password TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            role_id INTEGER NOT NULL,
            FOREIGN KEY (role_id) REFERENCES roles (id)
            );
        
        INSERT OR IGNORE INTO roles (name) VALUES ('user'), ('admin');
        """
    )

    connection.commit()
    connection.close()
