"""Функции для работы с базой данных SQLite3."""

import os
import sqlite3

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("PASSMAN_DB", os.path.join(BASE_DIR, "passwords.db"))


def _connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Проверяет наличие таблиц и при необходимости создаёт их."""
    with _connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS master (
                id      INTEGER PRIMARY KEY CHECK (id = 1),
                salt    TEXT NOT NULL,
                hash    TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS entries (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                name      TEXT NOT NULL UNIQUE COLLATE NOCASE,
                login     TEXT NOT NULL,
                password  BLOB NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime'))
            )
            """
        )


# ---------- мастер-пароль ----------

def get_master():
    """Возвращает (salt, hash) или None, если мастер-пароль ещё не задан."""
    with _connect() as conn:
        row = conn.execute("SELECT salt, hash FROM master WHERE id = 1").fetchone()
    return (row["salt"], row["hash"]) if row else None


def set_master(salt, pw_hash):
    with _connect() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO master (id, salt, hash) VALUES (1, ?, ?)", (salt, pw_hash)
        )


# ---------- записи ----------

def add_entry(name, login, encrypted_password):
    """Добавляет запись. Возвращает False, если запись с таким названием уже есть."""
    try:
        with _connect() as conn:
            conn.execute(
                "INSERT INTO entries (name, login, password) VALUES (?, ?, ?)",
                (name, login, encrypted_password),
            )
        return True
    except sqlite3.IntegrityError:
        return False


def update_entry(name, login, encrypted_password):
    with _connect() as conn:
        conn.execute(
            "UPDATE entries SET login = ?, password = ? WHERE name = ?",
            (login, encrypted_password, name),
        )


def get_entry(name):
    with _connect() as conn:
        row = conn.execute("SELECT * FROM entries WHERE name = ?", (name,)).fetchone()
    return dict(row) if row else None


def list_entries():
    with _connect() as conn:
        rows = conn.execute(
            "SELECT name, login, created_at FROM entries ORDER BY name COLLATE NOCASE"
        ).fetchall()
    return [dict(r) for r in rows]


def delete_entry(name):
    """Удаляет запись. Возвращает True, если что-то удалено."""
    with _connect() as conn:
        cur = conn.execute("DELETE FROM entries WHERE name = ?", (name,))
    return cur.rowcount > 0
