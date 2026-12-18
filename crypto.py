"""Функции шифрования, хеширования и генерации паролей."""

import hashlib
import hmac
import os
import secrets
import string

from cryptography.fernet import Fernet, InvalidToken

KEY_PATH = os.environ.get(
    "PASSMAN_KEY", os.path.join(os.path.dirname(os.path.abspath(__file__)), ".key")
)

# Похожие по начертанию символы не различаются: всегда приводим к одному.
#   1, l, I, |  ->  1
#   0, O        ->  0
_SIMILAR = str.maketrans({"l": "1", "I": "1", "|": "1", "O": "0"})


def normalize(password):
    """Приводит похожие символы к одному: l, I, | -> 1; O -> 0."""
    return password.translate(_SIMILAR)


# ---------- ключ Fernet ----------

def load_or_create_key():
    """Читает ключ из файла .key; если файла нет — генерирует новый."""
    if os.path.exists(KEY_PATH):
        with open(KEY_PATH, "rb") as f:
            return f.read().strip()
    key = Fernet.generate_key()
    with open(KEY_PATH, "wb") as f:
        f.write(key)
    return key


def encrypt(text, key):
    return Fernet(key).encrypt(text.encode("utf-8"))


def decrypt(token, key):
    """Расшифровывает пароль. Возвращает None, если ключ не подходит."""
    try:
        return Fernet(key).decrypt(token).decode("utf-8")
    except InvalidToken:
        return None


# ---------- мастер-пароль (SHA-256) ----------

def hash_master(password, salt=None):
    """SHA-256 от соли + нормализованного пароля. Возвращает (salt, hash) в hex."""
    salt = salt or secrets.token_hex(16)
    digest = hashlib.sha256((salt + normalize(password)).encode("utf-8")).hexdigest()
    return salt, digest


def check_master(password, salt, expected_hash):
    _, digest = hash_master(password, salt)
    return hmac.compare_digest(digest, expected_hash)


# ---------- генератор паролей ----------

# В алфавите нет символов, которые нормализация заменила бы: l, I, O, |
_AMBIGUOUS = set("lIO|")
LETTERS = "".join(c for c in string.ascii_letters if c not in _AMBIGUOUS)
DIGITS = string.digits
SYMBOLS = "!@#$%^&*-_=+?"


def generate_password(length=16, use_symbols=True):
    """Случайный стойкий пароль: есть строчные, заглавные, цифры (и спецсимволы)."""
    length = max(length, 8)
    groups = [
        [c for c in LETTERS if c.islower()],
        [c for c in LETTERS if c.isupper()],
        list(DIGITS),
    ]
    if use_symbols:
        groups.append(list(SYMBOLS))
    alphabet = "".join("".join(g) for g in groups)
    rng = secrets.SystemRandom()
    chars = [rng.choice(g) for g in groups]  # хотя бы по одному из каждой группы
    chars += [rng.choice(alphabet) for _ in range(length - len(chars))]
    rng.shuffle(chars)
    return "".join(chars)
