"""Менеджер паролей — CLI.

Использование:
    python main.py add [название]
    python main.py get <название>
    python main.py list
    python main.py delete <название>
    python main.py new [название] [--length N] [--no-symbols]
    python main.py            — интерактивный режим
"""

import argparse
import sys
from getpass import getpass

import crypto
import storage

MAX_ATTEMPTS = 3


# ---------- вход ----------

def ensure_master():
    """Первый запуск: задать мастер-пароль. Дальше: проверить его. Возвращает True при успехе."""
    master = storage.get_master()
    if master is None:
        print("Первый запуск. Придумайте мастер-пароль для входа.")
        while True:
            pw = getpass("Новый мастер-пароль: ")
            if len(pw) < 4:
                print("Слишком короткий, нужно хотя бы 4 символа.")
                continue
            if getpass("Повторите: ") != pw:
                print("Пароли не совпадают, попробуйте ещё раз.")
                continue
            storage.set_master(*crypto.hash_master(pw))
            print("Мастер-пароль сохранён (в базе хранится только его SHA-256 хеш).\n")
            return True

    salt, pw_hash = master
    for attempt in range(1, MAX_ATTEMPTS + 1):
        if crypto.check_master(getpass("Мастер-пароль: "), salt, pw_hash):
            return True
        left = MAX_ATTEMPTS - attempt
        print(f"Неверный пароль. Осталось попыток: {left}" if left else "Неверный пароль.")
    return False


# ---------- команды ----------

def _ask(prompt, value=None):
    while not value:
        value = input(prompt).strip()
    return value


def _save(name, login, password, key):
    """Сохраняет запись; если такая уже есть — спрашивает, перезаписать ли."""
    normalized = crypto.normalize(password)
    if normalized != password:
        print("Внимание: похожие символы приведены к одному (l, I, | -> 1; O -> 0).")
    token = crypto.encrypt(normalized, key)
    if storage.add_entry(name, login, token):
        print(f"Запись «{name}» сохранена.")
        return
    if input(f"Запись «{name}» уже есть. Перезаписать? (д/н): ").strip().lower() in ("д", "y", "да", "yes"):
        storage.update_entry(name, login, token)
        print(f"Запись «{name}» обновлена.")
    else:
        print("Отменено.")


def cmd_add(args, key):
    name = _ask("Название (например, Google): ", args.name)
    login = _ask("Логин: ")
    password = getpass("Пароль (Enter — сгенерировать): ")
    if not password:
        password = crypto.generate_password()
        print(f"Сгенерирован пароль: {password}")
    _save(name, login, password, key)


def cmd_get(args, key):
    name = _ask("Название: ", args.name)
    entry = storage.get_entry(name)
    if not entry:
        print(f"Запись «{name}» не найдена.")
        return 1
    password = crypto.decrypt(entry["password"], key)
    if password is None:
        print("Не удалось расшифровать: файл .key не подходит к этой базе.")
        return 1
    print(f"Название: {entry['name']}\nЛогин:    {entry['login']}\nПароль:   {password}")
    return 0


def cmd_list(args, key):
    entries = storage.list_entries()
    if not entries:
        print("Записей пока нет. Добавьте: python main.py add")
        return
    w_name = max(len("Название"), *(len(e["name"]) for e in entries))
    w_login = max(len("Логин"), *(len(e["login"]) for e in entries))
    print(f"{'Название':<{w_name}}  {'Логин':<{w_login}}  Добавлено")
    print(f"{'-' * w_name}  {'-' * w_login}  {'-' * 19}")
    for e in entries:
        print(f"{e['name']:<{w_name}}  {e['login']:<{w_login}}  {e['created_at']}")
    print(f"\nВсего записей: {len(entries)}")


def cmd_delete(args, key):
    name = _ask("Название: ", args.name)
    if not storage.get_entry(name):
        print(f"Запись «{name}» не найдена.")
        return 1
    if input(f"Удалить «{name}»? (д/н): ").strip().lower() not in ("д", "y", "да", "yes"):
        print("Отменено.")
        return 0
    storage.delete_entry(name)
    print(f"Запись «{name}» удалена.")
    return 0


def cmd_new(args, key):
    password = crypto.generate_password(args.length, use_symbols=not args.no_symbols)
    print(f"Новый пароль: {password}")
    if args.name or input("Сохранить в базу? (д/н): ").strip().lower() in ("д", "y", "да", "yes"):
        name = _ask("Название (например, Google): ", args.name)
        login = _ask("Логин: ")
        _save(name, login, password, key)


COMMANDS = {
    "add": cmd_add,
    "get": cmd_get,
    "list": cmd_list,
    "delete": cmd_delete,
    "new": cmd_new,
}


# ---------- разбор аргументов ----------

def build_parser():
    parser = argparse.ArgumentParser(
        prog="main.py", description="Менеджер паролей с шифрованием (SQLite3 + Fernet)."
    )
    sub = parser.add_subparsers(dest="command", metavar="команда")

    p = sub.add_parser("add", help="добавить новую запись")
    p.add_argument("name", nargs="?", help="название, например Google")

    p = sub.add_parser("get", help="получить пароль по названию")
    p.add_argument("name", nargs="?", help="название записи")

    sub.add_parser("list", help="список записей (названия и логины)")

    p = sub.add_parser("delete", help="удалить запись по названию")
    p.add_argument("name", nargs="?", help="название записи")

    p = sub.add_parser("new", help="сгенерировать новый пароль")
    p.add_argument("name", nargs="?", help="сразу сохранить под этим названием")
    p.add_argument("--length", "-l", type=int, default=16, help="длина пароля (по умолчанию 16)")
    p.add_argument("--no-symbols", action="store_true", help="без спецсимволов")
    return parser


def interactive(parser, key):
    print("Команды: add, get, list, delete, new, help, exit")
    while True:
        try:
            line = input("\n> ").strip()
        except EOFError:
            break
        if not line:
            continue
        if line in ("exit", "quit", "выход"):
            break
        if line == "help":
            parser.print_help()
            continue
        try:
            args = parser.parse_args(line.split())
        except SystemExit:
            continue
        if args.command:
            COMMANDS[args.command](args, key)


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):  # кириллица в консоли Windows
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass

    parser = build_parser()
    args = parser.parse_args(argv)

    storage.init_db()
    key = crypto.load_or_create_key()

    try:
        if not ensure_master():
            return 1
        if args.command:
            return COMMANDS[args.command](args, key) or 0
        interactive(parser, key)
        return 0
    except (KeyboardInterrupt, EOFError):
        print("\nВыход.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
