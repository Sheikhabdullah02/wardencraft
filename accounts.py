"""Register and sign in users with safely stored passwords."""
import getpass
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import time
from pathlib import Path

ROUNDS = 600_000  # OWASP's minimum for PBKDF2 with SHA-256
MAX_FAILURES, LOCK_SECONDS = 5, 300


def digest(password, salt, rounds):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, rounds)


def problem(password):
    if len(password) < 12:
        return "Use at least 12 characters."
    if not re.search(r"\d", password) or not re.search(r"[^\w\s]", password):
        return "Include a number and a symbol."


class Accounts:
    def __init__(self, path="users.json"):
        self.path = Path(path)
        self.users = json.loads(self.path.read_text()) if self.path.exists() else {}

    def save(self):
        # Write beside the file, then swap, so a crash cannot leave half a file.
        temp = self.path.with_suffix(".tmp")
        with os.fdopen(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump(self.users, f, indent=2)
        temp.replace(self.path)

    def register(self, name, password):
        if not name or name in self.users:
            return "That name is empty or already taken."
        if reason := problem(password):
            return reason
        salt = secrets.token_bytes(16)
        self.users[name] = {"salt": salt.hex(), "hash": digest(password, salt, ROUNDS).hex(), "rounds": ROUNDS,
                            "failures": 0, "locked_until": 0}
        self.save()

    def login(self, name, password, now=time.time):
        user = self.users.get(name)
        if user is None:
            digest(password, bytes(16), ROUNDS)  # same work, so timing does not reveal which names exist
            return False
        ok = hmac.compare_digest(digest(password, bytes.fromhex(user["salt"]), user["rounds"]).hex(), user["hash"])
        if now() < user["locked_until"]:  # checked after hashing, so a locked account is no faster to refuse
            return False
        user["failures"] = 0 if ok else user["failures"] + 1
        if user["failures"] >= MAX_FAILURES:
            user["failures"], user["locked_until"] = 0, now() + LOCK_SECONDS
        self.save()
        return ok


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("register", "login"):
        sys.exit("Usage: python accounts.py register|login NAME")
    accounts, name, password = Accounts(), sys.argv[2], getpass.getpass()
    if sys.argv[1] == "register":
        sys.exit(accounts.register(name, password) or print("Registered."))
    sys.exit(None if accounts.login(name, password) and not print("Signed in.") else "Wrong name or password, or the account is locked.")
