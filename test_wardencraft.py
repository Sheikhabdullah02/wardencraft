import hashlib

import accounts
import filecheck
import logwatch
import pytest
from PIL import Image

GOOD = "correct horse 9!"


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setattr(accounts, "ROUNDS", 1000)
    s = accounts.Accounts(tmp_path / "users.json")
    assert s.register("amna", GOOD) is None
    return s


def test_password_is_not_stored(store):
    assert GOOD not in store.path.read_text()
    assert store.path.stat().st_mode & 0o077 == 0


def test_login_survives_a_restart(store):
    again = accounts.Accounts(store.path)
    assert again.login("amna", GOOD) and not again.login("amna", "wrong") and not again.login("nobody", GOOD)


def test_weak_and_repeated_registrations(store):
    assert store.register("amna", GOOD) and store.register("b", "short1!") and store.register("b", "nonumbersatall!")


def test_lock_after_five_failures_then_release(store):
    for _ in range(5):
        store.login("amna", "wrong", now=lambda: 100)
    assert not store.login("amna", GOOD, now=lambda: 101)
    assert store.login("amna", GOOD, now=lambda: 100 + accounts.LOCK_SECONDS)


def test_logwatch_counts_and_levels():
    lines = ["Failed password for root from 203.0.113.9 port 22 ssh2"] * 6 + [
        "Failed password for invalid user x from 2001:db8::1 port 22 ssh2"] * 3 + [
        "Accepted password for amna from 203.0.113.9 port 22 ssh2",
        # An attacker chose this user name to frame another address
        "Failed password for invalid user a from 198.51.100.1 port 1 from 203.0.113.50 port 22 ssh2"]
    counts = logwatch.failures(lines)
    assert counts == {"203.0.113.9": 6, "2001:db8::1": 3, "203.0.113.50": 1}
    assert [r["level"] for r in logwatch.report(counts, 3)] == ["high", "medium"]


def test_empty_files_are_never_flagged(tmp_path):
    (tmp_path / "hashes.txt").write_text(filecheck.EMPTY)
    (tmp_path / "empty").touch()
    assert filecheck.scan(tmp_path, filecheck.load_hashes(tmp_path / "hashes.txt"), tmp_path / "vault") == []


def test_quarantine_moves_only_known_files(tmp_path):
    folder, vault = tmp_path / "in", tmp_path / "vault"
    folder.mkdir()
    (folder / "bad.txt").write_bytes(b"bad")
    (folder / "fine.txt").write_bytes(b"fine")
    bad = {hashlib.sha256(b"bad").hexdigest()}
    filecheck.scan(folder, bad, vault)
    assert (folder / "bad.txt").exists()  # nothing moves without --quarantine
    filecheck.scan(folder, bad, vault, move=True)
    assert [p.name for p in folder.iterdir()] == ["fine.txt"]
    assert len(list(vault.glob("*.quarantined"))) == 1


def test_photo_location(tmp_path):
    exif = Image.Exif()
    exif.get_ifd(0x8825).update({1: "S", 2: (24.0, 30.0, 0.0), 3: "E", 4: (67.0, 0.0, 36.0)})
    Image.new("RGB", (4, 4)).save(tmp_path / "a.jpg", exif=exif)
    assert filecheck.location(tmp_path / "a.jpg") == (-24.5, 67.01)
