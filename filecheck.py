"""Compare files with a list of known bad SHA-256 hashes, and show where photos were taken."""
import argparse
import hashlib
import os
import time
from pathlib import Path

from PIL import ExifTags, Image, UnidentifiedImageError

EMPTY = hashlib.sha256().hexdigest()


def load_hashes(path):
    words = (line.split("#")[0].strip().lower() for line in Path(path).read_text().splitlines())
    # Every empty file has the same hash, so listing it would flag harmless files.
    return {w for w in words if len(w) == 64} - {EMPTY}


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def location(path):
    """Latitude and longitude stored in a photo, or None."""
    try:
        with Image.open(path) as image:
            gps = image.getexif().get_ifd(ExifTags.IFD.GPSInfo)
        place = []
        for value, ref in ((2, 1), (4, 3)):
            degrees, minutes, seconds = map(float, gps[value])
            place.append((degrees + minutes / 60 + seconds / 3600) * (-1 if gps[ref] in ("S", "W") else 1))
        return tuple(round(p, 6) for p in place)
    except (UnidentifiedImageError, OSError, KeyError, ValueError, ZeroDivisionError):
        return None


def quarantine(path, vault):
    """Move a file aside, make it unreadable to other users, and log where it came from."""
    vault.mkdir(mode=0o700, exist_ok=True)
    target = vault / f"{time.time_ns()}_{path.name}.quarantined"
    origin = path.resolve()
    os.replace(path, target)
    target.chmod(0o400)
    with open(vault / "log.txt", "a", encoding="utf-8") as log:
        log.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')}\t{origin}\t{target.name}\n")
    return target


def scan(root, bad, vault, move=False):
    root, vault, found = Path(root), Path(vault), []
    files = [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.is_file() and not p.is_symlink())
    for path in files:
        if vault.resolve() in path.resolve().parents:
            continue
        try:
            known = sha256(path) in bad
        except OSError as error:
            print(f"could not read  {path}: {error.strerror}")
            continue
        if known:
            found.append(path)
            print(f"KNOWN BAD       {path}")
            if move:
                print(f"  moved to      {quarantine(path, vault)}")
        elif place := location(path):
            print(f"photo location  {path}: {place[0]}, {place[1]}")
    print(f"{len(files)} files checked, {len(found)} known bad")
    return found


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path")
    parser.add_argument("--hashes", required=True, help="text file with one SHA-256 per line")
    parser.add_argument("--quarantine", action="store_true", help="move known bad files to --vault")
    parser.add_argument("--vault", default="quarantine")
    args = parser.parse_args()
    if not Path(args.path).exists():
        parser.error(f"{args.path} does not exist")
    raise SystemExit(1 if scan(args.path, load_hashes(args.hashes), args.vault, args.quarantine) else 0)
