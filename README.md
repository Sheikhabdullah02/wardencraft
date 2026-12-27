# Wardencraft: three defensive security tools in Python

Three small Python tools for everyday security: safe sign-in, spotting password guessing, and checking files.

## Safe sign-in

```bash
python accounts.py register amna
```

```bash
python accounts.py login amna
```

- Passwords are never stored, only a salted hash that takes 600,000 rounds to compute.
- Five wrong tries lock the account for five minutes.
- A name that does not exist takes as long to refuse as a wrong password, so guessing names is no use.

## Password guessing

![Two addresses reported from the example log, one marked high](guesses.png)

```bash
python logwatch.py examples/auth.log --threshold 3
```

Reads a Linux sign-in log and lists the addresses that keep failing, as JSON. It reads IPv6 too, and an attacker cannot frame someone else by hiding an address in the user name.

## Checking files

```bash
python filecheck.py ~/Downloads --hashes known-bad.txt
```

Compares each file with a list of known bad SHA-256 hashes. Add `--quarantine` to move the matches aside; nothing moves without it. It also tells you when a photo contains the place it was taken.

## Install and test

```bash
pip install -r requirements.txt
```

```bash
pytest
```

## Limits

- Matching hashes finds only files already known to be bad. Change one byte and it no longer matches, so this does not replace antivirus software.
- Locking accounts lets someone lock another person out on purpose.
- The accounts live in one file, which suits one program at a time.
