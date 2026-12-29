"""Layer 2: community reports.

Privacy by design:
  * The message text is NEVER stored.
  * Phone numbers, paybills, tills and websites are stored only as keyed hashes
    (HMAC-SHA256 with a secret key kept outside the database). If someone steals
    the database they cannot read the numbers out of it.
  * Reporters are stored as keyed hashes too, only so one person cannot report
    the same thing twice or flood the system.

Abuse resistance:
  * An identifier is only used as a warning after THRESHOLD different people
    reported it.
  * One reporter can file at most DAILY_CAP reports a day.
  * Official numbers and websites, and giant platforms (Facebook, WhatsApp,
    link shorteners...), can never be stored.
  * Reports expire after MAX_AGE_DAYS because phone numbers get recycled.
"""
import hashlib
import hmac
import os
import secrets
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from .extract import is_platform

DAY = 86400


class ReportStore:
    def __init__(self, db_path, key_path, threshold=3, daily_cap=20, max_age_days=180):
        self.db_path = str(db_path)
        self.threshold = threshold
        self.daily_cap = daily_cap
        self.max_age = max_age_days * DAY
        self.key = self._load_key(Path(key_path))
        with closing(self._connect()) as con, con:
            con.execute(
                """CREATE TABLE IF NOT EXISTS reports (
                       kind TEXT NOT NULL,
                       ident TEXT NOT NULL,
                       reporter TEXT NOT NULL,
                       day INTEGER NOT NULL,
                       created INTEGER NOT NULL,
                       PRIMARY KEY (kind, ident, reporter))"""
            )
            con.execute("CREATE INDEX IF NOT EXISTS by_reporter_day ON reports(reporter, day)")

    # ---- plumbing
    def _connect(self):
        return sqlite3.connect(self.db_path, timeout=10)

    @staticmethod
    def _load_key(path):
        if path.exists():
            key = path.read_bytes()
            if len(key) != 32:
                raise ValueError(
                    f"Invalid report key at {path}: expected 32 bytes, got {len(key)}. "
                    "Restore the original key or investigate the file; do not replace it "
                    "if existing reports must remain verifiable."
                )
            return key

        path.parent.mkdir(parents=True, exist_ok=True)
        key = secrets.token_bytes(32)
        path.write_bytes(key)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return key

    def _h(self, label, value):
        return hmac.new(self.key, f"{label}:{value}".encode("utf-8"), hashlib.sha256).hexdigest()

    @staticmethod
    def identifiers(ex):
        """What we are willing to look up or store, from an extraction."""
        out = [("phone", p) for p in ex["phones"]]
        out += [("paybill", p) for p in ex["paybills"]]
        out += [("till", t) for t in ex["tills"]]
        out += [("domain", d) for d in ex["domains"] if not is_platform(d)]
        return out

    # ---- reading
    def lookup(self, ex, now=None):
        """[(kind, number_of_different_reporters)] for identifiers reported enough times."""
        now = now or time.time()
        found = []
        with closing(self._connect()) as con:
            for kind, value in self.identifiers(ex):
                (n,) = con.execute(
                    "SELECT COUNT(*) FROM reports WHERE kind=? AND ident=? AND created>=?",
                    (kind, self._h(kind, value), int(now - self.max_age)),
                ).fetchone()
                if n >= self.threshold:
                    found.append((kind, n))
        return found

    # ---- writing
    def add(self, ex, reporter_id, protected=(), now=None):
        """Store reports. Returns {"stored": n, "ignored": n, "limited": bool}."""
        now = int(now or time.time())
        day = now // DAY
        reporter = self._h("reporter", reporter_id)
        wanted = [(k, v) for k, v in self.identifiers(ex) if (k, v) not in set(protected)]
        ignored = len(self.identifiers(ex)) - len(wanted)
        stored, limited = 0, False
        with closing(self._connect()) as con, con:
            (today,) = con.execute(
                "SELECT COUNT(*) FROM reports WHERE reporter=? AND day=?", (reporter, day)
            ).fetchone()
            for kind, value in wanted:
                if today + stored >= self.daily_cap:
                    limited = True
                    break
                cur = con.execute(
                    "INSERT OR IGNORE INTO reports(kind, ident, reporter, day, created) "
                    "VALUES (?,?,?,?,?)",
                    (kind, self._h(kind, value), reporter, day, now),
                )
                stored += cur.rowcount
        return {"stored": stored, "ignored": ignored, "limited": limited,
                "considered": len(wanted)}
