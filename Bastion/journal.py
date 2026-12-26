import hashlib
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from classification import masquer


class JournalBastion:
    def __init__(self, db_path: Path):
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(db_path))
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT, action_type TEXT, cible TEXT, niveau TEXT,
                decision TEXT, code_regle TEXT, resume TEXT,
                prev_hash TEXT, entry_hash TEXT
            )
        """)
        self.conn.commit()

    def _hash(self, prev_h, ts, atype, cible, niv, dec, regle, res):
        s = f"{prev_h}|{ts}|{atype}|{cible}|{niv}|{dec}|{regle}|{res}"
        return hashlib.sha256(s.encode("utf-8")).hexdigest()

    def ajouter(self, atype, cible, niveau, decision, code_regle, resume):
        ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
        resume_safe = masquer(resume)
        row = self.conn.execute("SELECT entry_hash FROM logs ORDER BY id DESC LIMIT 1").fetchone()
        prev_h = row["entry_hash"] if row else "0" * 64
        eh = self._hash(prev_h, ts, atype, cible, niveau, decision, code_regle, resume_safe)
        self.conn.execute(
            "INSERT INTO logs (ts, action_type, cible, niveau, decision, code_regle, resume, prev_hash, entry_hash) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (ts, atype, cible, niveau, decision, code_regle, resume_safe, prev_h, eh),
        )
        self.conn.commit()

    def verifier_integrite(self):
        rows = self.conn.execute("SELECT * FROM logs ORDER BY id ASC").fetchall()
        prev_h = "0" * 64
        for r in rows:
            calc = self._hash(prev_h, r["ts"], r["action_type"], r["cible"], r["niveau"], r["decision"], r["code_regle"], r["resume"])
            if r["prev_hash"] != prev_h or r["entry_hash"] != calc:
                return False, f"Alteration detectee ligne {r['id']}"
            prev_h = r["entry_hash"]
        return True, f"Chaine SHA-256 intacte ({len(rows)} entrees)"

    def lister(self, limite=15):
        return self.conn.execute("SELECT * FROM logs ORDER BY id DESC LIMIT ?", (limite,)).fetchall()

    def fermer(self):
        self.conn.close()
