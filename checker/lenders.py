"""CBK-licensed digital lenders: load the list and match names against text."""
import json
import re
from pathlib import Path

SUFFIX_WORDS = {"limited", "ltd", "kenya", "inc", "company", "the", "plc"}
GENERIC_WORDS = {"loan", "loans", "cash", "credit", "capital", "pesa", "kash",
                 "finance", "lender", "lenders"}
LEADING_STOPWORDS = {"get", "apply", "need", "your", "the", "an", "instant", "easy",
                     "free", "personal", "business", "mobile", "digital", "online"}
NOT_LENDERS = {"safaricom", "fuliza", "mpesa", "m-pesa"}

LOAN_RE = re.compile(r"\b(?:loans?|mkopo|kukopa|borrow(?:ing)?|digital lender|loan app)\b", re.I)
CANDIDATE_RE = re.compile(
    r"\b([A-Z][A-Za-z0-9]+(?:\s[A-Z][A-Za-z0-9]+){0,2}\s"
    r"(?:Loans?|Cash|Credit|Capital|Pesa|Kash|Finance|Lenders?))\b"
)


def norm(s):
    s = re.sub(r"[^a-z0-9 ]", " ", s.lower())
    return " ".join(w for w in s.split() if w not in SUFFIX_WORDS)


class Lenders:
    def __init__(self, path):
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        self.complete = bool(data.get("complete", False))
        self.updated = data.get("updated", "unknown")
        self.source = data.get("source", "")
        self.entries = []  # (display name, {normalised names})
        for item in data.get("lenders", []):
            names = [item["name"], *item.get("trading", [])]
            keys = {norm(n) for n in names if len(norm(n)) >= 4}
            if keys:
                self.entries.append((item["name"], keys))

    def find_in(self, text):
        """Licensed lenders (from our list) that are mentioned in the text."""
        padded = f" {norm(text)} "
        return [name for name, keys in self.entries
                if any(f" {k} " in padded for k in keys)]

    def is_known(self, candidate):
        padded = f" {norm(candidate)} "
        return any(f" {k} " in padded for _, keys in self.entries for k in keys)

    def mentions_loan(self, text):
        return bool(LOAN_RE.search(text))

    def candidates(self, text):
        """Things that look like a lender name, e.g. 'QuickCash Loans'."""
        out = []
        for m in CANDIDATE_RE.finditer(text):
            tokens = m.group(1).split()
            while tokens and tokens[0].lower() in LEADING_STOPWORDS:
                tokens.pop(0)
            if len(tokens) < 2 or all(t.lower() in GENERIC_WORDS for t in tokens):
                continue
            name = " ".join(tokens)
            if any(w in NOT_LENDERS for w in name.lower().split()):
                continue
            if name not in out:
                out.append(name)
        return out
