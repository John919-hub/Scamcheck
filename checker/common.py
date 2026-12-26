"""Small helpers shared by every layer."""


def T(en, sw):
    """A bilingual text: English and Swahili."""
    return {"en": en, "sw": sw}


def finding(code, points, text, hard=False, kind=None, layer="rules"):
    """One thing a layer noticed.

    kind: "warning" (adds risk), "official" (a verified fact, informational),
          "note" (informational), "community", "ai".
    A finding can only ever ADD risk. Nothing in this project lowers a score.
    """
    if kind is None:
        kind = "warning" if points > 0 else "note"
    return {
        "code": code,
        "points": points,
        "hard": hard,
        "kind": kind,
        "layer": layer,
        "text": text,
    }
