"""Runs the layers in the agreed order and builds the verdict.

Order (fixed by design):
  1. Official facts and known scam rules
  2. Community reports
  3. AI judgment (optional, last)

The verdict is NEVER "safe". The three possible levels are:
  likely_scam, risky, unverified ("we can't verify this").
"""
from . import rules
from .ai import AIChecker
from .common import T
from .extract import extract

LIKELY, RISKY = 70, 35
MAX_TEXT, MAX_SENDER = 2000, 40

HEADLINE = {
    "likely_scam": T("This looks like a scam.", "Hii inaonekana kuwa ulaghai."),
    "risky": T("This has warning signs. Be careful.",
               "Hii ina dalili za hatari. Kuwa mwangalifu."),
    "unverified": T(
        "We found no warning signs, but we can't verify this. That does not mean it is safe.",
        "Hatukuona dalili za hatari, lakini hatuwezi kuthibitisha hili. Hiyo haimaanishi "
        "kuwa ni salama."),
}

NEVER_ASK = T("This service will never ask for your PIN, OTP or password.",
              "Huduma hii haitakuomba kamwe PIN, OTP wala nenosiri lako.")

STEP_NO_MONEY = T("Do not send money, and never share your PIN, OTP or password.",
                  "Usitume pesa, na usishiriki kamwe PIN, OTP wala nenosiri lako.")
STEP_333 = T("Forward the message to 333 (free) so Safaricom can act on it.",
             "Tuma ujumbe huo kwa 333 (bila malipo) ili Safaricom ichukue hatua.")
STEP_LOST = T("If you already sent money, call Safaricom on 100 or 200 right away and report "
              "it to the police.",
              "Ikiwa tayari ulituma pesa, piga simu Safaricom kupitia 100 au 200 mara moja "
              "na uripoti polisi.")
STEP_OFFICIAL = T("Check with the company through its official app or website that you find "
                  "yourself, not through the link or number in the message.",
                  "Thibitisha na kampuni kupitia programu au tovuti yake rasmi unayoitafuta "
                  "mwenyewe, si kupitia kiungo au namba iliyo kwenye ujumbe.")
STEP_REPORT = T("If you believe it is a scam, press Report so others are warned.",
                "Ikiwa unaamini ni ulaghai, bonyeza Ripoti ili wengine waonywe.")
STEP_NAME = T("Before you pay, check that the name M-PESA shows matches who you expect.",
              "Kabla ya kulipa, hakikisha jina linaloonyeshwa na M-PESA linalingana na "
              "unayemtarajia.")
STEP_333_UNSURE = T("If it still feels wrong, forward it to 333 (free).",
                    "Ikiwa bado unahisi si sawa, litume kwa 333 (bila malipo).")

COMMUNITY = {
    "phone": T("phone number", "namba ya simu"),
    "paybill": T("paybill number", "namba ya paybill"),
    "till": T("till number", "namba ya till"),
    "domain": T("website", "tovuti"),
}


def _community_findings(found):
    from .common import finding
    out = []
    for kind, n in found:
        pts = 60 if n >= 10 else 45
        label = COMMUNITY[kind]
        out.append(finding("community_" + kind, pts, T(
            f"A {label['en']} in this message was reported as used in scams by {n} different "
            "people. These are user reports; we have not verified them.",
            f"{label['sw'].capitalize()} iliyo kwenye ujumbe huu iliripotiwa kutumika katika "
            f"ulaghai na watu {n} tofauti. Hizi ni ripoti za watumiaji; hatujazithibitisha."),
            kind="community", layer="community"))
    return out


class Checker:
    def __init__(self, lenders, reports, official, ai=None):
        self.lenders = lenders
        self.reports = reports
        self.official = official
        self.ai = ai
        self.protected = rules.protected_identifiers(official)

    @staticmethod
    def clean(text, sender):
        return (text or "").strip()[:MAX_TEXT], (sender or "").strip()[:MAX_SENDER]

    def check(self, text, sender=""):
        text, sender = self.clean(text, sender)
        ex = extract(text, sender)
        layers = {"rules": "used", "community": "used", "ai": "off"}

        # 1. official facts and known scam rules
        findings = rules.run(text, sender, ex, self.lenders, self.official)

        # 2. community reports
        try:
            findings += _community_findings(self.reports.lookup(ex))
        except Exception:  # a broken database must never break the check
            layers["community"] = "unavailable"

        # 3. AI judgment: last, optional, and skipped when the answer is already clear
        hard = any(f["hard"] for f in findings)
        if self.ai is not None and self.ai.enabled:
            if hard or len(text) < 15:
                layers["ai"] = "skipped"
            else:
                result = self.ai.assess(text)
                if result is None:
                    layers["ai"] = "unavailable"
                else:
                    layers["ai"] = "used"
                    findings += AIChecker.to_findings(result)

        score = min(100, sum(f["points"] for f in findings))
        if hard or score >= LIKELY:
            level = "likely_scam"
        elif score >= RISKY:
            level = "risky"
        else:
            level = "unverified"

        order = {"warning": 0, "community": 1, "ai": 2, "official": 3, "note": 4}
        findings.sort(key=lambda f: (order.get(f["kind"], 9), -f["points"]))

        return {
            "level": level,
            "score": score,
            "headline": HEADLINE[level],
            "reasons": [
                {"code": f["code"], "kind": f["kind"], "layer": f["layer"], "text": f["text"]}
                for f in findings
            ],
            "what_to_do": self._steps(level),
            "never_ask": NEVER_ASK,
            "layers": layers,
            "found": {
                "phones": len(ex["phones"]),
                "paybills": len(ex["paybills"]),
                "tills": len(ex["tills"]),
                "websites": len(ex["domains"]),
            },
        }

    @staticmethod
    def _steps(level):
        if level == "unverified":
            return [STEP_NAME, STEP_OFFICIAL, STEP_NO_MONEY, STEP_333_UNSURE]
        return [STEP_NO_MONEY, STEP_333, STEP_LOST, STEP_OFFICIAL, STEP_REPORT]

    def report(self, text, sender, reporter_id):
        text, sender = self.clean(text, sender)
        ex = extract(text, sender)
        result = self.reports.add(ex, reporter_id, protected=self.protected)
        if result["considered"] == 0:
            result["reason"] = "nothing_to_report"
        return result
