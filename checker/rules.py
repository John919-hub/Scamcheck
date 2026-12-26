"""Layer 1: official facts and known scam patterns.

Deterministic. No AI, no guessing. Every warning here can only ADD risk;
a "good sign" is shown as information and never lowers the score, because
scammers copy real names, numbers and logos.
"""
import difflib
import json
import re
from pathlib import Path

from .common import T, finding
from .extract import GROUP_HOSTS, SHORTENERS, is_platform, normalize_phone

SAFARICOM_CALLS_FROM = "254722000000"


def rx(pattern):
    return re.compile(pattern, re.I)


def load_official(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    data.setdefault("brands", [])
    data.setdefault("paybills", {})
    data.setdefault("tills", {})
    return data


def protected_identifiers(official):
    """Identifiers that must never be stored as 'reported scams'."""
    prot = {("phone", SAFARICOM_CALLS_FROM)}
    for brand in official.get("brands", []):
        for d in brand.get("official_domains", []):
            prot.add(("domain", d))
    for n in official.get("paybills", {}):
        prot.add(("paybill", str(n)))
    for n in official.get("tills", {}):
        prot.add(("till", str(n)))
    return prot


# ---------------------------------------------------------------- patterns

VERB = (r"(?:send|share|give|tell|provide|enter|reply\s+with|confirm|submit|verify|"
        r"read\s+out|toa|tuma|nipe|nitumie|tupe|thibitisha|andika)")
SECRET = (r"(?:m-?pesa\s+)?(?:pin|otp|one[- ]time\s+(?:pin|password|code)|password|"
          r"passcode|nywila|namba\s+ya\s+siri|verification\s+code|confirmation\s+code|msimbo)")
ASKS_SECRET = [
    rx(rf"\b{VERB}\b[^.\n]{{0,45}}?\b{SECRET}\b"),
    rx(rf"\b(?:need|requires?|want|ask(?:ing)?\s+for)\b[^.\n]{{0,25}}?\b{SECRET}\b"),
    rx(r"\b(?:send|share|give|tell|read|tuma|nipe|nitumie)\b[^.\n]{0,30}\bcode\s+"
       r"(?:you|that\s+you|we)\s+(?:just\s+)?(?:received|got|sent)"),
]
NEGATION = rx(r"\b(?:never|do\s+not|don'?t|dont|should\s+not|shouldn'?t|will\s+not|"
              r"won'?t|usishiriki|usitume|usimpe|usitoe|usimwambie|usimtumie|kamwe|"
              r"hatuombi|hatutawahi)\b")

FEE_WORDS = (r"(?:registration|processing|insurance|admin(?:istration)?|verification|"
             r"activation|clearance|facilitation|release|legal|handling|tax|delivery|"
             r"customs|application|membership|training|medical|visa)")
FEE = rf"{FEE_WORDS}\s+(?:fee|fees|charge|charges|cost|costs|payment|deposit)"
UPFRONT = [
    rx(rf"\b(?:pay|send|deposit|tuma|lipa|weka)\b[^.\n]{{0,60}}?\b{FEE}\b"),
    rx(rf"\b{FEE}\b[^.\n]{{0,40}}?(?:ksh|kes|sh)\.?\s*\d"),
    rx(r"\b(?:pay|send|deposit|tuma|lipa|weka)\b[^.\n]{0,40}\bada\s+ya\s+\w+"),
    rx(r"\bada\s+ya\s+\w+[^.\n]{0,40}(?:ksh|kes|sh)\.?\s*\d"),
]
DEDUCTED = rx(r"\bdeduct\w*\b")

GUARANTEE = [
    rx(r"\bguarantee[d]?\s+(?:daily\s+|weekly\s+|monthly\s+)?(?:returns?|profits?|income|earnings?|payouts?)"),
    rx(r"\bdouble\s+(?:your\s+)?(?:money|investment|deposit)"),
    rx(r"\b\d{1,4}\s*%\s*(?:daily|per\s+day|a\s+day|weekly|per\s+week|every\s+(?:day|week))"),
    rx(r"\b(?:earn|make|pata)\s+(?:up\s+to\s+)?(?:ksh|kes|sh)\.?\s*[\d,]+\s*(?:daily|per\s+day|a\s+day|every\s+day|kwa\s+siku|kila\s+siku)"),
    rx(r"\b(?:risk[- ]free|no\s+risk|bila\s+hatari)\b"),
    rx(r"\bfaida\s+(?:ya\s+)?(?:uhakika|ya\s+haraka)"),
]
FOREX = rx(r"\b(?:forex|crypto(?:currency)?|bitcoin|binary\s+options?|usdt)\b")
CONTACT_OFF_PLATFORM = rx(r"\b(?:whatsapp|telegram|dm|inbox|t\.me|wa\.me)\b")

PRIZE = rx(r"\b(?:you(?:'ve|\s+have)?\s+(?:won|been\s+selected|been\s+chosen)|"
           r"congratulations?[^.\n]{0,60}\bwon|lucky\s+winner|umeshinda|umechaguliwa|"
           r"bahati\s+nasibu)\b")
CLAIM = rx(r"\b(?:claim|collect|redeem|dai|chukua)\b")

REFUND = [
    rx(r"\b(?:sent|transferred|deposited|tumia|nimekutumia|imetumwa)\b[^.\n]{0,60}\b"
       r"(?:by\s+mistake|wrongly|in\s+error|erroneously|kimakosa|kwa\s+makosa)\b"),
    rx(r"\b(?:please|kindly|tafadhali)\b[^.\n]{0,20}\b(?:refund|reverse|return|rudisha|"
       r"nirudishie|nirejeshee)\b"),
    rx(r"\b(?:rudisha|nirudishie|nirejeshee)\b[^.\n]{0,40}\bpesa\b"),
]
DOUBLE_REG = rx(r"double\s+registration|usajili\s+maradufu|usajili\s+mara\s+mbili")
BLOCK_TARGET = rx(r"\b(?:line|sim|number|laini|namba|account|akaunti)\b")
BLOCK_WORD = rx(r"\b(?:blocked|barred|deactivated|suspended|disconnected|frozen|zimwa|"
                r"kuzimwa|kufungwa|itazimwa|itafungwa|imezuiwa)\b")
BLOCK_ACTION = rx(r"\b(?:call|click|send|share|provide|update|confirm|verify|piga|"
                  r"bonyeza|tuma|thibitisha)\b")
URGENCY = rx(r"\b(?:urgent(?:ly)?|immediately|right\s+now|asap|act\s+now|last\s+chance|"
             r"expires?\s+(?:today|soon|in)|within\s+\d+\s*(?:hours?|hrs?|minutes?|mins?)|"
             r"haraka|sasa\s+hivi|mara\s+moja|leo\s+tu)\b")

FULIZA = rx(r"\bfuliza\b")
FULIZA_ACTION = rx(r"\b(?:increase|upgrade|boost|raise|unlock|limit|ongeza|kikomo)\b")

JOB = rx(r"\b(?:jobs?|vacanc(?:y|ies)|hiring|recruit\w*|work\s+from\s+home|remote\s+work|"
         r"kazi|ajira|employment|data\s+entry|online\s+work|earn(?:ing)?\s+(?:money|cash)\s+"
         r"(?:online|from\s+home))\b")
TASKS = rx(r"\b(?:simple\s+tasks?|like\s+(?:and|&)\s+(?:share|subscribe)|rate\s+"
           r"(?:products?|videos?|hotels?)|watch\s+(?:videos?|ads?)|click\s+ads?)\b"
           r"[^.\n]{0,60}\b(?:earn|pay|paid|kulipwa|pata)\b")
ABROAD = rx(r"\b(?:jobs?|work|kazi|ajira)\b[^.\n]{0,30}\b(?:abroad|overseas|dubai|qatar|"
            r"saudi|canada|usa|poland|ulaya|nje\s+ya\s+nchi)\b")

LOAN_OFFER = rx(r"(?:you\s+(?:have\s+been|are|qualify|qualified|'ve\s+been)\s+"
                r"(?:pre-?approved|approved|eligible|qualified)|umeidhinishwa|unastahili)")
LOAN_WORDS = rx(r"\b(?:loans?|mkopo|kukopa)\b")
LOAN_HYPE = rx(r"\b(?:no\s+crb|bila\s+crb|no\s+collateral|no\s+security|bila\s+dhamana|"
               r"instant\s+(?:loan|cash)|pre-?approved)\b")

MPESA_LIKE = [
    rx(r"\b[A-Z0-9]{10}\s+(?:Confirmed|Imethibitishwa)\b"),
    rx(r"\bconfirmed\.?\s+(?:you\s+have\s+(?:received|sent)|ksh)"),
    rx(r"\bm-?pesa\s+balance\b"),
    rx(r"\btransaction\s+cost,?\s+ksh"),
]
CLAIMS_SAFARICOM = rx(r"\b(?:safaricom|m-?pesa)\b[^.\n]{0,40}\b(?:customer\s+care|staff|agent|"
                      r"officer|team|support|huduma)\b|\bcustomer\s+care\b")

DIVERSION = rx(r"\*{1,2}(?:21|61|62|67)\*")
DIAL = rx(r"\b(?:dial|press|piga|bonyeza)\b")
CLICK = rx(r"\b(?:click|tap|open|fungua|bonyeza)\b")
CLAIM_ACTION = rx(r"\b(?:claim|verify|update|confirm|unlock|increase|login|log\s+in|"
                  r"thibitisha|pokea|dai)\b")
GOV_CLAIM = [
    rx(r"\b(?:kra|kenya\s+revenue\s+authority|ecitizen|ntsa|nssf|huduma|hustler\s+fund|"
       r"social\s+health\s+authority|ministry\s+of\s+\w+|serikali\s+ya\s+kenya)\b"),
    re.compile(r"\bSHA\b"),
]


def _negated(text, start):
    return bool(NEGATION.search(text[max(0, start - 45):start]))


def _hit(patterns, text, guard=False):
    for p in patterns:
        for m in p.finditer(text):
            if guard and _negated(text, m.start()):
                continue
            return m
    return None


def _any(pattern, text):
    return pattern.search(text) is not None


# ---------------------------------------------------------------- the checks

def check_text(text, sender, ex, lenders):
    out = []
    add = out.append
    sender_is_phone = ex["sender_is_phone"]
    has_link = bool(ex["domains"])
    loanish = lenders.mentions_loan(text)
    jobish = _any(JOB, text)

    # --- things Safaricom itself has published ---
    if _hit(ASKS_SECRET, text, guard=True):
        add(finding("asks_secret", 80, T(
            "The message asks for a PIN, OTP or password. Safaricom staff will never ask you "
            "for your M-PESA PIN, SIM passcode or password.",
            "Ujumbe unaomba PIN, OTP au nenosiri. Wafanyakazi wa Safaricom hawawezi kamwe "
            "kukuomba PIN yako ya M-PESA, nambari ya siri ya SIM au nenosiri."), hard=True))

    if _any(DOUBLE_REG, text):
        add(finding("double_registration", 70, T(
            "Safaricom says there is no such thing as \"double registration\". Do not be "
            "conned or threatened; report the number to 333.",
            "Safaricom inasema hakuna kitu kinachoitwa \"usajili maradufu\". Usitishwe wala "
            "kulaghaiwa; ripoti namba hiyo kwa 333."), hard=True))

    if _hit(REFUND, text):
        add(finding("fake_refund", 55, T(
            "It says money was sent to you by mistake and asks you to send it back. "
            "Safaricom's advice: do not refund. Ask the sender to forward the message to 456 "
            "or to call Safaricom.",
            "Inasema pesa zilitumwa kwako kimakosa na inakuomba uzirudishe. Ushauri wa "
            "Safaricom: usirudishe. Mwambie mtumaji atume ujumbe huo kwa 456 au apige simu "
            "Safaricom.")))

    mpesa_like = _hit(MPESA_LIKE, text) is not None
    if mpesa_like and sender_is_phone:
        add(finding("mpesa_from_phone", 65, T(
            "This looks like an M-PESA message, but it came from a phone number. Genuine "
            "M-PESA messages come from M-PESA, not from a customer's line.",
            "Hii inaonekana kama ujumbe wa M-PESA, lakini imetoka kwa namba ya simu. Jumbe "
            "halisi za M-PESA hutoka M-PESA, si laini ya mteja.")))
    elif mpesa_like:
        add(finding("mpesa_check", 0, T(
            "If this is an M-PESA transaction message, check the sender name: genuine ones "
            "come from M-PESA. You can also forward it to 334 to check it against "
            "Safaricom's records.",
            "Ikiwa huu ni ujumbe wa muamala wa M-PESA, angalia jina la mtumaji: jumbe halisi "
            "hutoka M-PESA. Unaweza pia kuutuma kwa 334 ili ulinganishwe na rekodi za "
            "Safaricom.")))

    if sender_is_phone and _any(CLAIMS_SAFARICOM, text) \
            and normalize_phone(sender) != SAFARICOM_CALLS_FROM:
        add(finding("claims_safaricom_from_phone", 30, T(
            "It claims to be Safaricom but comes from a personal number. Safaricom says it "
            "only calls from 0722 000 000.",
            "Inadai kuwa Safaricom lakini inatoka kwa namba ya kibinafsi. Safaricom inasema "
            "inapiga simu kutoka 0722 000 000 pekee.")))

    if _any(BLOCK_TARGET, text) and _any(BLOCK_WORD, text) and _any(BLOCK_ACTION, text):
        add(finding("block_threat", 35, T(
            "It threatens to block or suspend your line or account unless you act. This is a "
            "pressure tactic. If you are unsure, contact Safaricom on 100 or 200.",
            "Inatishia kuzima laini au akaunti yako usipochukua hatua. Hii ni mbinu ya "
            "kushinikiza. Ikiwa una shaka, wasiliana na Safaricom kupitia 100 au 200.")))

    if _any(FULIZA, text) and _any(FULIZA_ACTION, text):
        add(finding("fuliza_limit", 55 if has_link else 25, T(
            "It offers to raise your Fuliza limit. Safaricom has listed fake Fuliza limit "
            "messages among the top scams targeting M-PESA users.",
            "Inatoa kuongeza kikomo chako cha Fuliza. Safaricom imeorodhesha jumbe bandia za "
            "kikomo cha Fuliza miongoni mwa ulaghai mkuu dhidi ya watumiaji wa M-PESA.")))

    if _any(DIVERSION, text):
        add(finding("diversion_code", 55, T(
            "It tells you to dial a code that forwards your calls. Scammers use these codes "
            "to redirect your calls to themselves.",
            "Inakuambia upige msimbo unaoelekeza simu zako kwingine. Walaghai hutumia "
            "misimbo hii kuelekeza simu zako kwao.")))
    elif ex["ussd"] and _any(DIAL, text):
        add(finding("ussd_dial", 15, T(
            "It tells you to dial a code. Safaricom says not to press codes you were told to "
            "by someone claiming to be from Safaricom.",
            "Inakuambia upige msimbo. Safaricom inasema usibonyeze misimbo uliyoelekezwa na "
            "mtu anayedai kuwa wa Safaricom.")))

    # --- pay-first ---
    fee = _hit(UPFRONT, text)
    if fee and not DEDUCTED.search(text):
        if loanish:
            add(finding("upfront_fee_loan", 70, T(
                "It asks you to pay a fee before you get a loan. Paying first is a known sign "
                "of fake loan apps (CBK and DCI have warned about it).",
                "Inakutaka ulipe ada kabla ya kupata mkopo. Kulipa kwanza ni dalili "
                "inayojulikana ya programu bandia za mikopo (CBK na DCI wameonya kuhusu hili).")))
        elif jobish:
            add(finding("upfront_fee_job", 55, T(
                "It asks you to pay a fee to get a job. Real employers do not charge you to "
                "hire you.",
                "Inakutaka ulipe ada ili upate kazi. Waajiri halali hawakutozi ada ya "
                "kukuajiri.")))
        else:
            add(finding("upfront_fee", 30, T(
                "It asks you to pay a fee before you receive something. This is a common "
                "scam pattern.",
                "Inakutaka ulipe ada kabla ya kupokea kitu. Huu ni mtindo wa kawaida wa "
                "ulaghai.")))

    if _hit(GUARANTEE, text):
        add(finding("guaranteed_returns", 50, T(
            "It promises guaranteed or very high returns. No legitimate investment can "
            "guarantee profit.",
            "Inaahidi faida ya uhakika au kubwa sana. Hakuna uwekezaji halali unaoweza "
            "kuhakikisha faida.")))
    elif _any(FOREX, text) and (_any(CONTACT_OFF_PLATFORM, text) or has_link):
        add(finding("forex_crypto_pitch", 25, T(
            "A forex or crypto pitch that sends you to a chat or link. The Capital Markets "
            "Authority has warned about unlicensed online investment schemes.",
            "Ofa ya forex au crypto inayokupeleka kwenye gumzo au kiungo. Mamlaka ya Masoko "
            "ya Mitaji (CMA) imeonya kuhusu mipango ya uwekezaji mtandaoni isiyo na leseni.")))

    if _any(PRIZE, text):
        add(finding("prize", 55 if (has_link or _any(CLAIM, text) or fee) else 40, T(
            "It says you won a prize or were selected. Unexpected prizes are almost always "
            "scams.",
            "Inasema umeshinda zawadi au umechaguliwa. Zawadi zisizotarajiwa karibu kila "
            "mara ni ulaghai.")))

    # --- jobs ---
    if jobish and _any(CONTACT_OFF_PLATFORM, text):
        add(finding("job_chat", 40, T(
            "A job offer that moves you to WhatsApp or Telegram. Fake job groups were among "
            "the biggest scams in Kenya in 2025.",
            "Ofa ya kazi inayokuhamishia WhatsApp au Telegram. Vikundi bandia vya kazi "
            "vilikuwa miongoni mwa ulaghai mkubwa Kenya mwaka 2025.")))
    if _any(TASKS, text):
        add(finding("task_scam", 45, T(
            "Offers to pay you for simple tasks (liking, rating, watching) are a common scam.",
            "Ofa za kukulipa kwa kazi rahisi (kupenda, kukadiria, kutazama) ni ulaghai wa "
            "kawaida.")))
    if _any(ABROAD, text):
        add(finding("job_abroad", 30, T(
            "A job-abroad offer. The Kenyan government has warned about job scams abroad.",
            "Ofa ya kazi nje ya nchi. Serikali ya Kenya imeonya kuhusu ulaghai wa kazi za "
            "nje ya nchi.")))

    # --- loans ---
    if loanish and _any(LOAN_OFFER, text):
        add(finding("loan_offer", 25, T(
            "An unexpected message saying a loan is approved for you.",
            "Ujumbe usiotarajiwa unaosema mkopo umeidhinishwa kwako.")))
    if loanish and _any(LOAN_HYPE, text):
        add(finding("loan_hype", 10, T(
            "Claims like \"no CRB\" or \"no collateral\" are often used to attract borrowers.",
            "Madai kama \"bila CRB\" au \"bila dhamana\" mara nyingi hutumiwa kuvutia "
            "wakopaji.")))

    if _any(URGENCY, text):
        add(finding("urgency", 10, T(
            "It pressures you to act quickly.",
            "Inakushinikiza kuchukua hatua haraka.")))

    # --- links ---
    domains = ex["domains"]
    if any(d in SHORTENERS for d in domains):
        add(finding("short_link", 20, T(
            "The link is shortened, so you cannot see where it really goes.",
            "Kiungo kimefupishwa, kwa hivyo huwezi kuona kinakoelekea kweli.")))
    if any(d in GROUP_HOSTS for d in domains):
        add(finding("group_invite", 10, T(
            "It invites you to a WhatsApp or Telegram group.",
            "Inakualika kwenye kikundi cha WhatsApp au Telegram.")))
    if domains and _any(CLICK, text) and _any(CLAIM_ACTION, text):
        add(finding("click_to_claim", 25, T(
            "It asks you to click a link to claim, verify or update something.",
            "Inakuomba ubonyeze kiungo ili udai, uthibitishe au usasishe kitu.")))
    if domains and _hit(GOV_CLAIM, text) and any(not d.endswith(".go.ke") for d in domains):
        add(finding("gov_link", 30, T(
            "It mentions a government service but the website is not a .go.ke address.",
            "Inataja huduma ya serikali lakini tovuti si anwani ya .go.ke.")))
    return out


def check_domains(ex, official):
    out = []
    for d in ex["domains"]:
        if is_platform(d):
            continue
        matched_official = None
        for brand in official["brands"]:
            if any(d == o or d.endswith("." + o) for o in brand["official_domains"]):
                matched_official = brand
                break
        if matched_official:
            out.append(finding("official_domain", 0, T(
                f"{d} is on our list of official {matched_official['name']} websites. "
                "Scammers can still send you here by link, so open it only from the official app.",
                f"{d} iko kwenye orodha yetu ya tovuti rasmi za {matched_official['name']}. "
                "Walaghai bado wanaweza kukutuma hapa kwa kiungo, kwa hivyo ifungue tu kupitia "
                "programu rasmi."), kind="official"))
            continue
        flat = d.replace("-", "").replace(".", "")
        labels = [x for x in re.split(r"[.-]", d) if x]
        for brand in official["brands"]:
            hit = False
            for kw in brand["keywords"]:
                if kw in flat:
                    hit = True
                elif len(kw) >= 8 and any(
                        difflib.SequenceMatcher(None, lab, kw).ratio() >= 0.8
                        for lab in labels):
                    hit = True
            if hit:
                out.append(finding("lookalike_domain", 40, T(
                    f"The website {d} looks like {brand['name']} but is not on our list of "
                    f"official {brand['name']} websites.",
                    f"Tovuti {d} inaonekana kama {brand['name']} lakini haiko kwenye orodha "
                    f"yetu ya tovuti rasmi za {brand['name']}.")))
                break
    return out


def check_official_numbers(ex, official):
    out = []
    if "254722000000" in ex["phones"]:
        out.append(finding("official_number", 0, T(
            "0722 000 000 is the number Safaricom says it calls from. Caller IDs can be "
            "faked, so never share your PIN or OTP on a call.",
            "0722 000 000 ni namba ambayo Safaricom inasema inapiga simu kutoka. Namba "
            "zinaweza kughushiwa, kwa hivyo usishiriki PIN au OTP kwenye simu."),
            kind="official"))
    for key, label in (("paybills", "Paybill"), ("tills", "Till")):
        for number in ex[key]:
            name = official[key].get(number)
            if name:
                out.append(finding("official_" + key[:-1], 0, T(
                    f"{label} {number} is on our verified list as {name}. Check the name "
                    "M-PESA shows matches before you pay.",
                    f"{label} {number} iko kwenye orodha yetu iliyothibitishwa kama {name}. "
                    "Hakikisha jina linaloonyeshwa na M-PESA linalingana kabla ya kulipa."),
                    kind="official"))
    return out


def check_lenders(text, lenders):
    out = []
    if not lenders.mentions_loan(text):
        return out
    for name in lenders.find_in(text):
        out.append(finding("lender_listed", 0, T(
            f"{name} appears on our copy of the CBK list of licensed digital lenders "
            f"(dated {lenders.updated}). Fake apps copy real names, so only use the official "
            "app or website you find yourself.",
            f"{name} inaonekana kwenye nakala yetu ya orodha ya CBK ya wakopeshaji wa kidijitali "
            f"walio na leseni ({lenders.updated}). Programu bandia hunakili majina halisi, kwa "
            "hivyo tumia programu au tovuti rasmi unayoitafuta mwenyewe."), kind="official"))
    listed = " ".join(lenders.find_in(text)).lower()
    for cand in lenders.candidates(text):
        if lenders.is_known(cand) or cand.lower() in listed:
            continue
        if lenders.complete:
            out.append(finding("lender_unlisted", 45, T(
                f"\"{cand}\" is not on the CBK list of licensed digital lenders. Only "
                "licensed lenders may offer digital loans in Kenya.",
                f"\"{cand}\" haipo kwenye orodha ya CBK ya wakopeshaji wa kidijitali walio na "
                "leseni. Ni wakopeshaji walio na leseni pekee wanaoruhusiwa kutoa mikopo ya "
                "kidijitali Kenya.")))
        else:
            out.append(finding("lender_unconfirmed", 12, T(
                f"We could not find \"{cand}\" on our copy of the CBK list, but our copy may "
                "be incomplete. Check CBK's official directory of digital credit providers.",
                f"Hatukupata \"{cand}\" kwenye nakala yetu ya orodha ya CBK, lakini nakala "
                "yetu inaweza kuwa haijakamilika. Angalia orodha rasmi ya CBK ya wakopeshaji "
                "wa kidijitali.")))
    return out


def run(text, sender, ex, lenders, official):
    findings = []
    findings += check_official_numbers(ex, official)
    findings += check_domains(ex, official)
    findings += check_lenders(text, lenders)
    findings += check_text(text, sender, ex, lenders)
    return findings
