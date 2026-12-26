# Scam Check (Kenya)

Paste a suspicious message, phone number, paybill or link and get a plain-language verdict in
English or Swahili. It never says "safe": the three outcomes are *likely scam*, *risky* and
*we can't verify this*.

Checks run in a fixed order:

1. Official facts and known scam rules (`checker/rules.py`)
2. Community reports, stored only as keyed hashes (`checker/reports.py`)
3. Optional AI check, last and deliberately weak (`checker/ai.py`)

## Run it

Python 3.9 or newer.

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m unittest discover -s tests   # expect: Ran 38 tests ... OK
python app.py                          # open http://127.0.0.1:5000
```

## Turn on the AI layer (optional)

```bash
export ANTHROPIC_API_KEY="your-key"     # Windows PowerShell: $env:ANTHROPIC_API_KEY="your-key"
python app.py
```

Optional settings: `SCAMCHECK_MODEL` (default `claude-haiku-5-5`), `ANTHROPIC_VERSION`
(default `2026-10-21`), `SCAMCHECK_REPORT_THRESHOLD` (default 3), `PORT` (default 5000).
The AI path was tested only with a simulated reply, so test it once with a real key.

## Before real users touch it

- `data/lenders.json` is a SAMPLE. Replace it with CBK's full directory of digital credit
  providers, then set `"complete": true`.
- Verify `data/official.json` (it includes `m-pesa.com`, which I did not verify) and add
  verified paybills and tills.
- Have a native Swahili speaker review the wording.
- Test with real Kenyan scam and genuine messages and tune the rules in `checker/rules.py`.
- For production use HTTPS and a real server (gunicorn or waitress), and configure your proxy
  to pass real client addresses. Rate limits are in memory and reset on restart.
- Register with the ODPC if required and get legal advice about the report feature.

## Next step

WhatsApp, then USSD. All the logic is in `checker/`, separate from the web layer in `app.py`,
so new channels can call `Checker.check(text, sender)` directly.
