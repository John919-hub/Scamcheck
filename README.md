# ScamCheck 🇰🇪

**A Kenyan scam detection application that helps users identify suspicious messages, phone numbers, Paybills, Tills, and links.**

ScamCheck analyzes submitted information and provides a plain-language verdict in English or Swahili.

It uses three possible outcomes:

- **Likely scam** – Evidence strongly indicates a scam.
- **Risky** – Suspicious characteristics have been detected.
- **We can't verify this** – Available information is insufficient to establish trustworthiness.

ScamCheck does not guarantee that any message or transaction is safe.

## Features

- Suspicious message analysis.
- Phone number checking.
- Paybill and Till number checking.
- Suspicious link detection.
- English and Swahili verdicts.
- Official information and scam-rule checks.
- Community scam reports stored using keyed hashes.
- Optional AI-powered analysis.
- Automated unit tests.

## Technology Stack

- Python
- Flask
- HTML
- CSS
- JavaScript
- JSON
- Anthropic API (optional)

## Project Structure

```text
Scamcheck/
├── app.py
├── checker/
│   ├── ai.py
│   ├── common.py
│   ├── extract.py
│   ├── lenders.py
│   ├── reports.py
│   ├── rules.py
│   └── verdict.py
├── data/
│   ├── lenders.json
│   └── official.json
├── static/
│   ├── app.js
│   ├── index.html
│   └── style.css
├── tests/
│   └── test_scamcheck.py
├── requirements.txt
├── .gitignore
└── README.md
```

## Requirements

- Python 3.9 or newer.
- pip.
- A web browser.

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/John919-hub/Scamcheck.git
cd Scamcheck
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

### 3. Activate the virtual environment

**Windows Git Bash:**

```bash
source .venv/Scripts/activate
```

**Windows Command Prompt:**

```cmd
.venv\Scripts\activate
```

**Linux/macOS:**

```bash
source .venv/bin/activate
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

## Running the Application

Start ScamCheck:

```bash
python app.py
```

Open your browser and visit:

http://127.0.0.1:5000

## Running Tests

Run the automated test suite:

```bash
python -m unittest discover -s tests
```

## Optional AI Integration

ScamCheck supports an optional Anthropic AI analysis layer.

Set your API key before starting the application.

**Windows PowerShell:**

```powershell
$env:ANTHROPIC_API_KEY="your-api-key"
python app.py
```

**Linux/macOS:**

```bash
export ANTHROPIC_API_KEY="your-api-key"
python app.py
```

The AI layer is optional. The application can perform its rule-based checks without it.

Do not commit API keys or other secrets to GitHub.

## How ScamCheck Works

Checks are performed in a fixed order:

1. **Official information and scam rules** – Checks known official information and suspicious patterns.
2. **Community reports** – Checks submitted reports stored using keyed hashes.
3. **Optional AI analysis** – Provides an additional, deliberately limited assessment.

## Important Limitations

ScamCheck is a prototype and should not be treated as an official financial verification service.

Before public deployment:

- Replace sample lender information with a verified, complete directory from the Central Bank of Kenya (CBK).
- Verify official websites, Paybills, and Till numbers before treating them as trusted.
- Have a native Swahili speaker review translations.
- Test against genuine and fraudulent Kenyan messages.
- Configure HTTPS and production-grade hosting.
- Review privacy, data protection, and applicable legal requirements.
- Test the optional AI integration with a real API key.

Never assume that a message or transaction is safe simply because ScamCheck cannot identify a scam.

## Future Development

Planned improvements include:

- WhatsApp integration.
- USSD access.
- Expanded Kenyan scam intelligence.
- Improved scam detection rules.
- More comprehensive official verification data.

## Author

**John919-hub**

GitHub: https://github.com/John919-hub

## License

No license has been added yet. All rights are reserved unless a license is subsequently published.
