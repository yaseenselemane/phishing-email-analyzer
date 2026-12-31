# Phishing Email Analyzer

[![tests](https://github.com/yaseenselemane/phishing-email-analyzer/actions/workflows/tests.yml/badge.svg)](https://github.com/yaseenselemane/phishing-email-analyzer/actions/workflows/tests.yml)

A Python script that checks a saved email for signs of phishing and explains each one. It opens nothing, clicks nothing and sends nothing to the internet. No packages to install.

## Run it

Save the email as an `.eml` file (in Gmail: **Show original**, then **Download original**), then:

```
python phish_check.py samples/phishing.eml
```

```
Verdict: LIKELY PHISHING (score 23)

  +3  DMARC check result: fail
  +3  Display name shows another address: parcelpoint[.]example
  +3  Link says www[.]parcelpoint[.]example but opens 203[.]0[.]113[.]50
  +3  Risky attachment type: invoice.pdf.html
```

## What it checks

| Area | Signs |
|---|---|
| Sender | SPF, DKIM and DMARC failures, a different Reply-To or Return-Path domain, a fake address in the display name |
| Links | Text that shows one site but opens another, bare IP addresses, look-alike letters, link shorteners |
| Attachments | Risky file types, double extensions such as `.pdf.html` |
| Wording | Pressure phrases such as "final notice" |

Each sign adds points. 3 or more is suspicious, 6 or more is likely phishing.

## Limits

- The points are my own judgement, not a trained model. Use the list of reasons, not only the verdict.
- It trusts the top `Authentication-Results` header, which the receiving mail server adds. If your server does not add one, a forged one could mislead it.
- An email sent from a real but hacked account can pass every sender check.

Both samples are made up and use reserved example domains.

## Tests

```
python -m unittest -v
```

GitHub Actions runs them on every push.
