import unittest
from pathlib import Path

from phish_check import analyze, base_domain, defang

SAMPLES = Path(__file__).parent / "samples"


def result(text):
    _, verdict, _, findings = analyze(text.encode())
    return verdict, " | ".join(f for _, f in findings)


class Tests(unittest.TestCase):
    def test_phishing_sample(self):
        verdict, found = result((SAMPLES / "phishing.eml").read_text())
        self.assertEqual(verdict, "LIKELY PHISHING")
        for text in ("SPF", "DMARC", "Reply-To", "Return-Path", "Display name", "Link says", "bare IP",
                     "Risky attachment", "pretends to be", "Pressure"):
            self.assertIn(text, found)

    def test_normal_sample_has_no_findings(self):
        self.assertEqual(result((SAMPLES / "normal.eml").read_text()), ("NO STRONG SIGNS", ""))

    def test_base_domain(self):
        self.assertEqual(base_domain("mail.bank.co.za"), "bank.co.za")
        self.assertEqual(base_domain("a.b.example.com"), "example.com")

    def test_look_alike_subdomain_is_caught(self):
        _, found = result("From: a@b.example\nContent-Type: text/html\n\n"
                          "<a href='https://bank.example.evil.example.net'>bank.example</a>")
        self.assertIn("Link says bank[.]example but opens bank[.]example[.]evil", found)

    def test_older_auth_header_is_not_trusted(self):
        _, found = result("Authentication-Results: mx; dmarc=fail\nAuthentication-Results: x; dmarc=pass\n"
                          "From: a@b.example\n\nhi")
        self.assertIn("DMARC", found)

    def test_plain_words_are_not_treated_as_a_domain(self):
        _, found = result("From: a@b.example\nContent-Type: text/html\n\n<a href='https://shop.example'>Click here</a>")
        self.assertNotIn("Link says", found)

    def test_broken_input_does_not_crash(self):
        for data in (b"", b"\xff\xfe\x00", b"From: \n\n<a href='http://[bad'>x</a>",
                     b"Content-Type: text/html\n\n<a href='http://[bad'>x.example</a>"):
            analyze(data)

    def test_defang(self):
        self.assertEqual(defang("https://a.example"), "hxxps://a[.]example")


if __name__ == "__main__":
    unittest.main()
