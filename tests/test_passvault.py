"""Unit tests for PassVault Python engine."""

import unittest
from engine.passvault import analyze_password, generate_passphrase, generate_strong_password


class PassVaultTests(unittest.TestCase):
    def test_breached_password_flagged(self) -> None:
        report = analyze_password("password123")
        self.assertTrue(report.in_breach_list)
        self.assertEqual(report.verdict, "Compromised (Breached)")
        self.assertLessEqual(report.score, 10)
        self.assertFalse(report.compliance["nist"])

    def test_strong_password_passes_all_policies(self) -> None:
        secret = generate_strong_password(20)
        report = analyze_password(secret)
        self.assertGreaterEqual(report.entropy_bits, 90)
        self.assertEqual(report.verdict, "Enterprise Strong")
        self.assertTrue(report.compliance["soc2"])
        self.assertTrue(report.compliance["pci"])
        self.assertTrue(report.compliance["nist"])

    def test_passphrase_generation_format(self) -> None:
        phrase = generate_passphrase(4)
        self.assertTrue(phrase.endswith("!"))
        self.assertGreaterEqual(len(phrase.split("-")), 5)


if __name__ == "__main__":
    unittest.main()
