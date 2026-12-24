import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from env_guard.cli import main as cli_main
from env_guard.scanner import diff_env_files, findings_to_sarif, parse_env_text, redact_value, scan_env_file


class EnvGuardTests(unittest.TestCase):
    def test_parse_and_syntax_errors(self) -> None:
        text = "export FOO=bar # comment\nBAD_LINE\n123BAD=1\nQUOTED=\"hello world\"\nUNCLOSED=\"abc\n"
        entries, errors = parse_env_text(text)
        self.assertEqual([e.key for e in entries], ["FOO", "QUOTED", "UNCLOSED"])
        self.assertEqual(entries[0].value, "bar")
        self.assertEqual(entries[1].value, "hello world")
        self.assertEqual(len(errors), 3)

    def test_scan_detects_secret_and_duplicate_with_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / ".env"
            fake_gh = "ghp_" + "A" * 36
            p.write_text(f"TOKEN={fake_gh}\nTOKEN=other\nNAME=John Doe\n", encoding="utf-8")
            findings = scan_env_file(p)
            rules = [f.rule for f in findings]
            self.assertIn("secret:github_token", rules)
            self.assertIn("duplicate_key", rules)
            self.assertIn("unquoted_whitespace", rules)
            secret = next(f for f in findings if f.rule == "secret:github_token")
            self.assertNotEqual(secret.redacted, fake_gh)
            self.assertIn("*", secret.redacted or "")
            sarif = findings_to_sarif(findings)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"][0]["results"]), len(findings))

    def test_diff_env_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_p = Path(tmp) / ".env"
            ex_p = Path(tmp) / ".env.example"
            env_p.write_text("API_KEY=\nEXTRA=1\n", encoding="utf-8")
            ex_p.write_text("API_KEY=your_key\nDB_URL=postgres://localhost/app\n", encoding="utf-8")
            diff = diff_env_files(env_p, ex_p)
            self.assertEqual(diff["missing_in_env"], ["DB_URL"])
            self.assertEqual(diff["extra_in_env"], ["EXTRA"])
            self.assertEqual(diff["empty_in_env"], ["API_KEY"])
            self.assertEqual(cli_main(["diff", str(env_p), str(ex_p), "--fail-on-missing"]), 1)

    def test_redact_value_short(self) -> None:
        self.assertEqual(redact_value(""), "<empty>")
        self.assertEqual(redact_value("abc"), "***")


if __name__ == "__main__":
    unittest.main()
