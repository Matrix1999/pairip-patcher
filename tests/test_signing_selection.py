"""Test opt-in signing selection without executing the package processor."""
import ast
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
NAMES = {"active_signing_key", "require_signing_key", "signing_key_info"}

class SigningSelectionTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        p = Path(self.directory.name)
        tree = ast.parse((ROOT / "pairipk_ui.py").read_text(encoding="utf-8"))
        functions = ast.Module(
            body=[n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in NAMES],
            type_ignores=[],
        )
        self.ns = {
            "CUSTOM_SIGN_KEY": p / "custom.pk8",
            "CUSTOM_SIGN_CERT": p / "custom.der",
            "SIGN_KEY": p / "test.pk8",
            "SIGN_CERT": p / "test.der",
            "_key_cert_sha256": lambda key, cert: "test-fingerprint",
        }
        # A present built-in pair must not be selected automatically.
        self.ns["SIGN_KEY"].touch()
        self.ns["SIGN_CERT"].touch()
        exec(compile(functions, "<isolated signing selection>", "exec"), self.ns)

    def test_no_default(self):
        self.assertEqual(self.ns["active_signing_key"](), (None, None, "disabled", None))
        self.assertEqual(self.ns["signing_key_info"]()["key_path"], "")

    def test_missing_key_fails_closed(self):
        with self.assertRaisesRegex(RuntimeError, "Signing disabled"):
            self.ns["require_signing_key"]()

    def test_invalid_import_fails_closed(self):
        self.ns["CUSTOM_SIGN_KEY"].touch()
        self.ns["CUSTOM_SIGN_CERT"].touch()
        self.ns["_key_cert_sha256"] = lambda key, cert: None
        self.assertEqual(self.ns["active_signing_key"]()[2], "disabled")
        with self.assertRaises(RuntimeError):
            self.ns["require_signing_key"]()

    def test_explicit_valid_import(self):
        self.ns["CUSTOM_SIGN_KEY"].touch()
        self.ns["CUSTOM_SIGN_CERT"].touch()
        self.assertEqual(self.ns["require_signing_key"]()[2:], ("custom", "test-fingerprint"))

if __name__ == "__main__":
    unittest.main()
