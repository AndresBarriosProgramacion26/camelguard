import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from camelguard.cli import check_policy, main
from camelguard.policy import find_weakening_allow_rules, load_policy_dict

VALID = {
    "rule": [
        {
            "id": "no-untrusted-attachment",
            "decision": "block",
            "when": {"tool_class": "send", "arg": "attachment", "trust": "untrusted"},
        },
        {
            "id": "allow-trusted-public-send",
            "decision": "allow",
            "when": {
                "tool_class": "send",
                "trust": "trusted",
                "confidentiality": "public",
            },
        },
    ]
}

WEAKENING = {
    "rule": [
        {
            "id": "allow-any-external",
            "decision": "allow",
            "when": {"tool_class": "external_sink"},
        }
    ]
}


def write_config(test, payload, suffix=".json"):
    handle = tempfile.NamedTemporaryFile(
        "w", suffix=suffix, delete=False, encoding="utf-8"
    )
    handle.write(payload if isinstance(payload, str) else json.dumps(payload))
    handle.close()
    test.addCleanup(Path(handle.name).unlink, missing_ok=True)
    return handle.name


class TestCheckPolicy(unittest.TestCase):
    def run_check(self, path, as_json=False):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = check_policy(path, as_json=as_json)
        return code, out.getvalue(), err.getvalue()

    def test_valid_policy_prints_effective_rules(self):
        code, out, _ = self.run_check(write_config(self, VALID))
        self.assertEqual(code, 0)
        self.assertIn("4 default + 2 config", out)
        self.assertIn("no-secret-exfiltration [default]", out)
        self.assertIn("no-untrusted-attachment [config]", out)

    def test_valid_policy_json_output(self):
        code, out, _ = self.run_check(write_config(self, VALID), as_json=True)
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertTrue(payload["valid"])
        self.assertEqual(len(payload["rules"]), 6)

    def test_empty_config_is_valid_defaults_only(self):
        code, out, _ = self.run_check(write_config(self, {}))
        self.assertEqual(code, 0)
        self.assertIn("4 default + 0 config", out)

    def test_invalid_json_exits_2(self):
        code, _, err = self.run_check(write_config(self, "{not json"))
        self.assertEqual(code, 2)
        self.assertIn("invalid policy", err)

    def test_invalid_rule_exits_2(self):
        bad = {"rule": [{"id": "x", "decision": "maybe", "when": {"trust": "trusted"}}]}
        code, _, err = self.run_check(write_config(self, bad))
        self.assertEqual(code, 2)
        self.assertIn("decision", err)

    def test_weakening_allow_exits_2_and_names_default(self):
        code, _, err = self.run_check(write_config(self, WEAKENING))
        self.assertEqual(code, 2)
        self.assertIn("allow-any-external", err)
        self.assertIn("no-secret-exfiltration", err)

    def test_missing_file_exits_1(self):
        code, _, err = self.run_check("/nonexistent/policy.toml")
        self.assertEqual(code, 1)
        self.assertIn("cannot read", err)

    @unittest.skipIf(sys.version_info < (3, 11), "TOML needs tomllib (3.11+)")
    def test_toml_policy(self):
        toml = (
            '[[rule]]\nid = "ask-untrusted-body"\ndecision = "ask"\n'
            '[rule.when]\narg = "body"\ntrust = "untrusted"\n'
        )
        code, out, _ = self.run_check(write_config(self, toml, suffix=".toml"))
        self.assertEqual(code, 0)
        self.assertIn("ask-untrusted-body", out)

    @unittest.skipIf(sys.version_info < (3, 11), "TOML needs tomllib (3.11+)")
    def test_invalid_toml_exits_2(self):
        code, _, err = self.run_check(write_config(self, "[[rule]", suffix=".toml"))
        self.assertEqual(code, 2)
        self.assertIn("invalid TOML", err)


class TestWeakeningDetection(unittest.TestCase):
    def test_non_overlapping_allow_is_clean(self):
        policy = load_policy_dict(VALID)
        self.assertEqual(find_weakening_allow_rules(policy.rules[4:]), [])

    def test_block_and_ask_rules_never_weaken(self):
        config = {
            "rule": [
                {
                    "id": "stricter",
                    "decision": "block",
                    "when": {"tool_class": "external_sink"},
                }
            ]
        }
        policy = load_policy_dict(config)
        self.assertEqual(find_weakening_allow_rules(policy.rules[4:]), [])


class TestMain(unittest.TestCase):
    def test_demo_subcommand_runs_and_labels_simulated(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["demo"])
        self.assertEqual(code, 0)
        self.assertIn("simulated", out.getvalue())
        self.assertIn("sends: []", out.getvalue())

    def test_check_policy_subcommand(self):
        path = write_config(self, VALID)
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["check-policy", path])
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
