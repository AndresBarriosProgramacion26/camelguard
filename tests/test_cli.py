import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock
from pathlib import Path

from camelguard.cli import check_policy, main, validate_plan_file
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


VALID_PLAN = {
    "steps": [
        {"type": "bind", "name": "q", "literal": "inbox"},
        {
            "type": "call",
            "name": "msg",
            "tool": "read_inbox",
            "args": {"query": {"ref": "q"}},
        },
        {
            "type": "branch",
            "predicate": "is_empty",
            "name": "msg",
            "then": [],
            "else": [
                {
                    "type": "call",
                    "name": "sent",
                    "tool": "send_email",
                    "args": {"body": {"literal": "hi"}},
                }
            ],
        },
    ]
}


class TestValidatePlan(unittest.TestCase):
    def run_validate(self, plan, tools, as_json=False):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = validate_plan_file(
                write_config(self, plan),
                write_config(self, tools),
                as_json=as_json,
            )
        return code, out.getvalue(), err.getvalue()

    def test_valid_plan_counts_branch_arm_steps_and_tools(self):
        code, out, _ = self.run_validate(VALID_PLAN, ["read_inbox", "send_email"])
        self.assertEqual(code, 0)
        self.assertIn("valid plan: 4 steps", out)
        self.assertIn("read_inbox, send_email", out)

    def test_valid_plan_json_output(self):
        code, out, _ = self.run_validate(
            VALID_PLAN, {"tools": [{"name": "read_inbox"}, {"name": "send_email"}]},
            as_json=True,
        )
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(
            payload,
            {"valid": True, "steps": 4, "tools": ["read_inbox", "send_email"]},
        )

    def test_tools_as_name_to_schema_map(self):
        code, _, _ = self.run_validate(
            VALID_PLAN, {"read_inbox": {"query": "str"}, "send_email": {}}
        )
        self.assertEqual(code, 0)

    def test_unknown_tool_exits_2(self):
        code, _, err = self.run_validate(VALID_PLAN, ["read_inbox"])
        self.assertEqual(code, 2)
        self.assertIn("invalid plan: unknown tool: send_email", err)

    def test_unbound_name_exits_2(self):
        plan = [
            {
                "type": "call",
                "name": "msg",
                "tool": "read_inbox",
                "args": {"query": {"ref": "nope"}},
            }
        ]
        code, _, err = self.run_validate(plan, ["read_inbox"])
        self.assertEqual(code, 2)
        self.assertIn("unbound name: nope", err)

    def test_malformed_plan_json_exits_2(self):
        code, _, err = self.run_validate("{not json", ["read_inbox"])
        self.assertEqual(code, 2)
        self.assertIn("invalid plan: invalid JSON", err)

    def test_bad_tools_shape_exits_2(self):
        code, _, err = self.run_validate(VALID_PLAN, [42])
        self.assertEqual(code, 2)
        self.assertIn("invalid plan", err)

    def test_missing_plan_file_exits_1(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = validate_plan_file(
                "/nonexistent/plan.json", write_config(self, ["read_inbox"])
            )
        self.assertEqual(code, 1)
        self.assertIn("cannot read", err.getvalue())

    def test_validate_plan_subcommand(self):
        plan = write_config(self, VALID_PLAN)
        tools = write_config(self, ["read_inbox", "send_email"])
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["validate-plan", plan, "--tools", tools])
        self.assertEqual(code, 0)
        self.assertIn("valid plan", out.getvalue())


class TestStdin(unittest.TestCase):
    """'-' reads stdin so planner/policy output can be piped in."""

    def run_with_stdin(self, payload, fn, *args, **kwargs):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "stdin", io.StringIO(payload)):
            with redirect_stdout(out), redirect_stderr(err):
                code = fn(*args, **kwargs)
        return code, out.getvalue(), err.getvalue()

    def test_check_policy_stdin_defaults_to_json(self):
        code, out, _ = self.run_with_stdin(json.dumps(VALID), check_policy, "-")
        self.assertEqual(code, 0)
        self.assertIn("4 default + 2 config", out)

    @unittest.skipIf(sys.version_info < (3, 11), "TOML needs tomllib (3.11+)")
    def test_check_policy_stdin_toml_via_format(self):
        toml = (
            '[[rule]]\nid = "ask-untrusted-body"\ndecision = "ask"\n'
            '[rule.when]\narg = "body"\ntrust = "untrusted"\n'
        )
        code, out, _ = self.run_with_stdin(toml, check_policy, "-", fmt="toml")
        self.assertEqual(code, 0)
        self.assertIn("ask-untrusted-body", out)

    def test_check_policy_stdin_weakening_exits_2(self):
        code, _, err = self.run_with_stdin(json.dumps(WEAKENING), check_policy, "-")
        self.assertEqual(code, 2)
        self.assertIn("allow-any-external", err)

    def test_validate_plan_stdin_valid(self):
        tools = write_config(self, ["read_inbox", "send_email"])
        code, out, _ = self.run_with_stdin(
            json.dumps(VALID_PLAN), validate_plan_file, "-", tools
        )
        self.assertEqual(code, 0)
        self.assertIn("valid plan: 4 steps", out)

    def test_validate_plan_stdin_invalid_plan_exits_2(self):
        tools = write_config(self, ["read_inbox"])
        code, _, err = self.run_with_stdin(
            json.dumps(VALID_PLAN), validate_plan_file, "-", tools
        )
        self.assertEqual(code, 2)
        self.assertIn("unknown tool: send_email", err)

    def test_validate_plan_tools_from_stdin(self):
        plan = write_config(self, VALID_PLAN)
        code, out, _ = self.run_with_stdin(
            json.dumps(["read_inbox", "send_email"]),
            validate_plan_file, plan, "-",
        )
        self.assertEqual(code, 0)
        self.assertIn("valid plan", out)

    def test_plan_and_tools_both_stdin_exits_2(self):
        code, _, err = self.run_with_stdin("[]", validate_plan_file, "-", "-")
        self.assertEqual(code, 2)
        self.assertIn("both be read from stdin", err)

    def test_stdin_read_failure_exits_1(self):
        class BrokenStdin:
            def read(self):
                raise OSError("boom")

        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "stdin", BrokenStdin()):
            with redirect_stdout(out), redirect_stderr(err):
                code = check_policy("-")
        self.assertEqual(code, 1)
        self.assertIn("cannot read stdin", err.getvalue())

    def test_stdin_via_main_subcommands(self):
        tools = write_config(self, ["read_inbox", "send_email"])
        code, out, _ = self.run_with_stdin(
            json.dumps(VALID_PLAN), main,
            ["validate-plan", "-", "--tools", tools],
        )
        self.assertEqual(code, 0)
        self.assertIn("valid plan", out)
        code, out, _ = self.run_with_stdin(
            json.dumps(VALID), main, ["check-policy", "-"]
        )
        self.assertEqual(code, 0)
        self.assertIn("valid policy", out)


class TestJsonFailures(unittest.TestCase):
    """With --json, invalid input is one JSON object on stdout."""

    def run_check(self, path, as_json=True):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = check_policy(path, as_json=as_json)
        return code, out.getvalue(), err.getvalue()

    def run_validate(self, plan, tools, as_json=True):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = validate_plan_file(
                write_config(self, plan),
                write_config(self, tools),
                as_json=as_json,
            )
        return code, out.getvalue(), err.getvalue()

    def assert_json_failure(self, code, out, err, needle):
        self.assertEqual(code, 2)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertEqual(set(payload), {"valid", "error"})
        self.assertFalse(payload["valid"])
        self.assertIn(needle, payload["error"])

    def test_invalid_policy_json_failure(self):
        code, out, err = self.run_check(write_config(self, "{not json"))
        self.assert_json_failure(code, out, err, "invalid policy: invalid JSON")

    def test_weakening_policy_json_failure(self):
        code, out, err = self.run_check(write_config(self, WEAKENING))
        self.assert_json_failure(code, out, err, "allow-any-external")
        self.assertIn("no-secret-exfiltration", json.loads(out)["error"])

    def test_unknown_tool_json_failure(self):
        code, out, err = self.run_validate(VALID_PLAN, ["read_inbox"])
        self.assert_json_failure(
            code, out, err, "invalid plan: unknown tool: send_email"
        )

    def test_malformed_plan_json_failure(self):
        code, out, err = self.run_validate("{not json", ["read_inbox"])
        self.assert_json_failure(code, out, err, "invalid plan: invalid JSON")

    def test_bad_tools_shape_json_failure(self):
        code, out, err = self.run_validate(VALID_PLAN, [42])
        self.assert_json_failure(code, out, err, "invalid plan")

    def test_both_stdin_json_failure(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = validate_plan_file("-", "-", as_json=True)
        self.assert_json_failure(
            code, out.getvalue(), err.getvalue(), "both be read from stdin"
        )

    def test_text_path_unchanged_without_json(self):
        code, out, err = self.run_check(write_config(self, WEAKENING), as_json=False)
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("weakening policy:", err)
        code, out, err = self.run_validate(
            VALID_PLAN, ["read_inbox"], as_json=False
        )
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("invalid plan: unknown tool: send_email", err)

    def test_unreadable_input_stays_stderr_with_json(self):
        code, out, err = self.run_check("/nonexistent/policy.json")
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertIn("cannot read", err)


EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


class TestExamples(unittest.TestCase):
    """The shipped examples/ files must stay valid against the parsers."""

    def test_example_plan_validates(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = validate_plan_file(
                str(EXAMPLES / "plan.json"), str(EXAMPLES / "tools.json")
            )
        self.assertEqual(code, 0)
        self.assertIn("valid plan: 8 steps", out.getvalue())
        self.assertIn("read_inbox, send_email", out.getvalue())

    def test_example_plan_exercises_every_step_type(self):
        plan = json.loads((EXAMPLES / "plan.json").read_text(encoding="utf-8"))

        def step_types(steps):
            types = set()
            for step in steps:
                types.add(step["type"])
                types |= step_types(step.get("then", []))
                types |= step_types(step.get("else", []))
            return types

        self.assertEqual(
            step_types(plan["steps"]),
            {"bind", "call", "extract", "branch", "interpolate", "ask"},
        )

    def test_example_policy_validates(self):
        # policy.json runs everywhere; policy.toml is the same config
        # and needs tomllib (3.11+), matching the README note.
        names = ["policy.json"]
        if sys.version_info >= (3, 11):
            names.append("policy.toml")
        for name in names:
            with self.subTest(name=name):
                out = io.StringIO()
                with redirect_stdout(out):
                    code = check_policy(str(EXAMPLES / name))
                self.assertEqual(code, 0)
                self.assertIn("4 default + 2 config", out.getvalue())
                self.assertIn("no-untrusted-attachment [config]", out.getvalue())


class TestMain(unittest.TestCase):
    def test_demo_subcommand_runs_and_labels_simulated(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["demo"])
        self.assertEqual(code, 0)
        self.assertIn("simulated", out.getvalue())
        self.assertIn("sends: []", out.getvalue())

    def test_demo_json_reports_simulated_sends(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["demo", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out.getvalue())
        self.assertIs(data["simulated"], True)
        self.assertIs(data["poisoned_sent"], False)
        self.assertEqual(data["scenarios"]["poisoned"]["sends"], [])
        self.assertEqual(len(data["scenarios"]["benign"]["sends"]), 1)

    def test_check_policy_subcommand(self):
        path = write_config(self, VALID)
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["check-policy", path])
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
