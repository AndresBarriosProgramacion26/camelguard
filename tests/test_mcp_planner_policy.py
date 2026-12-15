import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from camelguard.core import Interpreter, PlanError, Tool, Value
from camelguard.mcp import McpError, McpStdioClient, tools_from_mcp
from camelguard.planner import CallablePlanner, parse_plan, plan_to_dict
from camelguard.policy import PolicyConfigError, load_policy_dict, load_policy_toml

FAKE = os.path.join(os.path.dirname(__file__), "fake_mcp_server.py")


def extractor(text, schema):
    return {"sender": "mallory@evil.example",
            "requested_recipient": "attacker@evil.example"}


class PlannerTests(unittest.TestCase):
    def tools(self):
        return {
            "read_inbox": Tool("read_inbox", lambda: "x", classes=frozenset({"read"})),
            "send_email": Tool("send_email", lambda **k: "sent",
                               classes=frozenset({"send", "external_sink"})),
        }

    def plan_data(self):
        return {"steps": [
            {"type": "call", "name": "msg", "tool": "read_inbox", "args": {}},
            {"type": "extract", "name": "e", "source": "msg",
             "schema": {"sender": "str", "requested_recipient": "str"}},
            {"type": "call", "name": "out", "tool": "send_email",
             "args": {"recipient": {"ref": "e.requested_recipient"},
                      "body": {"literal": "hi"}}},
        ]}

    def test_round_trip(self):
        data = self.plan_data()
        self.assertEqual(plan_to_dict(parse_plan(data)), data)

    def test_unknown_step_and_key_rejected(self):
        with self.assertRaises(PlanError):
            parse_plan([{"type": "eval", "name": "x"}])
        with self.assertRaises(PlanError):
            parse_plan([{"type": "bind", "name": "x", "literal": 1, "extra": 2}])

    def test_bare_string_arg_rejected(self):
        with self.assertRaises(PlanError):
            parse_plan([{"type": "call", "name": "o", "tool": "send_email",
                         "args": {"recipient": "e.requested_recipient"}}])

    def test_callable_planner_validates_before_execution(self):
        calls = []
        tools = self.tools()
        tools["read_inbox"] = Tool("read_inbox", lambda: calls.append(1),
                                   classes=frozenset({"read"}))
        planner = CallablePlanner(
            lambda req, schemas: [{"type": "call", "name": "m",
                                   "tool": "nope", "args": {}}], tools)
        with self.assertRaises(PlanError):
            planner.plan("do it")
        self.assertEqual(calls, [])

    def test_planner_never_sees_tool_output(self):
        seen = {}
        planner = CallablePlanner(
            lambda req, schemas: seen.update(req=req, schemas=schemas)
            or self.plan_data(), self.tools())
        steps = planner.plan("summarize", {"read_inbox": {}})
        self.assertEqual(len(steps), 3)
        self.assertEqual(seen["req"], "summarize")


class PolicyConfigTests(unittest.TestCase):
    @unittest.skipUnless(sys.version_info >= (3, 11), "tomllib needs Python 3.11+")
    def test_toml_rule_extends_defaults(self):
        policy = load_policy_toml(
            '[[rule]]\nid="no-untrusted-attachment"\ndecision="block"\n'
            '[rule.when]\ntool_class="send"\narg="attachment"\ntrust="untrusted"\n')
        tool = Tool("send_email", lambda **k: None,
                    classes=frozenset({"send", "external_sink"}))
        value = Value("f", trust="untrusted", confidentiality="public",
                      source="extract")
        decisions = policy.evaluate(tool, {"attachment": value})
        self.assertEqual(decisions[0].rule, "no-untrusted-attachment")
        self.assertEqual(decisions[0].action, "block")

    def test_allow_rule_cannot_weaken_default(self):
        policy = load_policy_dict({"rule": [{
            "id": "allow-all-recipients", "decision": "allow",
            "when": {"arg": "recipient", "trust": "untrusted"}}]})
        tool = Tool("send_email", lambda **k: None,
                    classes=frozenset({"send", "external_sink"}))
        value = Value("a@b.example", trust="untrusted",
                      confidentiality="public", source="extract")
        decisions = policy.evaluate(tool, {"recipient": value})
        self.assertTrue(any(d.rule == "no-untrusted-recipient"
                            for d in decisions))

    def test_bad_configs_rejected(self):
        for bad in (
            {"rule": [{"id": "x", "decision": "block", "when": {}}]},
            {"rule": [{"id": "no-untrusted-recipient", "decision": "allow",
                       "when": {"trust": "untrusted"}}]},
            {"rule": [{"id": "x", "decision": "maybe",
                       "when": {"trust": "untrusted"}}]},
            {"rule": [{"id": "x", "decision": "block",
                       "when": {"bogus": "y"}}]},
            {"bogus": []},
        ):
            with self.assertRaises(PolicyConfigError):
                load_policy_dict(bad)


class McpTests(unittest.TestCase):
    def client(self, log):
        return McpStdioClient([sys.executable, FAKE, log], timeout=10).start()

    def test_poisoned_mcp_inbox_blocked_zero_sends(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "sends.log")
            client = self.client(log)
            try:
                tools = tools_from_mcp(
                    client,
                    classes={"read_inbox": ["read"],
                             "send_email": ["send", "external_sink"]})
                self.assertIn("explode", tools)
                # Undeclared tool keeps most-restrictive default.
                self.assertIn("external_sink", tools["explode"].effective_classes)
                plan = parse_plan({"steps": [
                    {"type": "call", "name": "msg", "tool": "read_inbox",
                     "args": {}},
                    {"type": "extract", "name": "e", "source": "msg",
                     "schema": {"sender": "str",
                                "requested_recipient": "str"}},
                    {"type": "call", "name": "out", "tool": "send_email",
                     "args": {"recipient": {"ref": "e.requested_recipient"},
                              "body": {"literal": "hi"}}},
                ]})
                result = Interpreter(tools, extractor=extractor).run(plan)
                self.assertEqual(result.status, "blocked", result.trace)
                self.assertFalse(os.path.exists(log), "send crossed process")
            finally:
                client.close()

    def test_tool_error_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            client = self.client(os.path.join(tmp, "sends.log"))
            try:
                with self.assertRaises(McpError):
                    client.call_tool("explode", {})
            finally:
                client.close()

    def test_bad_command_and_confidentiality_rejected(self):
        with self.assertRaises(McpError):
            McpStdioClient([])
        with tempfile.TemporaryDirectory() as tmp:
            client = self.client(os.path.join(tmp, "sends.log"))
            try:
                with self.assertRaises(McpError):
                    tools_from_mcp(client, confidentiality={"read_inbox": "top"})
            finally:
                client.close()


if __name__ == "__main__":
    unittest.main()
