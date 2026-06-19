import io
import unittest

from soar_orchestrator import (
    load_incident_playbooks,
    match_playbook,
    process_incoming_incident,
    render_action,
)


class TestSoarOrchestrator(unittest.TestCase):
    def setUp(self):
        self.playbooks = load_incident_playbooks()
        self.reverse_shell_alert = {
            "incident_id": "INC-TEST-001",
            "severity_level": "CRITICAL",
            "indicators": {
                "source_ip": "10.10.30.51",
                "destination_ip": "185.220.101.5",
                "targeted_port": 4444,
            },
        }

    def test_match_playbook_by_targeted_port(self):
        key, playbook = match_playbook(self.reverse_shell_alert, self.playbooks)

        self.assertEqual(key, "REVERSE_SHELL_CONTAINMENT")
        self.assertTrue(playbook["requires_ai_analysis"])

    def test_render_action_uses_indicator_value(self):
        step = self.playbooks["REVERSE_SHELL_CONTAINMENT"]["remediation_actions"][0]
        action = render_action(step, self.reverse_shell_alert)

        self.assertEqual(action["target_value"], "185.220.101.5")
        self.assertIn("DRY_RUN", action["dry_run_command"])

    def test_process_incoming_incident_returns_dry_run_actions(self):
        output = io.StringIO()
        result = process_incoming_incident(self.reverse_shell_alert, self.playbooks, output_stream=output)

        self.assertTrue(result["matched"])
        self.assertEqual(result["playbook"], "REVERSE_SHELL_CONTAINMENT")
        self.assertTrue(result["requires_ai_analysis"])
        self.assertEqual(len(result["actions"]), 2)
        self.assertIn("No commands executed", output.getvalue())

    def test_unmatched_incident_returns_empty_action_list(self):
        incident = {
            "incident_id": "INC-TEST-002",
            "severity_level": "LOW",
            "indicators": {"targeted_port": 3389},
        }

        result = process_incoming_incident(incident, self.playbooks, output_stream=io.StringIO())

        self.assertFalse(result["matched"])
        self.assertEqual(result["actions"], [])


if __name__ == "__main__":
    unittest.main()
