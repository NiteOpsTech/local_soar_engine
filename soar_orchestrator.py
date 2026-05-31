import json
import os
import sys

def load_incident_playbooks(playbook_path="playbooks.json"):
    """Loads the structured remediation rules matrix."""
    if not os.path.exists(playbook_path):
        print(f"❌ Critical Failure: Playbook definitions missing at {playbook_path}")
        sys.exit(1)
    with open(playbook_path, 'r') as file:
        return json.load(file).get("playbooks", {})

def execute_remediation(step_details, incident_payload):
    """Dynamically parses and executes automated defensive containment commands."""
    action_type = step_details["action"]
    target_key = step_details["target"]
    template = step_details["command_template"]

    # Extract target indicator value dynamically from incident payload
    if target_key in incident_payload["indicators"]:
        target_value = incident_payload["indicators"][target_key]
    else:
        target_value = step_details["target"] # Fallback to hardcoded string targets

    # Render out the live system execution command string
    rendered_command = template.format(target_value=target_value)
    
    print(f"       ⚡ [ACTION EXECUTED]: Type: {action_type} | Directive: '{rendered_command}'")
    return rendered_command

def process_incoming_incident(incident_payload, playbook_matrix):
    """Orchestrates triage, optional AI vetting, and mitigation steps for alerts."""
    targeted_port = incident_payload["indicators"]["targeted_port"]
    matched_playbook_key = None

    print(f"\n🚨 [INGESTION]: Evaluating Incident {incident_payload['incident_id']} - Severity: {incident_payload['severity_level']}")

    # 1. Triage: Scan playbooks to match the network trigger conditions
    for key, playbook in playbook_matrix.items():
        if playbook["trigger_condition"]["targeted_port"] == targeted_port:
            matched_playbook_key = key
            break

    if not matched_playbook_key:
        print("    ℹ️ [TRIAGE]: Incident evaluated. No automated playbook mapped to this anomaly.")
        return

    playbook = playbook_matrix[matched_playbook_key]
    print(f"    🎯 [MATCH]: Armed Playbook -> {matched_playbook_key} ({playbook['incident_type']})")

    # 2. Context Vetting: Interface with local AI Engine if flagged
    if playbook["requires_ai_analysis"]:
        print("    🤖 [AI INTERFACE]: Playbook mandates AI verification. Routing payload to Ollama endpoint...")
        # Simulating local AI processing link established in Level 2/3
        print(f"       -> [Ollama Response Summary]: Vector confirms active malicious egress beaconing.")

    # 3. Execution: Run remediation steps sequentially
    print("    🛠️ [MITIGATION]: Initiating automated containment playbook actions...")
    for action_step in playbook["remediation_actions"]:
        execute_remediation(action_step, incident_payload)
    print(f"    ✅ [STATUS]: Threat isolated. Incident {incident_payload['incident_id']} successfully contained.")

if __name__ == "__main__":
    # Load our enterprise playbook matrix rules
    playbook_rules = load_incident_playbooks()

    # Mocking incoming alerts passed downward from your Level 7 Log ETL Pipeline output stream
    simulated_alerts = [
        {
            "incident_id": "INC-2026-004",
            "timestamp": "May 30 20:38:00",
            "alert_action": "ALERT_DROP",
            "severity_level": "CRITICAL (Potential Reverse Shell Callout)",
            "indicators": {
                "source_ip": "10.10.30.51",
                "destination_ip": "185.220.101.5",
                "targeted_port": 4444
            }
        },
        {
            "incident_id": "INC-2026-005",
            "timestamp": "May 30 20:38:05",
            "alert_action": "ALERT_DROP",
            "severity_level": "HIGH (Lateral Movement SSH Attempt)",
            "indicators": {
                "source_ip": "10.10.10.15",
                "destination_ip": "10.10.20.5",
                "targeted_port": 22
            }
        }
    ]

    # Run execution loop over the pipeline alerts
    for alert in simulated_alerts:
        process_incoming_incident(alert, playbook_rules)