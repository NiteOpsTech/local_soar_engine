import argparse
import json
import sys
from pathlib import Path


DEFAULT_PLAYBOOK_PATH = Path(__file__).with_name("playbooks.json")


class PlaybookError(ValueError):
    """Raised when playbook or incident data is not usable."""


def load_incident_playbooks(playbook_path=DEFAULT_PLAYBOOK_PATH) -> dict:
    """Load the structured remediation rules matrix."""
    path = Path(playbook_path)
    if not path.exists():
        raise FileNotFoundError(f"Playbook definitions missing at {path}")

    with path.open("r", encoding="utf-8") as file:
        data = json.load(file)

    playbooks = data.get("playbooks")
    if not isinstance(playbooks, dict):
        raise PlaybookError("playbooks.json must contain a top-level 'playbooks' object")

    return playbooks


def match_playbook(incident_payload: dict, playbook_matrix: dict) -> tuple[str | None, dict | None]:
    """Find a playbook by the incident targeted port."""
    indicators = incident_payload.get("indicators", {})
    targeted_port = indicators.get("targeted_port")

    for key, playbook in playbook_matrix.items():
        trigger = playbook.get("trigger_condition", {})
        if trigger.get("targeted_port") == targeted_port:
            return key, playbook

    return None, None


def render_action(step_details: dict, incident_payload: dict) -> dict:
    """Render a dry-run remediation action from a playbook step."""
    indicators = incident_payload.get("indicators", {})
    target_key = step_details["target"]
    target_value = indicators.get(target_key, target_key)
    template = step_details["command_template"]

    return {
        "step": step_details["step"],
        "action": step_details["action"],
        "target": target_key,
        "target_value": target_value,
        "dry_run_command": template.format(target_value=target_value),
    }


def process_incoming_incident(incident_payload: dict, playbook_matrix: dict, output_stream=None) -> dict:
    """Triages an alert and returns a dry-run SOAR decision record."""
    output_stream = output_stream or sys.stdout
    incident_id = incident_payload.get("incident_id", "UNKNOWN")
    severity = incident_payload.get("severity_level", "UNKNOWN")

    print(f"\n[INGESTION]: Evaluating incident {incident_id} - Severity: {severity}", file=output_stream)

    matched_key, playbook = match_playbook(incident_payload, playbook_matrix)
    if not matched_key or not playbook:
        print("[TRIAGE]: No automated playbook mapped to this anomaly.", file=output_stream)
        return {
            "incident_id": incident_id,
            "matched": False,
            "playbook": None,
            "requires_ai_analysis": False,
            "actions": [],
        }

    print(f"[MATCH]: Dry-run playbook selected: {matched_key} ({playbook['incident_type']})", file=output_stream)

    requires_ai = bool(playbook.get("requires_ai_analysis", False))
    if requires_ai:
        print("[AI INTERFACE]: AI verification requested; route sanitized summary to local bridge.", file=output_stream)

    actions = [render_action(step, incident_payload) for step in playbook.get("remediation_actions", [])]
    print("[MITIGATION]: Dry-run containment actions proposed:", file=output_stream)
    for action in actions:
        print(
            f"  - step {action['step']}: {action['action']} -> {action['dry_run_command']}",
            file=output_stream,
        )

    print(f"[STATUS]: Dry-run completed for incident {incident_id}. No commands executed.", file=output_stream)
    return {
        "incident_id": incident_id,
        "matched": True,
        "playbook": matched_key,
        "requires_ai_analysis": requires_ai,
        "actions": actions,
    }


def sample_incidents() -> list[dict]:
    """Return synthetic alerts that mimic upstream NanoMesh detections."""
    return [
        {
            "incident_id": "INC-2026-004",
            "timestamp": "2026-05-30T20:38:00Z",
            "alert_action": "ALERT_DROP",
            "severity_level": "CRITICAL",
            "indicators": {
                "source_ip": "10.10.30.51",
                "destination_ip": "185.220.101.5",
                "targeted_port": 4444,
            },
        },
        {
            "incident_id": "INC-2026-005",
            "timestamp": "2026-05-30T20:38:05Z",
            "alert_action": "ALERT_DROP",
            "severity_level": "HIGH",
            "indicators": {
                "source_ip": "10.10.10.15",
                "destination_ip": "10.10.20.5",
                "targeted_port": 22,
            },
        },
    ]


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the NanoMesh SOAR engine in dry-run mode.")
    parser.add_argument("--playbooks", default=str(DEFAULT_PLAYBOOK_PATH), help="Path to playbooks.json.")
    parser.add_argument("--json", action="store_true", help="Print final decision records as JSON.")
    args = parser.parse_args()

    try:
        playbook_rules = load_incident_playbooks(args.playbooks)
        results = [process_incoming_incident(alert, playbook_rules) for alert in sample_incidents()]
    except (FileNotFoundError, json.JSONDecodeError, PlaybookError, KeyError) as exc:
        print(f"[ERROR]: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(results, indent=2))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
