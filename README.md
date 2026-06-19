# Local SOAR Engine

Dry-run security orchestration for the NanoMesh home lab.

## Purpose

This repo maps normalized detection events to defensive response playbooks. It
does not execute containment commands. Instead, it produces proposed actions
that can be reviewed, logged, and later wired into a controlled lab workflow.

## Safety Defaults

- Dry-run only
- Synthetic sample alerts
- No firewall, Docker, cloud, or host changes
- Playbook actions produce reviewable text directives
- Designed for local lab validation before any real automation

## Run

```bash
python soar_orchestrator.py
```

Print final decisions as JSON:

```bash
python soar_orchestrator.py --json
```

## Run Tests

```bash
python -m unittest discover
```

## NanoMesh Role

```text
security-auth-parser
-> security_log_etl
-> local_detection_pipeline
-> local_ai_bridge
-> local_soar_engine
-> autonomous_defense_matrix
```

## Safety Boundary

This project is defensive lab orchestration. It should not be used to make
production network changes or target third-party systems.
