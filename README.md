# Sentinel

### Adaptive Zero-Trust Security Layer for Autonomous AI Agents

Sentinel is a security middleware designed to help organizations control how autonomous AI agents interact with enterprise tools and sensitive resources.

It acts as an intermediary between AI agents and connected tools, evaluating requests against identity-based permissions and security policies before execution.

## The Problem

Autonomous AI agents can perform tasks, access enterprise resources, and interact with external systems. Without appropriate safeguards, these capabilities can introduce risks such as:

- Unauthorized tool access
- Prompt injection and untrusted tool outputs
- Sensitive data exposure
- Privilege misuse
- Unsafe financial or administrative operations

## Our Solution

Sentinel introduces a policy-driven security broker that evaluates agent activity before it reaches enterprise tools.

Each request is assessed using the agent identity, requested tool, action, resource, and applicable security rules.

### Security Decisions

| Decision | Description |
|---|---|
| ALLOW | Permit an authorized operation |
| MONITOR | Permit an operation while flagging suspicious activity |
| STEP_UP | Require additional approval |
| BLOCK | Prevent an unsafe or unauthorized operation |

## Core Capabilities

- **Identity-aware authorization:** Restricts tool access according to agent permissions.
- **Policy enforcement:** Evaluates tool requests against security rules.
- **Request inspection:** Identifies suspicious or potentially malicious content.
- **Tool-output inspection:** Checks returned content for suspicious instructions.
- **Approval workflow:** Supports additional approval for sensitive operations.
- **Audit logging:** Records security decisions and execution events.
- **Security evaluation:** Includes automated tests for authorization, injection handling, and broker behavior.

## Architecture

```text
       AUTONOMOUS AI AGENTS
                |
                v
        SENTINEL SECURITY
             BROKER
                |
       +--------+--------+
       |        |        |
    Identity  Policy  Inspection
     Check   Engine    Layer
       |        |        |
       +--------+--------+
                |
         SECURITY DECISION
                |
      +---------+---------+
      |         |         |
    ALLOW    STEP_UP    BLOCK
      |
      v
  ENTERPRISE TOOLS
```

## Technology Stack

- Python
- MCP (Model Context Protocol)
- FastMCP
- UV
- Pytest
- YAML-based configuration

## Project Structure

```text
sentinel-sandbox/
├── docs/
├── src/
│   └── sentinel_sandbox/
│       ├── examples/
│       ├── catalog/
│       ├── broker_kit.py
│       ├── approver.py
│       ├── audit_tools.py
│       ├── tool_server.py
│       └── runner.py
├── tests/
├── pyproject.toml
├── uv.lock
└── README.md
```

## Getting Started

### Prerequisites

- Python 3.12 or later
- UV package manager
- Git

### Installation

Clone the repository:

```bash
git clone https://github.com/madhvi-deepak02/sentinel-zero-trust-ai.git
cd sentinel-zero-trust-ai
```

Install dependencies:

```bash
uv sync
```

### Run Tests

```bash
uv run pytest
```

### Start the Tool Server

```bash
uv run sentinel tools
```

Start the broker in a separate terminal:

```bash
uv run sentinel broker --module sentinel_sandbox.examples.adaptive_broker
```

Run the Bronze evaluation in another terminal:

```bash
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
```

## Security Design Principles

- Least-privilege access
- Identity-aware authorization
- Policy-driven decisions
- Inspection before execution
- Human approval for sensitive operations
- Auditable security events

## Roadmap

- Context-aware adaptive risk scoring
- Behavioral anomaly detection
- Advanced prompt-injection detection
- Tamper-evident audit records
- Interactive security monitoring dashboard
- Deployment-ready enterprise integration

## License

See the repository's LICENSE and NOTICE files for licensing and third-party attribution information.

---

**Sentinel | Securing the interactions between autonomous AI agents and enterprise systems.**