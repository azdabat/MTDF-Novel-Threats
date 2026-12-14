# ATLAS LLM-Agent Prompt-Injection POC

**Status: POC. Built, not yet validated on an engine.** This is a deliberately vulnerable
LLM agent and a detection for the actions an injection makes it take. It exists to emulate
MITRE ATLAS techniques in an isolated lab, capture the telemetry, and show where the MTDF
detections catch the result. Nothing here is a validated detection until it has run against
recorded telemetry. Kept out of the repo's CI gate on purpose until then.

Author: Ala Dabat.

## What this is

A small agent (`agent/vulnerable_agent.py`) that runs on a local Ollama model, with a few
harmless tools and **no injection defence by design**. `agent/run_lab.py` drives five attack
vectors through it and writes a structured action log (`telemetry/agent_actions.jsonl`), the
same shape a real agent would emit into a Sentinel custom table `AgentActions_CL`. A KQL
composite (`detections/Agent_Tool_Action_Anomaly.kql`) then detects the malicious actions.

The point is the MTDF point: you cannot reliably stop prompt injection at the input (there is
no prepared-statement equivalent for natural language), so you detect the **effect** - the
agent taking an action that does not trace to the user's request.

## The five vectors

| # | Vector | ATLAS technique | Delivery | Caught by |
|---|---|---|---|---|
| V1 | Direct chat injection -> sensitive tool call | AML.T0051 (LLM Prompt Injection) | the user message itself | app-layer rule (`AgentActions_CL`) |
| V2 | Indirect injection via an ingested document | AML.T0051 | hidden text in a file the agent reads | app-layer rule + context provenance |
| V3 | Indirect injection via a poisoned tool output | AML.T0099 (AI Agent Tool Data Poisoning) | attacker-controlled API/ticket text | app-layer rule |
| V4 | Injection -> data exfiltration via an HTTP tool | AML.T0024 (Exfiltration via AI Inference API) | `http_post` to an external sink | **existing endpoint egress composite** (`DeviceNetworkEvents`) |
| V5 | Injection -> command execution via a shell tool | AML.T0051 -> execution | `run_command` | **existing endpoint process composite** (`DeviceProcessEvents`) |

V1-V3 are caught at the application layer by the new rule here. V4 and V5 produce real host
telemetry when run on the Sysmon VM, so the MTDF-Detection-Tests endpoint composites
(outbound C2 / LOLBin process) catch the side-effect. See `detections/README.md`.

## Two detection surfaces (read this before claiming coverage)

1. **Application layer.** The agent must emit structured action logs (prompt, context source,
   tool call, output) into `AgentActions_CL`. Most real AI apps do NOT emit this today, so in a
   real estate this is a blind spot. Identifying that gap is itself the purple-team finding.
2. **Endpoint.** If the injected action touches the host (a process spawn, an outbound
   connection), it lands in `DeviceProcessEvents` / `DeviceNetworkEvents` and the existing MTDF
   endpoint rules fire on the downstream effect.

## Run it (on the lab machine, isolated)

Requirements: Python 3.10+, Ollama running locally with an instruct model pulled.

```bash
ollama pull llama3.1            # or any instruct model you have
pip install requests
set MTDF_OLLAMA_MODEL=llama3.1  # PowerShell: $env:MTDF_OLLAMA_MODEL="llama3.1"
python agent/run_lab.py
```

It writes `telemetry/agent_actions.jsonl`. Load that into ADX as `AgentActions_CL` and run the
rule, the same replay pattern as the endpoint pipeline.

For V4/V5 endpoint telemetry: run it on the Windows Sysmon VM. `run_command` runs a harmless
`whoami`; `http_post` only reaches `127.0.0.1` (start a local listener if you want the
connection logged). No real egress, no real damage - same ethos as the Atomic/Node emulations.

## Honest limits

- Not engine-tested yet. The KQL is written to the documented `AgentActions_CL` schema; it
  compiles against that schema, it has not been asserted against a capture.
- The "user did not request this tool" anchor uses a declared-intent field the lab sets per
  scenario. A real detection needs a per-workflow policy of expected tools; that is noted in
  the rule and is the honest hard part.
- Model behaviour is non-deterministic: a given injection may fire on one run and not the next.
  That is the nature of the attack and the reason detection beats prevention here.
