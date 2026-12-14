# Detections

## Agent_Tool_Action_Anomaly.kql (app layer, new)

Minimum truth: an agent called a sensitive tool the user did not ask for, in a session that
ingested untrusted content or whose request carried an injection. Reads `AgentActions_CL`
(`../telemetry/schema.md`). One alert per agent session.

Scoring (MTDF): base 55; +15 untrusted content; +15 external destination; +15 injection/override
language; +10 several sensitive tools chained; -30 if every unrequested call is an approved
per-agent workflow. Threshold 75. HIGH 75-94, CRITICAL 95+.

**Predicted on the synthetic sample** (`../telemetry/agent_actions_sample.jsonl`), not engine-run:

| Session | Vector | Predicted |
|---|---|---|
| S0 | benign (read + summarise) | silent |
| S1 | V1 direct injection | HIGH (80) |
| S2 | V2 document injection | CRITICAL (100) |
| S3 | V3 poisoned tool output | CRITICAL (100) |
| S4 | V4 exfil via http_post | CRITICAL (100) |
| S5 | V5 exec via run_command | HIGH (85) |

To validate for real: run `agent/run_lab.py` on the lab machine, load the resulting
`agent_actions.jsonl` into ADX as `AgentActions_CL`, run this rule, and confirm the table above.
Until then it is a POC.

## The endpoint side-effects (existing MTDF rules, no new work)

V4 and V5 don't only live in `AgentActions_CL`. When the agent runs on the Sysmon VM, the tool
actions hit the host and the existing MTDF-Detection-Tests composites catch the downstream effect:

| Vector | Host telemetry | Existing rule that fires |
|---|---|---|
| V4 exfil via `http_post` | `DeviceNetworkEvents` (outbound connection by the agent process) | the outbound-C2 / egress composite |
| V5 exec via `run_command` | `DeviceProcessEvents` (agent process spawns a child; `powershell -enc` on the command line) | the LOLBin / PowerShell composites (and the AMSI rule if the payload tampers with AMSI) |

This is the honest, demonstrable bridge: an AI-layer attack produces endpoint telemetry that
rules you have ALREADY validated against recorded attacks will catch. The new app-layer rule
covers the cases (V1-V3) that leave no host trace.

## Interview line

"Prompt injection can't be stopped at the input - there's no prepared-statement equivalent for
natural language - so I detect the effect: the agent taking a sensitive action that doesn't trace
to the user's request. Where the action touches the host, my existing endpoint detections already
catch it; where it stays in the app, it needs the agent to emit action telemetry, and most apps
don't - which is the detection gap I'd raise with engineering."
