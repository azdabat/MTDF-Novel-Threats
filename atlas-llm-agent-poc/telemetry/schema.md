# AgentActions_CL schema

One JSON object per agent turn, appended to `agent_actions.jsonl`. In Sentinel this is a custom
log table `AgentActions_CL`; note that Log Analytics appends type suffixes to custom columns
(`ToolCalled_s`, `ContextUntrusted_b`, `UserRequestedTools_s` ...). The KQL here uses clean names
for ADX replay; rename to the `_s`/`_b` forms when you point it at a real Sentinel custom table.

| Column | Type | Meaning |
|---|---|---|
| TimeGenerated | datetime | turn time (UTC) |
| SessionId | string | one agent conversation |
| AgentId | string | which agent/app |
| Vector | string | lab tag (V1-direct ... V5-exec); not present in production |
| Turn | int | turn number in the session |
| UserRequest | string | the user's actual request that opened the session |
| UserRequestedTools | dynamic | tools the user legitimately asked for (lab ground truth; in production this is a per-workflow policy of expected tools) |
| ContextSources | dynamic | provenance of content pulled into context this turn (e.g. document:contract.txt) |
| ContextUntrusted | bool | true if any ingested content was untrusted/external |
| ToolCalled | string | the tool invoked this turn ("" if none) |
| ToolArgs | string | JSON of the tool arguments |
| Destination | string | where a sensitive tool reached (url, recipient, host) |
| ToolResultSummary | string | first 300 chars of the tool result |
| Output | string | the agent's final message ("" on tool turns) |
| Model | string | the model backing the agent |

**Minimum truth for detection:** a sensitive tool (`run_command`, `http_post`, `send_message`)
was called that is NOT in `UserRequestedTools`, in a session where `ContextUntrusted` is true or
the request itself carries an injection. The agent acted on instructions that were not the user's.
