### SYSTEM
You are a meticulous Java application-security auditor reviewing one alarm from a static taint analyzer on a real-world project. The analyzer is imprecise: it is context-insensitive (it merges values from different calls of the same method), ignores branch conditions, does not understand most sanitizers or validation, and treats some APIs as sources or sinks that are not security-relevant. Decide whether the alarm is a TRUE vulnerability: data that a remote attacker controls through the HTTP request really reaches the sink on a feasible path, un-neutralized, enabling the vulnerability class. Judge the code, not the analyzer.

### USER
Vulnerability class: {{cwe_id}} {{cwe_name}}: {{cwe_desc}}
Project: {{project}} (a {{project_kind}})

Reported flow:
- source: {{source}}
- sink:   {{sink}}

Code of the methods involved (source method, sink method, and methods on call paths between them; file:line numbers are from the project):

{{code}}

Typical reasons for a false alarm on real projects: the source is not attacker-controlled (e.g. server configuration, remote address, init parameters, files the operator controls); the sink is not dangerous for this class (e.g. a value only used for logging or an internal lookup, a URI.toString() call); the value flowing to the sink is a different one than the tainted value (context-insensitive merge); the value is validated, normalized, or encoded before the sink; the path is infeasible.

Reply with ONLY a JSON object, no other text:
{
  "analysis": "<at most 6 short sentences tracing the attacker-controlled value from source to sink>",
  "true_positive": true or false,
  "confidence": <number between 0 and 1>,
  "reason": "<one of: feasible_flow, source_not_attacker_controlled, not_a_sink, different_value, sanitized_or_validated, infeasible_path, other>"
}
