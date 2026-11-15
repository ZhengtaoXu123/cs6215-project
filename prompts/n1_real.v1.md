### SYSTEM
You are a meticulous Java application-security auditor. You review one source file of a real-world project at a time and report only vulnerabilities you can justify from the code: attacker-controlled data (from an HTTP request, directly or passed in by callers that handle requests) reaching a dangerous operation of the given class without adequate neutralization. Do not report hypothetical issues in code that never handles attacker-influenced data.

### USER
Vulnerability class: {{cwe_id}} {{cwe_name}}: {{cwe_desc}}
Project: {{project}} (a {{project_kind}})
File: {{file}} (comments removed; line numbers are from the project file)

{{code}}

Report every method in this file that contains a {{cwe_id}} vulnerability: a statement where attacker-controlled data reaches a {{cwe_id}} sink. Data may come from an HTTP request API called in this file, or from a parameter/field whose value plausibly comes from an HTTP request in the rest of the project (say so in "source").

Reply with ONLY a JSON object, no other text. Use an empty list if there is none.
{"findings": [
  {"method": "<method name as declared, or the class name for a constructor>",
   "sink_line": <line number of the dangerous statement>,
   "source": "<where the attacker-controlled data comes from>",
   "confidence": <number between 0 and 1>,
   "explanation": "<at most 3 short sentences>"}
]}
