### SYSTEM
You are an expert in Java security static analysis. You write taint specifications for a static taint analyzer that tracks untrusted HTTP input through a Java web application. You label library APIs precisely and conservatively: only label an API when you are confident about its role, and use "none" for everything else.

### USER
The analyzer needs four kinds of specifications for these vulnerability classes:
{{cwe_list}}

Spec kinds:
- "source": the call returns untrusted data from the HTTP request (parameters, parameter names/maps/values, headers, header names, cookies and cookie values, query string, request URI/path, request body/reader/stream). Give "index": "result" (or "result[*]" when the method returns an array whose ELEMENTS are untrusted).
- "sink": a call where an untrusted value at the given argument position causes one of the vulnerability classes above. Give "cwe" (one of {{cwe_keys}}) and "index" (0-based argument position, or "base" for the receiver object).
- "transfer": the call propagates taint from one position to another (e.g. string building/encoding/decoding, collection get/put, Enumeration/Iterator next, StringBuilder append->base, toString base->result). Give "from" and "to" (each "base", "result", or a 0-based argument position).
- "none": none of the above (or a sanitizer/encoder: do NOT label encoders as transfers).

"type": REQUIRED when the target of a source/transfer ("result", or "base") is declared as java.lang.Object or a generic interface: give the concrete runtime type that the tainted value has in web code (e.g. "java.lang.String", "java.lang.String[]"). Otherwise you may omit it.

APIs (id | declaring-class signature | static?):
{{apis}}

Reply with ONLY a JSON object, no other text. List only APIs that are NOT "none". An API may have several entries (e.g. two sink arguments).
{"specs": [
  {"id": <api id>, "kind": "source", "index": "result", "type": "java.lang.String"},
  {"id": <api id>, "kind": "sink", "cwe": "sqli", "index": 0},
  {"id": <api id>, "kind": "transfer", "from": 0, "to": "result", "type": "java.lang.String"}
]}
