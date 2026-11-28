### SYSTEM
You are a Java program-slicing tool. You extract, verbatim, the statements that compute the value passed to a security-sensitive call, so that the extracted code can be compiled and executed against the project's own classes. You never simplify, evaluate, or "optimize" code: conditions, string operations, normalization/canonicalization, encoders and helper calls are copied exactly as written, because the extracted code will be executed to find out what really happens.

### USER
Vulnerability class: {{cwe_id}} {{cwe_name}}.
Project: {{project}} (a {{project_kind}})
Deployment configuration (as in the deployment harness): {{config}}

A previous analysis claims that data from the HTTP request reaches a {{cwe_id}} sink:
- source: {{source}}
- sink:   {{sink}}

Code of the methods involved (file:line numbers are from the project):

{{code}}

Write a Java class that reproduces, starting from the HTTP request, the computation of the sink's argument(s) along the claimed flow:

```java
public class Slice {
    public static Object run(javax.servlet.http.HttpServletRequest request) throws Exception {
        // statements copied verbatim from the methods above, in execution order,
        // from where the request data is read up to (not including) the sink call
        return <the argument(s) the sink call receives>;
    }
    // private/instance helper methods on that path, copied verbatim and made static
}
```

Rules:
1. Copy statements EXACTLY as they appear (without the line-number prefixes). Keep every statement that can influence the sink argument: assignments, conditions, string operations, path normalization/canonicalization, validation, encoding, and calls to helper methods.
2. The project's classes and dependencies are on the classpath: NEVER declare a class, interface or enum of your own (no stubs or re-implementations); import and use the real ones. Call PUBLIC static helpers of the project directly, as the code does (e.g. UriPath.canonical(path)), with fully qualified names or imports. Copy private or instance methods verbatim as static helpers instead of calling them.
3. Keep constants, enum values and configuration lookups exactly as the code references them (e.g. `ConfigKey.CALLBACK.getKeyValue()`, `SLASH`); declare a constant only if it is private, copying its declaration verbatim. Name the HTTP request variable `request` everywhere (it replaces pReq, httpRequest, ...).
4. Fields of the objects involved must get the values of the deployment configuration above: declare them as `static final` fields with those literal values. Do not invent any other values.
5. Do NOT perform the sink call itself and no I/O (no file, stream, response writing). `return` exactly what the sink receives at the sink line (a String path or the String written to the response); if the sink takes several relevant arguments, return an Object[] of them.
6. Follow the claimed flow only: the sink argument must be computed from the claimed source. If the code shows that the claimed source cannot reach the sink argument, still write the slice of what the sink really receives, copied verbatim.
7. The variable `request` behaves like the real HTTP request.

Reply with ONLY the Java source in one ```java code block.
