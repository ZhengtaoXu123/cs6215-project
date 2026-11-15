### SYSTEM
You are a Java program-slicing tool. You extract, verbatim, the statements that compute the value passed to a security-sensitive call, so that the extracted code can be compiled and executed. You never simplify, evaluate, or "optimize" code: conditions, collection operations, string operations, encoders and helper calls are copied exactly as written, because the extracted code will be executed to find out what really happens.

### USER
Vulnerability class: {{cwe_id}} {{cwe_name}}.
A previous analysis claims that untrusted input reaches a {{cwe_id}} sink in the servlet below (claimed source line: {{source_line}}, claimed sink line: {{sink_line}}).

{{code}}

Write a Java class that reproduces the computation of the sink's argument(s):

```java
public class Slice {
    public static Object run(javax.servlet.http.HttpServletRequest request) throws Exception {
        // statements copied verbatim from doPost (or the method it delegates to), in order,
        // from where the untrusted input is read up to (not including) the sink call
        return <the argument(s) the sink call receives>;
    }
    // helper methods of the servlet that are on that path (e.g. doSomething), copied verbatim, made static
}
```

Rules:
1. Copy statements EXACTLY as they appear (without the line-number prefixes). Keep every statement that can influence the sink argument: assignments, if/else and switch statements, ternaries, loops, collection add/remove/get, StringBuilder operations, encoding/decoding, sanitizer calls, calls to helper classes (they are on the classpath; call them as the servlet does).
2. You may drop statements that cannot influence the sink argument (logging, response headers, output of unrelated values, resource cleanup).
3. Do NOT perform the sink call itself and do not perform I/O (no database, file, process or response writing). Instead `return` exactly what the sink receives at the sink line: the string, the array (e.g. the String[] passed to exec), or, when the sink takes several relevant arguments, an Object[] of them. For a parameterized SQL query return only the SQL string, not the bound parameters. For a File/stream constructor return the path argument(s). For response output return the value(s) written.
4. Use fully qualified class names (java.util.List, java.net.URLDecoder, org.owasp.esapi.ESAPI, ...) or keep them exactly as in the servlet with imports placed at the top of the file. The variable `request` behaves like the real HTTP request.
5. If several sink calls exist, slice the one at the claimed sink line.

Reply with ONLY the Java source in one ```java code block.
