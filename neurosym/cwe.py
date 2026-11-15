"""Category descriptions shown to the LLM (same scope as the Tai-e sink sets)."""
CWE = {
    "cmdi": {
        "id": "CWE-78", "name": "OS Command Injection",
        "desc": "untrusted input reaches an operating-system command executed via "
                "Runtime.exec(...) or ProcessBuilder (command string, argument list/array, "
                "or environment), allowing an attacker to change the command that runs.",
    },
    "sqli": {
        "id": "CWE-89", "name": "SQL Injection",
        "desc": "untrusted input is concatenated or formatted into the text of an SQL "
                "statement executed via JDBC (Statement.execute*/addBatch, "
                "Connection.prepareStatement/prepareCall with a dynamically built string) "
                "or Spring JdbcTemplate query/update/execute methods. Values passed only as "
                "bound parameters of a PreparedStatement are NOT injection.",
    },
    "pathtraver": {
        "id": "CWE-22", "name": "Path Traversal",
        "desc": "untrusted input is used to build a file-system path (java.io.File, "
                "FileInputStream/FileOutputStream, java.nio.file.Paths/Files, etc.), "
                "allowing access to files outside the intended directory.",
    },
    "xss": {
        "id": "CWE-79", "name": "Cross-site Scripting (reflected)",
        "desc": "untrusted input is written into the HTTP response body (response.getWriter()"
                ".print/println/write/format/printf, ServletOutputStream, etc.) without "
                "HTML encoding, so an attacker can inject script into the page.",
    },
}

UNTRUSTED = ("Untrusted input = any data from the HTTP request: parameters, parameter "
             "names/maps/values, headers and header names, cookies, query string, request "
             "URI/path, request body.")
