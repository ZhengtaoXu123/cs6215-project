import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.StringReader;
import java.lang.reflect.Array;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import javax.servlet.ReadListener;
import javax.servlet.ServletInputStream;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpSession;

/**
 * Executes an LLM-extracted slice: Slice.run(request) returns the value(s) that
 * would reach the sink. The request is a mock whose every untrusted input holds
 * the taint marker; the caller checks whether the marker survives.
 *
 *   java SliceRunner <SliceClass> <marker> <testName>
 * Prints exactly one line "RESULT:<rendered value>" or "EXCEPTION:<type>: <msg>".
 *
 * Real-project variant (neurosym/exec_verify/run_n5_real.py): identical, except that the raw
 * URI accessors (getRequestURI, getRequestURL, getQueryString) return the marker
 * percent-encoded where a client must encode it (< > " space and other URI-illegal characters
 * except the backslash, which clients send raw), as a real container would; decoded
 * accessors (getParameter, getPathInfo, getServletPath) return it raw. The third argument is a
 * comma-separated list of parameter names: the raw query string carries name=marker for each
 * (code that parses the query itself finds the parameter it looks for).
 *
 * Mock conventions (mirroring how the Benchmark is exercised by its crawler):
 *   getParameter/getHeader/cookie value/query value      -> marker
 *   getParameterNames/getHeaderNames                     -> [marker] (a name chosen by the attacker)
 *   getParameter(<marker>) (lookup by the tainted name)  -> testName, so "find the parameter
 *                                                           whose value is the test name" selects it
 *   getQueryString                                       -> testName=marker
 */
public class SliceRunner {
    static String MARK, TEST;

    static String uri(String s) {
        StringBuilder sb = new StringBuilder();
        for (char ch : s.toCharArray()) {
            if (ch == '<' || ch == '>' || ch == '"' || ch == ' ' || ch == '{' || ch == '}'
                    || ch == '|' || ch == '^' || ch == '`' || ch > 126)
                sb.append(String.format("%%%02X", (int) ch));
            else sb.append(ch);
        }
        return sb.toString();
    }

    static ServletInputStream stream(String s) {
        ByteArrayInputStream in = new ByteArrayInputStream(s.getBytes());
        return new ServletInputStream() {
            public int read() { return in.read(); }
            public boolean isFinished() { return in.available() == 0; }
            public boolean isReady() { return true; }
            public void setReadListener(ReadListener l) { }
        };
    }

    static Object dflt(Class<?> t) {
        if (t == boolean.class) return false;
        if (t == int.class) return 0;
        if (t == long.class) return 0L;
        if (t == String.class) return "x";
        return null;
    }

    static HttpSession session() {
        Map<String, Object> attrs = new HashMap<>();
        return (HttpSession) Proxy.newProxyInstance(SliceRunner.class.getClassLoader(),
            new Class<?>[]{HttpSession.class}, (p, m, a) -> {
                switch (m.getName()) {
                    case "setAttribute": case "putValue": attrs.put((String) a[0], a[1]); return null;
                    case "getAttribute": case "getValue": return attrs.get((String) a[0]);
                    case "getAttributeNames": return Collections.enumeration(attrs.keySet());
                    default: return dflt(m.getReturnType());
                }
            });
    }

    static HttpServletRequest request() {
        Map<String, Object> attrs = new HashMap<>();
        HttpSession sess = session();
        return (HttpServletRequest) Proxy.newProxyInstance(SliceRunner.class.getClassLoader(),
            new Class<?>[]{HttpServletRequest.class}, (p, m, a) -> {
                String n = m.getName();
                String arg = (a != null && a.length > 0 && a[0] instanceof String) ? (String) a[0] : null;
                String val = (arg != null && arg.equals(MARK)) ? TEST.split(",")[0] : MARK;
                switch (n) {
                    case "getParameter": case "getHeader": return val;
                    case "getParameterValues": return new String[]{val};
                    case "getHeaders": return Collections.enumeration(Arrays.asList(val));
                    case "getParameterNames": case "getHeaderNames":
                        return Collections.enumeration(Arrays.asList(MARK));
                    case "getParameterMap": {
                        Map<String, String[]> mp = new HashMap<>();
                        for (String nm : TEST.split(",")) mp.put(nm, new String[]{MARK});
                        return mp;
                    }
                    case "getCookies": return new Cookie[]{new Cookie(TEST, MARK)};
                    case "getQueryString": {
                        StringBuilder q = new StringBuilder();
                        for (String nm : TEST.split(",")) q.append(q.length() > 0 ? "&" : "").append(nm).append("=").append(uri(MARK));
                        return q.toString();
                    }
                    case "getRequestURI": return "/" + uri(MARK);
                    case "getPathInfo": case "getServletPath": return "/" + MARK;
                    case "getContextPath": return "";
                    case "getRequestURL": return new StringBuffer("http://localhost/" + uri(MARK));
                    case "getReader": return new BufferedReader(new StringReader(MARK));
                    case "getInputStream": return stream(MARK);
                    case "getSession": return sess;
                    case "getAttribute": return attrs.get(arg);
                    case "setAttribute": attrs.put(arg, a[1]); return null;
                    case "getMethod": return "POST";
                    case "getCharacterEncoding": return "UTF-8";
                    default: return dflt(m.getReturnType());
                }
            });
    }

    static String render(Object o) {
        if (o == null) return "null";
        if (o instanceof char[]) return new String((char[]) o);
        if (o instanceof byte[]) return new String((byte[]) o);
        if (o instanceof java.nio.file.Path) return o.toString();  // Path is Iterable<Path>: no recursion
        if (o.getClass().isArray()) {
            StringBuilder sb = new StringBuilder("[");
            for (int i = 0; i < Array.getLength(o); i++) {
                if (i > 0) sb.append(", ");
                sb.append(render(Array.get(o, i)));
            }
            return sb.append("]").toString();
        }
        if (o instanceof Iterable) {
            StringBuilder sb = new StringBuilder("[");
            for (Object x : (Iterable<?>) o) sb.append(render(x)).append(", ");
            return sb.append("]").toString();
        }
        if (o instanceof Map) {
            StringBuilder sb = new StringBuilder("{");
            for (Map.Entry<?, ?> e : ((Map<?, ?>) o).entrySet())
                sb.append(render(e.getKey())).append("=").append(render(e.getValue())).append(", ");
            return sb.append("}").toString();
        }
        return String.valueOf(o);
    }

    public static void main(String[] args) throws Exception {
        MARK = args[1];
        TEST = args[2];
        Method run = Class.forName(args[0]).getMethod("run", HttpServletRequest.class);
        try {
            Object out = run.invoke(null, request());
            System.out.println("RESULT:" + render(out).replace('\n', ' '));
        } catch (InvocationTargetException e) {
            StringBuilder sb = new StringBuilder();
            for (Throwable c = e.getCause(); c != null; c = c.getCause())
                sb.append(c.getClass().getName()).append(": ").append(c.getMessage()).append(" <- ");
            System.out.println("EXCEPTION:" + sb.toString().replace('\n', ' '));
        }
        System.exit(0);
    }
}
