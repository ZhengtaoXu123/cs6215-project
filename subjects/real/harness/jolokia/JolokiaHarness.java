// Deployment harness for Jolokia 1.4.0 (CVE-2018-1000129): the two HTTP front ends,
// the servlet agent (AgentServlet) and the JVM agent (JolokiaHttpHandler on the JDK HTTP server).
public class JolokiaHarness {
    public static void main(String[] args) throws Exception {
        org.jolokia.http.AgentServlet servlet = new org.jolokia.http.AgentServlet();
        javax.servlet.ServletConfig cfg = null;
        servlet.init(cfg);
        javax.servlet.ServletRequest req = null;
        javax.servlet.ServletResponse resp = null;
        servlet.service(req, resp);   // HttpServlet.service dispatches to doGet/doPost/doOptions

        java.util.Map<String, String> m = new java.util.HashMap<String, String>();
        org.jolokia.jvmagent.JolokiaServerConfig sc = new org.jolokia.jvmagent.JolokiaServerConfig(m);
        org.jolokia.jvmagent.handler.JolokiaHttpHandler h =
            new org.jolokia.jvmagent.handler.JolokiaHttpHandler(sc.getJolokiaConfig());
        com.sun.net.httpserver.HttpExchange ex = null;
        h.handle(ex);
    }
}
