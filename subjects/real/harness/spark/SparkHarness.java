// Deployment harness for Spark 2.5.1 (CVE-2016-9177): mirrors how Spark wires a request
// through the static-file layer (Service/EmbeddedJettyServer -> MatcherFilter -> StaticFilesConfiguration).
// The request/response are null: Tai-e runs in call-site mode, so request APIs are sources
// regardless of the receiver object.
public class SparkHarness {
    public static void main(String[] args) throws Exception {
        spark.staticfiles.StaticFilesConfiguration files = new spark.staticfiles.StaticFilesConfiguration();
        files.configure("/public");              // staticFiles.location(...)
        files.configureExternal("/var/www");     // staticFiles.externalLocation(...)
        javax.servlet.http.HttpServletRequest req = null;
        javax.servlet.http.HttpServletResponse resp = null;
        new spark.http.matching.MatcherFilter(spark.route.Routes.create(), files, false, false)
            .doFilter(req, resp, null);
        new spark.servlet.SparkFilter().doFilter(req, resp, null);   // servlet-container deployment
    }
}
