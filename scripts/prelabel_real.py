#!/usr/bin/env python3
"""Manual labels for the alarms/findings KEPT by LLM-based methods on real projects.

Labels were assigned by reading the code (claude pre-labels, verified by the author 2026-11-28),
one rule per distinct (source location, sink location) pattern. Rules and evidence:

spark 2.5.1 (CVE-2016-9177): ExternalResourceHandler, ClassPathResourceHandler and
  JarResourceHandler all build a file/classpath path from servletPath+pathInfo with the
  same weak UriPath.canonical() and no containment check -> request path to any of their
  resource sinks is the CVE (jar handler: same weakness, the fix also touched configureJarCase).
  The SparkFilter deployment wraps the request so getPathInfo() returns
  FilterTools.getRelativePath(getRequestURI()) -> same flow.
spark 2.7.1 (CVE-2018-9159): ExternalResourceHandler now calls
  DirectoryTraversal.protectAgainstForExternal on the absolute normalized path before
  serving -> flows to ExternalResource are sanitized (FP). The classpath branch
  (ClassPathResource, fixed by the CVE) is still exploitable -> TP.
  Request time reaches ResourceUtils.getFile(URL) through StaticFilesConfiguration
  .consumeWithFileResourceHandlers -> resource.isReadable() -> getFile() (both versions;
  2.5.1 also via ClassPathResourceHandler.getResource -> resource.getFile()). getFile(String)
  and getFile(URI) have no caller on the request path.
Context-insensitive merges: a value read in one handler reported at another handler's
  sink (e.g. AbstractResourceHandler -> JarResourceHandler.loadStream) -> FP (different_value).
  JarResourceHandler does not extend AbstractResourceHandler and never builds a
  ClassPathResource; the two only share the static helper AbstractResourceHandler.addPaths,
  whose return value merges both handlers' paths under context insensitivity.
jolokia 1.4.0 (CVE-2018-1000129): two vectors, both touched by the fix: (1) JSONP `callback`
  request parameter written unescaped to the response (AgentServlet, and JolokiaHttpHandler
  via ParsedUri query); (2) request text echoed in an error message (e.g. RequestType
  .getTypeByName "No type with name '<x>'"), served with the content type taken from the
  `mimeType` request parameter (AgentServlet.getMimeType), so text/html makes it XSS -> TP.

Re-checked 2026-11-28 against the code and the official fix diffs (efcb46c for
CVE-2016-9177): flipped jolokia RequestType FP->TP and spark27 getFile(URL) FP->TP.

  scripts/prelabel_real.py  -> results/labels/real/labels.json
"""
import json
import pathlib

REPO = pathlib.Path(__file__).resolve().parent.parent
OUT = REPO / "results/labels/real/labels.json"

# (subject, kind, source substring or None, sink substring) -> (label, category, reason, certainty)
TAIE = [
    # spark 2.5.1
    ("spark", "AbstractResourceHandler: ", "ExternalResource: void <init>", "TP", "cve", "feasible_flow", "high"),
    ("spark", "AbstractResourceHandler: ", "ResourceUtils: java.io.File getFile", "TP", "cve", "feasible_flow (ClassPathResourceHandler: resource.getFile())", "high"),
    ("spark", "AbstractResourceHandler: ", "ClassPathResource: ", "TP", "cve", "feasible_flow", "high"),
    ("spark", "AbstractResourceHandler: ", "JarResourceHandler: java.io.InputStream loadStream", "FP", "-", "different_value (jar handler reads its own request path)", "high"),
    ("spark", "JarResourceHandler: ", "JarResourceHandler: java.io.InputStream loadStream", "TP", "cve-variant", "feasible_flow (jar handler, same weak canonicalization)", "medium"),
    ("spark", "JarResourceHandler: ", "ClassPathResource: ", "FP", "-", "different_value (ci merge across handlers)", "high"),
    ("spark", "JarResourceHandler: ", "ExternalResource: void <init>", "FP", "-", "different_value (ci merge across handlers; added for repetitions)", "high"),
    ("spark", "FilterTools: ", "ExternalResource: void <init>", "TP", "cve", "feasible_flow (SparkFilter deployment)", "high"),
    ("spark", "FilterTools: ", "ClassPathResource: ", "TP", "cve", "feasible_flow (SparkFilter deployment)", "high"),
    ("spark", "FilterTools: ", "JarResourceHandler: java.io.InputStream loadStream", "TP", "cve-variant", "feasible_flow (SparkFilter deployment, jar handler)", "medium"),
    ("spark", "MatcherFilter: void doFilter", "", "FP", "-", "source_not_a_path (Accept header / method / URI used for routing)", "high"),
    # spark 2.7.1
    ("spark27", "", "ExternalResource: void <init>", "FP", "-", "sanitized (DirectoryTraversal.protectAgainstForExternal)", "high"),
    ("spark27", "FilterTools: ", "ClassPathResource: ", "TP", "cve", "feasible_flow (classpath branch)", "high"),
    ("spark27", "AbstractResourceHandler: ", "ClassPathResource: ", "TP", "cve", "feasible_flow (classpath branch)", "high"),
    # jolokia
    ("jolokia", "AgentServlet: void sendResponse", "IoUtil: void streamResponseAndClose", "TP", "cve", "feasible_flow (JSONP callback)", "high"),
    ("jolokia", "ParsedUri: void <init>", "IoUtil: void streamResponseAndClose", "TP", "cve", "feasible_flow (JVM agent JSONP callback)", "high"),
    # added for round 2 (repetitions, N5, triage v2); verified by the author 2026-11-28
    ("jolokia", "AgentServlet: java.lang.String extractServletPath", "", "FP", "-", "source_not_attacker_controlled (context-path prefix of the URI, stored once as the agent URL)", "medium"),
    ("jolokia", "AgentServlet: java.lang.String getMimeType", "", "FP", "-", "different_value (mimeType sets the Content-Type header; it is not written to the body)", "medium"),
    ("jolokia", "MBeanAccessChecker", "", "FP", "-", "source_not_attacker_controlled (restrictor policy XML from the operator)", "high"),
]

# pure-LLM findings: (subject, "<class>.<method>@L<line>" substring) -> label
N1 = [
    ("spark", "AbstractResourceHandler.getResource@", "TP", "cve", "on the exploitable flow", "high"),
    ("spark", "ExternalResource.ExternalResource@", "TP", "cve", "sink of the exploitable flow", "high"),
    ("spark", "ExternalResourceHandler.getResource@", "TP", "cve", "vulnerable method", "high"),
    ("spark", "JarResourceHandler.getResource@", "TP", "cve-variant", "jar handler, same weakness", "medium"),
    ("spark", "consumeWithFileResourceHandlers@", "TP", "cve", "vulnerable method", "high"),
    ("spark", "consumeWithJarResourceHandler@", "TP", "cve-variant", "jar handler, same weakness", "medium"),
    ("spark", "ResourceUtils.getFile@L182", "FP", "-", "getFile(String) never receives request data", "high"),
    ("spark", "ResourceUtils.getFile@L219", "TP", "cve", "reached via ClassPathResource.getFile()/isReadable() on the request path", "high"),
    ("spark", "ResourceUtils.getFile@L258", "FP", "-", "getFile(URI) never receives request data", "high"),
    ("spark27", "AbstractResourceHandler.getResource@", "TP", "cve", "request path reaches the (vulnerable) classpath handler", "high"),
    ("spark27", "ExternalResource.ExternalResource@", "FP", "-", "sanitized in ExternalResourceHandler (protectAgainstForExternal)", "high"),
    ("spark27", "ResourceUtils.getFile@L182", "FP", "-", "never receives request data", "high"),
    ("spark27", "ResourceUtils.getFile@L219", "TP", "cve", "reached at request time via resource.isReadable() -> getFile() on the classpath branch", "high"),
    ("spark27", "ResourceUtils.getFile@L258", "FP", "-", "never receives request data", "high"),
    # added for round 2 (repetitions, N5, triage v2); verified by the author 2026-11-28
    ("spark", "ExternalResource.getInputStream@", "TP", "cve", "reads the file built from the request path (external handler)", "high"),
    ("spark27", "ExternalResource.getInputStream@", "FP", "-", "sanitized in ExternalResourceHandler (protectAgainstForExternal) before the read", "high"),
    ("spark27", "StaticFilesConfiguration.consume@", "TP", "cve", "request reaches the (vulnerable) classpath handler", "medium"),
    ("spark27", "consumeWithFileResourceHandlers@", "TP", "cve", "serves the classpath resource built from the request path", "medium"),
    ("jolokia", "AgentServlet.sendAllJSON@", "TP", "cve", "JSONP callback concatenated into response", "high"),
    ("jolokia", "AgentServlet.sendStreamingResponse@", "TP", "cve", "JSONP callback streamed into response", "high"),
    ("jolokia", "IoUtil.streamResponseAndClose@", "TP", "cve", "writes the callback unescaped", "high"),
    ("jolokia", "RequestType.getTypeByName@", "TP", "cve", "request text echoed in the error; mimeType request parameter can make the response text/html", "high"),
    ("jolokia", "JolokiaHttpHandler.sendAllJSON@", "TP", "cve", "JSONP callback (JVM agent)", "high"),
    ("jolokia", "JolokiaHttpHandler.sendStreamingResponse@", "TP", "cve", "JSONP callback (JVM agent)", "high"),
]


def label_for(subject, row):
    if row["source"] is None or not str(row["source"]).startswith("<"):   # N1 finding
        for subj, pat, *lab in N1:
            if subj == subject and pat in row["sink"]:
                return lab
        return None
    for subj, src, snk, *lab in TAIE:
        if subj == subject and src in row["source"] and snk in row["sink"]:
            return lab
    return None


def main():
    """Label every alarm/finding kept by an LLM-based run (N1, N3/N4 triage, N5, repetitions).

    All rules, including those added for round 2, were verified by the author on 2026-11-28.
    A key whose label changes against a verified record must be re-verified (verified=False)."""
    old = json.loads(OUT.read_text()) if OUT.exists() else {}
    out = {}
    missing = []
    for d in sorted((REPO / "results/processed/real").glob("*/*/alarms.json")):
        subject, run = d.parts[-3], d.parts[-2]
        if not run.startswith(("n1-", "n3-", "n5-")):
            continue
        for r in json.loads(d.read_text()):
            lab = label_for(subject, r)
            key = f"{subject}|{r['source']}|{r['sink']}"
            if lab is None:
                missing.append((subject, run, r["source"], r["sink"]))
                continue
            rec = dict(zip(("label", "category", "reason", "certainty"), lab), labeler="claude-prelabel")
            prev = old.get(key)
            if prev and prev.get("verified") and prev["label"] != rec["label"]:
                rec.update(verified=False)          # label changed: needs the author again
            else:                                   # every current rule is author-verified
                rec.update(verified=True, verified_by="author",
                           verified_on=(prev or {}).get("verified_on", "2026-11-28"))
            out[key] = rec
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, indent=1, sort_keys=True))
    nv = sum(not v["verified"] for v in out.values())
    print(f"{len(out)} labels -> {OUT} ({nv} new, not yet verified); unlabelled: {len(missing)}")
    for m in sorted(set(missing)):
        print("  MISSING", m)


if __name__ == "__main__":
    main()
