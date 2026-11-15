"""CWE-Bench-Java subjects used in the study (built with scripts/build_real.py).

Analysis classpath = app classes + API jars only. Implementation jars (e.g. Jetty)
are left out on purpose, as for OWASP: they blow up the pointer analysis, and
references into them become phantom.
"""
import pathlib

REPO = pathlib.Path(__file__).resolve().parent.parent
REAL = REPO / "subjects/real"

SUBJECTS = {
    "spark": {
        "slug": "perwendel__spark_CVE-2016-9177_2.5.1",
        "category": "pathtraver",
        "modules": ["."],
        "api_jars": ["javax.servlet-api-3.1.0.jar"],
        "harness": REAL / "harness/spark/SparkHarness.java",
        "main": "SparkHarness",
        "app_prefixes": ["spark."],
    },
    "spark27": {
        "slug": "perwendel__spark_CVE-2018-9159_2.7.1",
        "category": "pathtraver",
        "modules": ["."],
        "api_jars": ["javax.servlet-api-3.1.0.jar"],
        "harness": REAL / "harness/spark/SparkHarness.java",   # same entry wiring as 2.5.1
        "main": "SparkHarness",
        "app_prefixes": ["spark."],
    },
    "jolokia": {
        "slug": "rhuss__jolokia_CVE-2018-1000129_1.4.0",
        "category": "xss",
        "modules": ["agent/core", "agent/jvm"],
        "api_jars": ["servlet-api-2.4.jar", "json-simple-1.1.1.jar"],
        "harness": REAL / "harness/jolokia/JolokiaHarness.java",
        "main": "JolokiaHarness",
        "app_prefixes": ["org.jolokia."],
    },
}


def build_dir(subj, module):
    return REAL / subj["slug"] / "_build" / module.replace("/", "_")


def class_dirs(subj):
    return [build_dir(subj, m) / "classes" for m in subj["modules"]]


def api_jars(subj):
    out = []
    for name in subj["api_jars"]:
        for m in subj["modules"]:
            p = build_dir(subj, m) / "deps" / name
            if p.exists():
                out.append(p)
                break
        else:
            raise FileNotFoundError(name)
    return out


def source_roots(subj):
    return [REAL / subj["slug"] / m / "src/main/java" for m in subj["modules"]]
