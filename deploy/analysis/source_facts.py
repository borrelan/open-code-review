# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 alibaba/open-code-review Contributors

"""Run trusted parsers against inert exported sources and emit one SARIF run."""

import json
import sys
from pathlib import Path
from urllib.parse import quote

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE / "parsers")]

from go_java_facts import leads as go_java
from python_dart_facts import leads as python_dart
from rust_facts import leads as rust
from web_facts import leads as web

ANALYZERS = {"rust": rust, "python": python_dart, "dart": python_dart,
             "java": go_java, "go": go_java, "web": web}


def location(path, line):
    return {"physicalLocation": {"artifactLocation": {"uri": quote(path.as_posix())},
                                 "region": {"startLine": line}}}


if __name__ == "__main__":
    language, category = sys.argv[1:]
    if category not in ("architecture", "unused"):
        raise SystemExit(2)
    results = []
    for rule, text, places in ANALYZERS[language](Path("/workspace"), language, category):
        results.append({"ruleId": rule, "message": {"text": text}, "level": "warning",
                        "locations": [location(*places[0])],
                        "relatedLocations": [location(*p) for p in places[1:]]})
    json.dump({"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": f"ocr-{language}-facts", "version": "1.0.0"}},
        "invocations": [{"executionSuccessful": True}], "results": results}]}, sys.stdout)
