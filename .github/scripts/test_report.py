"""Export only numeric test counts; omit captured output and test parameters."""

import json
import sys
from pathlib import Path
from xml.etree import ElementTree


def counts(source):
    root = ElementTree.parse(source).getroot()
    cases = list(root.iter("testcase"))
    return {
        "tests": len(cases),
        "failures": sum(case.find("failure") is not None for case in cases),
        "errors": sum(case.find("error") is not None for case in cases),
        "skipped": sum(case.find("skipped") is not None for case in cases),
    }


if __name__ == "__main__":
    output = Path(sys.argv[2])
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(counts(sys.argv[1]), indent=2) + "\n")