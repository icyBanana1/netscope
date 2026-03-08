from __future__ import annotations

import json
from pathlib import Path

from netscope.models import ScanReport


def write_json_report(report: ScanReport, path: str) -> None:
    Path(path).write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
