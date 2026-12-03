# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Templated detection engine (Scan Engine v2, Phase P2).

Checks are DATA (YAML templates under ``detections/``), not code: the loader
validates + compiles them, the matcher evaluates them purely over a captured
response, the transport layer performs the (mockable) network I/O, and the runner
ties it together. The P1 trigger engine fires ``red.detect`` against discovered
services; detection is fingerprint / misconfiguration / exposure only (read-only,
non-intrusive), and intrusive templates are gated by the existing offensive gate.
"""
from core.detect.schema import (  # noqa: F401
    Extractor,
    Matcher,
    Template,
    TemplateError,
)
from core.detect.loader import load_templates  # noqa: F401
from core.detect.match import Response, evaluate_matchers, select_templates  # noqa: F401
