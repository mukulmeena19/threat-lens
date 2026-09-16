from __future__ import annotations

import os
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = Path(os.getenv("THREATLENS_DATA_DIR", ROOT / "backend" / "data"))
DATABASE_TARGET = os.getenv("THREATLENS_DATABASE_URL", os.getenv("THREATLENS_DATABASE", str(DATA_DIR / "threatlens.sqlite3")))
RULES_PATH = Path(os.getenv("THREATLENS_RULES", ROOT / "backend" / "rules.json"))
ANALYZER_PATH = os.getenv(
    "THREATLENS_ANALYZER",
    str(ROOT / "build" / ("threatlens_analyzer.exe" if os.name == "nt" else "threatlens_analyzer")),
)
MAX_UPLOAD_BYTES = int(os.getenv("THREATLENS_MAX_UPLOAD_BYTES", str(250 * 1024 * 1024)))
ML_SERVICE_URL = os.getenv("THREATLENS_ML_SERVICE_URL", "http://127.0.0.1:8001")
OPENAI_MODEL = os.getenv("THREATLENS_OPENAI_MODEL", "gpt-4.1-mini")
