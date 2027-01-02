"""Makes the tool's modules importable from the tests."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import check  # noqa: E402,F401
import recording  # noqa: E402,F401
