"""Text that can be sent, saved and shown everywhere.

Python keeps a byte of a file name that is not UTF-8, and half an emoji in JSON, as a lone surrogate, which no request,
database or page can encode; its json also reads and writes NaN and Infinity, which a browser refuses. So what comes in
(tool output, a model's reply, the analyst's messages, saved records) is cleaned once, there.
"""

from __future__ import annotations

import math
import os
import re
from pathlib import Path
from typing import Any


def clean(v: Any) -> Any:
    """Text, or a value from JSON: an emoji that came in two halves is joined, what is left of a lone surrogate is
    written out (\\udce9), and NaN and Infinity become text."""
    if isinstance(v, str):
        joined = v.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "surrogatepass")
        return joined.encode("utf-8", "backslashreplace").decode()
    if isinstance(v, dict):
        return {clean(k): clean(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [clean(x) for x in v]
    return str(v) if isinstance(v, float) and not math.isfinite(v) else v


def real_path(shown: str) -> Path:
    """The file behind a path as clean() wrote it, so an agent can open a file by the name it was shown."""
    if "\\udc" not in shown:
        return Path(shown)
    decoded = re.sub(r"\\udc[89a-f][0-9a-f]", lambda m: chr(int(m[0][2:], 16)), shown)
    if decoded != shown and os.path.exists(shown):
        if os.path.exists(decoded):
            raise ValueError(f"ambiguous file name: two files are displayed as {shown}")
        return Path(shown)
    return Path(decoded)
