"""Lossless UTC timestamps for indexer window bounds and comparisons."""

import re
from datetime import datetime, timezone


def preserve_utc_nanos(value: str) -> str:
    match = re.fullmatch(
        r"([0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2})"
        r"(?:[.,]([0-9]{1,9}))?(Z|[+-](?:[01][0-9]|2[0-3]):?[0-5][0-9])",
        value.strip(),
    )
    if not match:
        raise ValueError("Expected an offset-aware ISO timestamp with up to nine fractional digits")
    seconds, fraction, offset = match.groups()
    try:
        utc = datetime.fromisoformat(seconds + offset).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise ValueError("Invalid UTC timestamp") from None
    return f"{utc.isoformat(timespec='seconds')[:-6]}.{(fraction or '').ljust(9, '0')}Z"
