"""Integer-rupee helpers. Amounts are integer rupees everywhere."""
import re
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from . import config

_DIGITS = re.compile(r"\d+")


def parse_rupees(raw: "str | int") -> int:
    if isinstance(raw, bool):
        raise ValueError(f"not a rupee amount: {raw!r}")
    if isinstance(raw, int):
        val = raw
    elif isinstance(raw, str):
        s = raw.strip().replace("₹", "").replace(",", "").strip()
        if not _DIGITS.fullmatch(s):
            raise ValueError(f"not a rupee amount: {raw!r}")
        val = int(s)
    else:
        raise ValueError(f"not a rupee amount: {raw!r}")
    if val < 1:
        raise ValueError(f"amount must be at least 1: {raw!r}")
    return val


def format_inr(amount: int) -> str:
    s = str(int(amount))
    if len(s) > 3:
        head, tail = s[:-3], s[-3:]
        groups = []
        while len(head) > 2:
            groups.insert(0, head[-2:])
            head = head[:-2]
        if head:
            groups.insert(0, head)
        s = ",".join(groups + [tail])
    return "₹" + s


def ist_hhmm(utc: datetime) -> str:
    if utc.tzinfo is None:
        utc = utc.replace(tzinfo=timezone.utc)
    return utc.astimezone(ZoneInfo(config.TZ_DISPLAY)).strftime("%H:%M")
