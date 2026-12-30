"""First-review targets in minutes. Static builds always use the public defaults."""
import os

DEFAULT_TARGETS = {"Critical": 15, "High": 60, "Medium": 240, "Low": 1440}


def targets():
    result = {}
    for level, default in DEFAULT_TARGETS.items():
        key = "WLA_REVIEW_" + level.upper()
        value = os.getenv(key, str(default))
        if not value.isascii() or not value.isdigit() or not 1 <= len(value) <= 5 or not 1 <= int(value) <= 10080:
            raise ValueError(f"{key} must be 1 to 10080 minutes")
        result[level] = int(value)
    return result


def overdue(now, limits):
    # Bind all values. Use the same predicate for the counter and queue filter.
    parts, args = [], []
    for priority, minutes in limits.items():
        parts.append("(priority=? AND created<=?)")
        args.extend((priority, now - minutes * 60))
    return "status='Open' AND (" + " OR ".join(parts) + ")", args
