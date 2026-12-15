"""Read access logs or structured JSON lines from a path or stream."""
from pathlib import Path

from events import frame, parse_log_line


def parse_log_file(source):
    if isinstance(source, (str, Path)):
        with open(source, "rb") as stream:
            return parse_log_file(stream)
    records, skipped = [], 0
    for line in source:
        row = parse_log_line(line)
        if row:
            records.append(row)
        else:
            skipped += 1
    return frame(records, skipped)
