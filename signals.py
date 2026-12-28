"""Dashboard-only context. Neither signal modifies the detection results."""
from statistics import median


def volume_signal(timeline):
    """Compare the last observed minute to at most 30 prior active minutes."""
    if len(timeline) < 6:
        return None
    history = timeline.iloc[-31:-1].tolist()
    center = median(history)
    mad = median(abs(value - center) for value in history)
    threshold = max(20, 3 * center, center + 6 * mad)
    observed = int(timeline.iloc[-1])
    return dict(observed=observed, baseline=center, mad=mad, threshold=threshold,
                minutes=len(history), unusual=observed > threshold)


def new_alerts(section, snapshot):
    preference = section.get("notify", "Off")
    if preference == "Off":
        return 0
    allowed = ["High"] if preference == "High only" else ["High", "Medium"]
    frame = snapshot["alerts"]
    current = {snapshot["ids"][i] for i in frame.index[frame.priority.isin(allowed)]}
    unseen = current.difference(section.get("seen_alerts", ()))
    section["seen_alerts"] = current
    return len(unseen)
