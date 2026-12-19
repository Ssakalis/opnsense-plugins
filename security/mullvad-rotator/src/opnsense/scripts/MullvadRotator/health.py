"""Pure local calendar and watchdog decisions. All times are Unix seconds."""
from datetime import date, datetime, timedelta
from zoneinfo import ZoneInfo


TARGETS = {
    "cloudflare": {4: "1.1.1.1", 6: "2606:4700:4700::1111"},
    "quad9": {4: "9.9.9.9", 6: "2620:fe::fe"},
    "google": {4: "8.8.8.8", 6: "2001:4860:4860::8888"},
}
DEFAULTS = {
    "watchdog": False, "interval": 5, "threshold": 3, "grace": 120,
    "cooldown": 15, "limit": 3, "retries": 1, "targets": ["cloudflare", "quad9"],
}
RANGES = {
    "interval": (1, 60), "threshold": (1, 10), "grace": (30, 3600),
    "cooldown": (1, 120), "limit": (1, 6), "retries": (0, 2),
}


def validate(profile):
    p = {**DEFAULTS, **profile}
    errors = {}
    if type(p["watchdog"]) is not bool:
        errors["watchdog"] = "boolean"
    for key, (low, high) in RANGES.items():
        if type(p[key]) is not int or not low <= p[key] <= high:
            errors[key] = "range"
    targets = p["targets"]
    if (type(targets) is not list or not 2 <= len(targets) <= len(TARGETS)
            or not all(isinstance(t, str) and t in TARGETS for t in targets)
            or len(set(targets)) != len(targets)):
        errors["targets"] = "invalid_targets"
    return errors


def day(now, tzname):
    return datetime.fromtimestamp(now, ZoneInfo(tzname)).date().isoformat()


def valid_days(days):
    return (type(days) is list and 1 <= len(days) <= 7
            and all(type(d) is int and 1 <= d <= 7 for d in days))


def same_weekly_slot(profile, other):
    """Compare local time and weekday membership without changing either snapshot."""
    if not isinstance(other, dict) or not profile.get("at") or profile["at"] != other.get("at"):
        return False
    days, saved = profile.get("days"), other.get("days")
    return valid_days(days) and valid_days(saved) and set(days) == set(saved)


def valid_slot_date(value):
    """Only stored YYYY-MM-DD values can be compared in calendar order."""
    try:
        return date.fromisoformat(value).isoformat() == value
    except (TypeError, ValueError):
        return False


def _slot(profile, date, zone):
    # In a repeated hour use the first occurrence. In a skipped hour run at the
    # first existing minute. Never replay a queue of missed dates after restart.
    hour, minute = map(int, profile.get("at", "04:00").split(":"))
    wall = datetime(date.year, date.month, date.day, hour, minute)
    while wall.date() == date:
        epoch = int(wall.replace(tzinfo=zone, fold=0).timestamp())
        if datetime.fromtimestamp(epoch, zone).replace(tzinfo=None) == wall:
            return epoch
        wall += timedelta(minutes=1)
    return None


def due(profile, last_day, now, tzname):
    date = datetime.fromtimestamp(now, ZoneInfo(tzname)).date()
    if (not profile.get("schedule", True) or date.isoformat() <= (last_day or "")
            or date.isoweekday() not in profile.get("days", range(1, 8))):
        return False
    slot = _slot(profile, date, ZoneInfo(tzname))
    return slot is not None and slot <= now


def next_run(profile, last_day, now, tzname):
    if not profile.get("schedule", True):
        return None
    zone = ZoneInfo(tzname)
    date = datetime.fromtimestamp(now, zone).date()
    if last_day and last_day >= date.isoformat():
        date = datetime.fromisoformat(last_day).date() + timedelta(days=1)
    for offset in range(8):
        candidate = date + timedelta(days=offset)
        if candidate.isoweekday() in profile.get("days", range(1, 8)):
            slot = _slot(profile, candidate, zone)
            if slot is not None:
                return max(int(now), slot)
    return None


def retry_time(count, now, zone):
    """Two automatic retries after the first failure, never on a later date."""
    if count not in (1, 2):
        return None
    retry = now + (300 if count == 1 else 900)
    return retry if day(now, zone) == day(retry, zone) else None


def schedule(profile, last_day, retry, now, zone):
    """One local slot per profile. A failed preflight is not a reservation."""
    if not due(profile, last_day, now, zone):
        return {}
    if retry.get('day') == day(now, zone) and same_weekly_slot(profile, retry):
        when = retry.get('retry_at')
        if not when or when > now:
            return dict(schedule_status='retry' if when else 'stopped',
                        retry_at=when, schedule_error=retry['error'])
    return dict(schedule_status='ready')


def repair_window(state, now):
    # Future timestamps are retained on clock corrections (fail closed).
    return [t for t in state.get("repairs", []) if now - t < 3600]


def check_times(now, interval):
    """Only a watchdog cycle starts a new interval. Manual probes do not."""
    return dict(checked_at=int(now), next_check=int(now) + interval * 60)


def decide(profile, state, result, now):
    """Update once per completed cycle, never for individual packet retries."""
    p = {**DEFAULTS, **profile}
    repairs = repair_window(state, now)
    status = result["status"]
    output = dict(state, status=status, reason=result["reason"], repair=False,
                  failures=0, repairs=repairs, **check_times(now, p["interval"]))
    if not p["watchdog"]:
        output.update(status="paused", reason="disabled")
    elif status == "healthy":
        output.update(streak=0)
    elif status == "failed":
        if now < state.get("changed", -p["grace"]) + p["grace"]:
            output.update(status="cooldown", reason="grace")
        elif len(repairs) >= p["limit"]:
            output.update(status="manual", reason="repair_limit")
        elif now < state.get("resume", 0):
            output.update(status="cooldown", reason="repair_cooldown")
        else:
            output["failures"] = min(state.get("failures", 0) + 1, p["threshold"])
            if output["failures"] >= p["threshold"]:
                output.update(repair=True, status="repairing")
    return output


def attempted(profile, state, now):
    """Persist before initiating a confirmed repair, including failed attempts."""
    streak = min(7, state.get("streak", 0) + 1)
    seconds = min(86400, profile.get("cooldown", 15) * 60 * (2 ** (streak - 1)))
    return dict(state, repair=False, status="repairing", repairs=repair_window(state, now) + [now],
                resume=now + seconds, failures=0, streak=streak)
