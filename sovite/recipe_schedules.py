"""Pure slot calculations shared by scheduler, status and admission."""
from datetime import datetime, time, timedelta, timezone
from zoneinfo import ZoneInfo


WEEKDAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _calendar_slot(schedule: dict, now: datetime, direction: int) -> datetime:
    zone = ZoneInfo(schedule["timezone"]) if "timezone" in schedule else timezone.utc
    weekdays = schedule.get("weekdays", WEEKDAYS)
    at = time.fromisoformat(schedule["at"])
    day = now.astimezone(zone).date()
    # Allow a second week for a weekly slot lost to a local clock jump.
    for _ in range(15):
        if WEEKDAYS[day.weekday()] in weekdays:
            wall = datetime.combine(day, at, tzinfo=zone)
            # fold=0 picks the earlier occurrence of an ambiguous time.
            # Nonexistent local times do not round-trip through UTC.
            instant = wall.astimezone(timezone.utc)
            in_window = instant > now if direction > 0 else instant <= now
            if in_window and instant.astimezone(zone) == wall:
                return instant
        day += timedelta(days=direction)
    raise ValueError("No matching local schedule time in two weeks")


def schedule_window(recipe: dict, now: datetime) -> tuple[str | None, str | None]:
    """Return eligible trigger ID and next nominal UTC time, independent of Jobs."""
    now = now.astimezone(timezone.utc)
    if "schedule_utc" in recipe:
        today = datetime.combine(now.date(), time.fromisoformat(recipe["schedule_utc"]), timezone.utc)
        if now < today:
            return None, today.isoformat()
        return now.date().isoformat(), (today + timedelta(days=1)).isoformat()
    schedule = recipe.get("schedule")
    if schedule is None:
        return None, None
    if "interval_minutes" in schedule:
        period = timedelta(minutes=schedule["interval_minutes"])
        latest = now - (now - EPOCH) % period
        following = latest + period
    else:
        latest = _calendar_slot(schedule, now, -1)
        following = _calendar_slot(schedule, now, 1)
    due = schedule["missed"] == "run_once" or now - latest < timedelta(minutes=1)
    return latest.strftime("%Y-%m-%dT%H:%MZ") if due else None, following.isoformat()
