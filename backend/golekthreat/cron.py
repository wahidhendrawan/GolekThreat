"""Five-field cron expressions evaluated in UTC or a fixed offset.

Schedules are evaluated in Python without an extra dependency or a system tz
database: the API image is a slim image that does not ship ``tzdata``, so
schedules accept ``UTC`` or a fixed offset such as ``+07:00`` instead of IANA
zone names. That keeps a schedule's meaning identical on every host.

Supported syntax per field::

    *          every value
    5          one value
    1,15,30    list
    1-5        inclusive range
    */10       step over the whole range
    1-5/2      step inside a range
    jan-dec    month names (also sun-sat for weekdays)

Weekday ``7`` is Sunday. When both day-of-month and day-of-week are restricted
(neither is ``*``), a day matches when either side matches, like Vixie cron.
The aliases ``@hourly``, ``@daily``, ``@weekly``, ``@monthly`` and ``@yearly``
are accepted too.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta, timezone, tzinfo

MAX_CRON_LENGTH = 120
# Enough to find 29 February even when the next leap year is a few years away.
SEARCH_DAYS = 366 * 8

MONTH_NAMES = {
    "jan": 1,
    "feb": 2,
    "mar": 3,
    "apr": 4,
    "may": 5,
    "jun": 6,
    "jul": 7,
    "aug": 8,
    "sep": 9,
    "oct": 10,
    "nov": 11,
    "dec": 12,
}
WEEKDAY_NAMES = {
    "sun": 0,
    "mon": 1,
    "tue": 2,
    "wed": 3,
    "thu": 4,
    "fri": 5,
    "sat": 6,
}
ALIASES = {
    "@hourly": "0 * * * *",
    "@daily": "0 0 * * *",
    "@midnight": "0 0 * * *",
    "@weekly": "0 0 * * 0",
    "@monthly": "0 0 1 * *",
    "@yearly": "0 0 1 1 *",
    "@annually": "0 0 1 1 *",
}
_OFFSET_RE = re.compile(r"^([+-])(\d{1,2})(?::?(\d{2}))?$")


class CronError(ValueError):
    """Raised when a cron expression or schedule timezone cannot be parsed."""


@dataclass(frozen=True)
class CronExpression:
    minutes: tuple[int, ...]
    hours: tuple[int, ...]
    days: tuple[int, ...]
    months: tuple[int, ...]
    weekdays: tuple[int, ...]
    dom_restricted: bool
    dow_restricted: bool

    def matches_day(self, day: date) -> bool:
        if day.month not in self.months:
            return False
        day_of_month = day.day in self.days
        # Python counts Monday as 0; cron counts Sunday as 0.
        day_of_week = (day.weekday() + 1) % 7 in self.weekdays
        if self.dom_restricted and self.dow_restricted:
            return day_of_month or day_of_week
        return day_of_month and day_of_week


def _value(
    token: str,
    *,
    minimum: int,
    maximum: int,
    names: dict[str, int] | None,
    field: str,
) -> int:
    text = token.strip().lower()
    if names and text in names:
        return names[text]
    if not text.isdigit():
        raise CronError(f"Invalid {field} value {token!r}")
    number = int(text)
    if number < minimum or number > maximum:
        raise CronError(f"{field} value {token!r} must be between {minimum} and {maximum}")
    return number


def _parse_field(
    text: str,
    *,
    minimum: int,
    maximum: int,
    names: dict[str, int] | None = None,
    field: str,
    sunday_as_seven: bool = False,
) -> tuple[tuple[int, ...], bool]:
    raw = text.strip()
    if not raw:
        raise CronError(f"The {field} field is empty")
    # Vixie cron treats a field starting with "*" (including "*/2") as unrestricted
    # for the day-of-month/day-of-week OR rule.
    wildcard = raw.startswith("*")
    values: set[int] = set()

    for part in raw.split(","):
        part = part.strip()
        if not part:
            raise CronError(f"Empty item in the {field} field")
        base, separator, step_text = part.partition("/")
        step = 1
        if separator:
            if not step_text.isdigit() or int(step_text) < 1:
                raise CronError(f"Invalid step {step_text!r} in the {field} field")
            step = int(step_text)

        if base == "*":
            start, end = minimum, maximum
        elif "-" in base:
            start_text, _, end_text = base.partition("-")
            start = _value(start_text, minimum=minimum, maximum=maximum, names=names, field=field)
            end = _value(end_text, minimum=minimum, maximum=maximum, names=names, field=field)
            if start > end:
                raise CronError(f"Invalid range {part!r} in the {field} field")
            if separator and not (step > 1 or base == "*"):
                # "5-10/1" is harmless; step 1 just means the whole range.
                pass
        else:
            start = _value(base, minimum=minimum, maximum=maximum, names=names, field=field)
            end = maximum if separator else start

        for number in range(start, end + 1, step):
            if sunday_as_seven and number == 7:
                values.add(0)
            else:
                values.add(number)

    if not values:
        raise CronError(f"The {field} field selects no values")
    return tuple(sorted(values)), wildcard


def parse_cron(expression: str) -> CronExpression:
    """Parse a five-field cron expression (or one of the supported aliases)."""
    if not isinstance(expression, str):
        raise CronError("The cron expression must be a string")
    text = expression.strip()
    if not text:
        raise CronError("The cron expression is empty")
    if len(text) > MAX_CRON_LENGTH:
        raise CronError(f"The cron expression is longer than {MAX_CRON_LENGTH} characters")
    if text.startswith("@"):
        alias = ALIASES.get(text.lower())
        if alias is None:
            raise CronError(f"Unsupported cron alias {text!r}")
        text = alias

    fields = text.split()
    if len(fields) != 5:
        raise CronError(
            "A cron expression needs five fields: minute hour day-of-month month day-of-week"
        )
    minutes, _ = _parse_field(fields[0], minimum=0, maximum=59, field="minute")
    hours, _ = _parse_field(fields[1], minimum=0, maximum=23, field="hour")
    days, dom_wildcard = _parse_field(fields[2], minimum=1, maximum=31, field="day-of-month")
    months, _ = _parse_field(fields[3], minimum=1, maximum=12, names=MONTH_NAMES, field="month")
    weekdays, dow_wildcard = _parse_field(
        fields[4],
        minimum=0,
        maximum=7,
        names=WEEKDAY_NAMES,
        field="day-of-week",
        sunday_as_seven=True,
    )
    return CronExpression(
        minutes=minutes,
        hours=hours,
        days=days,
        months=months,
        weekdays=weekdays,
        dom_restricted=not dom_wildcard,
        dow_restricted=not dow_wildcard,
    )


def parse_timezone(value: str) -> tuple[str, tzinfo]:
    """Return a normalized label and fixed-offset tzinfo for UTC or ``±HH:MM``."""
    if not isinstance(value, str) or not value.strip():
        raise CronError("The schedule timezone is empty")
    text = value.strip()
    if text.upper() in {"UTC", "Z", "GMT"}:
        return "UTC", UTC
    match = _OFFSET_RE.fullmatch(text)
    if match is None:
        raise CronError(
            "Timezone must be UTC or a fixed offset such as +07:00; "
            "IANA zone names are not supported"
        )
    sign = 1 if match.group(1) == "+" else -1
    hours = int(match.group(2))
    minutes = int(match.group(3) or 0)
    if hours > 14 or minutes > 59 or (hours == 14 and minutes > 0):
        raise CronError("Timezone offset must be between -14:00 and +14:00")
    label = f"{match.group(1)}{hours:02d}:{minutes:02d}"
    return label, timezone(sign * timedelta(hours=hours, minutes=minutes))


def normalize_timezone(value: str) -> str:
    """Validate and normalize a schedule timezone label."""
    return parse_timezone(value)[0]


def next_after(expression: CronExpression, after: datetime, tz: tzinfo) -> datetime:
    """Return the first occurrence strictly after ``after``, as an aware UTC datetime."""
    if after.tzinfo is None:
        raise CronError("The reference time must be timezone-aware")
    start = after.astimezone(tz).replace(second=0, microsecond=0) + timedelta(minutes=1)
    day = start.date()
    limit = day + timedelta(days=SEARCH_DAYS)

    while day <= limit:
        if expression.matches_day(day):
            for hour in expression.hours:
                for minute in expression.minutes:
                    candidate = datetime(
                        day.year,
                        day.month,
                        day.day,
                        hour,
                        minute,
                        tzinfo=tz,
                    )
                    if candidate.astimezone(UTC) > after:
                        return candidate.astimezone(UTC)
        day += timedelta(days=1)

    raise CronError("The cron expression has no occurrence in the next eight years")


def next_run_at(cron: str, timezone_name: str, after: datetime) -> datetime:
    """Compute the next run for a stored schedule, in UTC."""
    expression = parse_cron(cron)
    _, tz = parse_timezone(timezone_name)
    return next_after(expression, after, tz)
