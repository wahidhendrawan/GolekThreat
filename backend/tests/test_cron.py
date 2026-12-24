"""Five-field cron parsing and next-run calculation."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta, timezone

import pytest

from golekthreat.cron import (
    MAX_CRON_LENGTH,
    CronError,
    next_after,
    next_run_at,
    normalize_timezone,
    parse_cron,
    parse_timezone,
)

NOW = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)


def next_utc(expression: str, *, after: datetime = NOW, tz: timezone = UTC) -> str:
    return next_after(parse_cron(expression), after, tz).isoformat()


@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        ("*/5 * * * *", "2026-12-24T12:05:00+00:00"),
        ("0 * * * *", "2026-12-24T13:00:00+00:00"),
        ("0 0 * * *", "2026-12-25T00:00:00+00:00"),
        ("30 6 * * *", "2026-12-25T06:30:00+00:00"),
        ("0 0 * * 1", "2026-12-28T00:00:00+00:00"),
        ("0 0 * * 7", "2026-12-27T00:00:00+00:00"),
        ("0 0 * * 0", "2026-12-27T00:00:00+00:00"),
        ("0 9 * * mon-fri", "2026-12-25T09:00:00+00:00"),
        ("0 0 1 * *", "2027-01-01T00:00:00+00:00"),
        ("0 0 29 2 *", "2028-02-29T00:00:00+00:00"),
        ("0 0 1 jan *", "2027-01-01T00:00:00+00:00"),
        ("0 0 * * tue,thu", "2026-12-29T00:00:00+00:00"),
        ("1,31 * * * *", "2026-12-24T12:01:00+00:00"),
        ("5-10/2 * * * *", "2026-12-24T12:05:00+00:00"),
        ("10-20/2 * * * *", "2026-12-24T12:10:00+00:00"),
        ("5/10 * * * *", "2026-12-24T12:05:00+00:00"),
        ("@hourly", "2026-12-24T13:00:00+00:00"),
        ("@daily", "2026-12-25T00:00:00+00:00"),
        ("@weekly", "2026-12-27T00:00:00+00:00"),
        ("@monthly", "2027-01-01T00:00:00+00:00"),
        ("@yearly", "2027-01-01T00:00:00+00:00"),
    ],
)
def test_next_occurrence(expression: str, expected: str) -> None:
    assert next_utc(expression) == expected


def test_next_occurrence_is_strictly_after_the_reference_time() -> None:
    exact = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)
    assert next_utc("0 12 * * *", after=exact) == "2026-12-25T12:00:00+00:00"
    # Seconds are ignored; the next minute is the first candidate.
    with_seconds = datetime(2026, 12, 24, 12, 5, 30, tzinfo=UTC)
    assert next_utc("* * * * *", after=with_seconds) == "2026-12-24T12:06:00+00:00"


def test_fixed_offset_timezones_are_applied() -> None:
    jakarta = timezone(timedelta(hours=7))
    # 12:00 UTC is 19:00 in +07:00; the next 09:00 local is 02:00 UTC tomorrow.
    assert next_utc("0 9 * * *", tz=jakarta) == "2026-12-25T02:00:00+00:00"
    # 01:00 UTC is 08:00 in +07:00; 09:00 local is still the same UTC day.
    early = datetime(2026, 12, 24, 1, 0, tzinfo=UTC)
    assert next_utc("0 9 * * *", after=early, tz=jakarta) == "2026-12-24T02:00:00+00:00"
    # 23:30 UTC is 18:30 in -05:00; 19:00 local is 00:00 UTC the same UTC day.
    new_york = timezone(timedelta(hours=-5))
    late = datetime(2026, 12, 24, 23, 30, tzinfo=UTC)
    assert next_utc("0 19 * * *", after=late, tz=new_york) == "2026-12-25T00:00:00+00:00"


def test_dom_dow_use_vixie_or_semantics_only_when_both_are_restricted() -> None:
    both = parse_cron("0 0 1 * 0")
    assert both.matches_day(date(2026, 12, 27)) is True  # Sunday
    assert both.matches_day(date(2027, 1, 1)) is True  # the 1st
    assert both.matches_day(date(2026, 12, 25)) is False

    # A field starting with "*" is unrestricted, so the other field alone decides.
    step_dom = parse_cron("0 0 */2 * 1")
    assert step_dom.matches_day(date(2026, 12, 20)) is False  # Sunday but even day
    assert step_dom.matches_day(date(2026, 12, 23)) is False  # odd day but Wednesday
    assert step_dom.matches_day(date(2026, 12, 21)) is True  # odd day and Monday
    assert step_dom.matches_day(date(2026, 12, 27)) is False  # odd day but Sunday
    assert step_dom.matches_day(date(2027, 1, 11)) is True  # odd day and Monday


def test_weekday_and_month_names_are_case_insensitive() -> None:
    expression = parse_cron("0 9 * * MON-FRI")
    assert expression.hours == (9,)
    assert expression.weekdays == (1, 2, 3, 4, 5)
    assert parse_cron("0 0 1 DEC *").months == (12,)


@pytest.mark.parametrize(
    "expression",
    [
        "",
        "   ",
        "* * * *",
        "* * * * * *",
        "60 * * * *",
        "* 24 * * *",
        "* * 0 * *",
        "* * 32 * *",
        "* * * 0 *",
        "* * * 13 *",
        "* * * * 8",
        "*/0 * * * *",
        "5-1 * * * *",
        "1,,2 * * * *",
        "abc * * * *",
        "? * * * *",
        "* * * * monday",
        "@sometimes",
        "@daily extra",
        "x" * (MAX_CRON_LENGTH + 1),
        "* * * * * extra",
        "1-2-3 * * * *",
        "*/x * * * *",
    ],
)
def test_invalid_expressions_are_rejected(expression: str) -> None:
    with pytest.raises(CronError):
        parse_cron(expression)


def test_non_string_expression_is_rejected() -> None:
    with pytest.raises(CronError, match="must be a string"):
        parse_cron(None)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("UTC", "UTC"),
        ("utc", "UTC"),
        ("Z", "UTC"),
        ("GMT", "UTC"),
        ("+07:00", "+07:00"),
        ("+0700", "+07:00"),
        ("+7", "+07:00"),
        ("-05:30", "-05:30"),
        ("+14:00", "+14:00"),
        ("-14:00", "-14:00"),
    ],
)
def test_timezone_normalization(value: str, expected: str) -> None:
    label, tz = parse_timezone(value)
    assert label == expected
    assert normalize_timezone(value) == expected
    assert tz is not None


@pytest.mark.parametrize(
    "value",
    ["", "   ", "Asia/Jakarta", "America/New_York", "WIB", "+15:00", "-14:30", "UTC+7", "07:00"],
)
def test_unsupported_timezones_are_rejected(value: str) -> None:
    with pytest.raises(CronError):
        parse_timezone(value)


def test_next_run_at_helper_and_naive_reference_time() -> None:
    assert next_run_at("0 9 * * *", "+07:00", NOW).isoformat() == "2026-12-25T02:00:00+00:00"
    with pytest.raises(CronError, match="timezone-aware"):
        next_run_at("0 9 * * *", "UTC", datetime(2026, 12, 24, 12, 0))


def test_a_schedule_that_can_never_match_reports_an_error() -> None:
    # 31 February never exists; the next matching month/day never arrives.
    with pytest.raises(CronError, match="no occurrence"):
        next_after(parse_cron("0 0 31 2 *"), NOW, UTC)
