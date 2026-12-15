from datetime import date

from check_release_age import is_old_enough

TODAY = date(2026, 12, 15)


def test_13_days_old_rejected() -> None:
    assert not is_old_enough("2026-12-02T00:00:00Z", TODAY)


def test_14_days_old_accepted() -> None:
    assert is_old_enough("2026-12-01T23:59:59Z", TODAY)


def test_future_date_rejected() -> None:
    assert not is_old_enough("2027-01-01T00:00:00Z", TODAY)
