"""Validate externally supplied numeric primary keys before ORM queries."""
MAX_BIGINT = (1 << 63) - 1


def positive_pk(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 19 or not value.isascii() or not value.isdecimal():
        raise ValueError('Invalid identifier')
    number = int(value)
    if not 1 <= number <= MAX_BIGINT:
        raise ValueError('Invalid identifier')
    return number
