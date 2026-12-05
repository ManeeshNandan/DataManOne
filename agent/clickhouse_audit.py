"""Normalize UInt64 result-row counts without guessing or overflow."""
import re


def result_rows(value):
    if value is None:
        return None
    # ClickHouse JSONEachRow quotes UInt64 by default.
    if isinstance(value, str) and re.fullmatch(r'[0-9]{1,20}', value):
        value = int(value)
    if type(value) is not int or not 0 <= value < 2**63:
        raise ValueError('Invalid ClickHouse result row count')
    return value
