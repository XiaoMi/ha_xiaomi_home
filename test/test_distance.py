# -*- coding: utf-8 -*-
"""Tests for Linptech ES1 distance ranges."""
import pytest

# pylint: disable=import-outside-toplevel


@pytest.mark.github
def test_distance_zones():
    from miot.specs.distance import format_zones, parse_zones

    assert format_zones(0) == 'none'
    assert format_zones(1) == '0-0.8'
    assert format_zones(128) == '5.3-6'
    assert format_zones(255) == '0-6'
    assert format_zones(0b01001011) == '0-1.5, 2.3-3, 4.5-5.3'
    assert parse_zones('0-0.8, 0.8-3.0') == 15
    for mask in range(256):
        assert parse_zones(format_zones(mask)) == mask


@pytest.mark.github
@pytest.mark.parametrize('value', [
    '', ' ', '0', '3-3', '6-3', '0-0.7', '0-7', '0-6,', 'none,3-6',
    '0-1.5,2-3', '0-1.5-6', '0.8.0-3', '-1-6'])
def test_invalid_distance_zones(value):
    from miot.specs.distance import parse_zones

    with pytest.raises(ValueError):
        parse_zones(value)
