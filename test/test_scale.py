# -*- coding: utf-8 -*-
"""Tests for the S400 offline weighing event."""
import pytest

# pylint: disable=import-outside-toplevel


@pytest.mark.github
def test_s400_weighing():
    from miot.specs.scale import decode_s400

    # Synthetic examples of a primary report and its optional second report.
    readings = decode_s400(1048879754, 2)
    assert readings == {
        'weight': 65.0,
        'heart_rate': 70,
        'impedance_high': 400.1,
        'impedance_low': None,
        'profile_id': 2,
    }
    update = decode_s400(1311244288, 2)
    assert update == {'impedance_low': 500.2}
    readings.update(update)
    readings.update(decode_s400(601, 0))
    assert readings == {
        'weight': 60.1,
        'heart_rate': None,
        'impedance_high': None,
        'impedance_low': None,
        'profile_id': 0,
    }
    assert decode_s400(260750, None)['heart_rate'] is None


@pytest.mark.github
@pytest.mark.parametrize('raw', [None, True, '1', 0, -1, 1 << 32])
def test_s400_invalid_report(raw):
    from miot.specs.scale import decode_s400

    assert decode_s400(raw, 1) == {}
