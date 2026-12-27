# -*- coding: utf-8 -*-
"""Offline weighing reports from the Xiaomi Body Composition Scale S400."""


def decode_s400(
    value: object, profile: object
) -> dict[str, float | int | None]:
    """Return only the fields updated by a packed 11.e.1022 report.

    See https://github.com/AlexxIT/XiaomiGateway3/issues/1388 for samples.
    A weighing starts with weight and optional pulse and high-frequency
    impedance. A second packet can supply just the low-frequency reading.
    """
    if (not isinstance(value, int) or isinstance(value, bool)
            or not 0 <= value <= 0xFFFFFFFF):
        return {}

    # Bits 0..10 carry tenths of a kg, 11..17 the pulse offset, and
    # 18..31 tenths of an ohm. Pulse codes 0 and 127 mean no reading.
    impedance, rest = divmod(value, 1 << 18)
    pulse, weight = divmod(rest, 1 << 11)
    if not weight:
        return {'impedance_low': impedance / 10} if impedance else {}

    # Do not carry over optional measurements from a previous weighing.
    if (not isinstance(profile, int) or isinstance(profile, bool)
            or profile < 0):
        profile = None
    return {
        'weight': weight / 10,
        'heart_rate': pulse + 50 if 0 < pulse < 127 else None,
        'impedance_high': impedance / 10 if impedance else None,
        'impedance_low': None,
        'profile_id': profile,
    }
