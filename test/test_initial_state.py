# -*- coding: utf-8 -*-
"""Regression tests for the first MIoT property report."""
from importlib.util import find_spec
import unittest
from unittest.mock import Mock

if find_spec('homeassistant') is None:
    raise unittest.SkipTest('Requires Home Assistant Core')
else:
    from custom_components.xiaomi_home.binary_sensor import BinarySensor
    from custom_components.xiaomi_home.switch import Switch


class TestInitialState(unittest.IsolatedAsyncioTestCase):
    """An online device may still be waiting for its first property report."""

    async def check_reports(self, entity_type, name, reports):
        """Deliver property reports through the normal MIoT subscription."""
        device = Mock(online=True)
        device.gen_prop_entity_id.return_value = 'xiaomi_home.test'
        spec = Mock()
        spec.name = name
        spec.value_format.side_effect = bool
        spec.eval_expr.side_effect = bool
        spec.value_precision.side_effect = bool
        entity = entity_type(miot_device=device, spec=spec)
        await entity.async_added_to_hass()
        self.addAsyncCleanup(entity.async_will_remove_from_hass)
        self.assertIsNone(entity.is_on)
        handler = device.sub_property.call_args.kwargs['handler']
        for value, expected in reports:
            handler({'value': value}, None)
            self.assertIs(entity.is_on, expected)

    async def test_contact_state(self):
        """Keep the inverted contact mapping after the first report."""
        await self.check_reports(BinarySensor, 'contact-state',
                                 [(False, True), (True, False)])

    async def test_switch_state(self):
        """An unread power switch must not report a power cut."""
        await self.check_reports(Switch, 'on', [(True, True), (False, False)])
