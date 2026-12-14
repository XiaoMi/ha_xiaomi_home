"""Offline regression tests. Run with Home Assistant dependencies installed."""
import sys
import unittest
from importlib.util import find_spec
from pathlib import Path
from unittest.mock import AsyncMock, Mock

if find_spec('homeassistant') is None:
    raise unittest.SkipTest('Requires Home Assistant')

sys.path.insert(0, str(Path(__file__).resolve().parents[1]
                       / 'custom_components' / 'xiaomi_home'))
from miot.miot_client import (
    MIoTClient, MIoTNetwork, MIoTStorage, MipsService)


class TestCloudRecovery(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.loop = Mock()
        self.loop.time.return_value = 0
        self.client = c = MIoTClient(
            'entry', {'uid': 'user', 'cloud_server': 'cn', 'ctrl_mode': 'auto'},
            Mock(spec=MIoTNetwork), Mock(spec=MIoTStorage),
            Mock(spec=MipsService), Mock(), loop=self.loop)
        c._network.network_status = True
        c._http = AsyncMock()
        c._mips_cloud = Mock()
        c._device_list_cache['d'] = {'online': True}
        c._device_list_lan['d'] = {'online': True, 'push_available': False}
        c._device_list_cloud['d'] = {'online': True}
        c._sub_source_list['d'] = 'cloud'
        self.prop = dict(did='d', siid=3, piid=1)
        self.handler = Mock()
        c.sub_prop(**self.prop, handler=self.handler)
        c.request_refresh_prop(**self.prop)
        c._refresh_props_list.clear()
        c._refresh_props_timer = None
        c._MIoTClient__on_prop_msg(dict(self.prop, value=60), None)
        self.handler.reset_mock()
        self.loop.time.return_value = 301

    async def read(self, value):
        c = self.client
        c._MIoTClient__reconcile_cloud()
        c._http.get_props_async.return_value = [dict(self.prop, value=value)]
        await c._MIoTClient__refresh_props_handler()

    def test_reconnect_while_lan_online(self):
        c = self.client
        self.loop.time.return_value = 5
        for online in (False, True):
            c._device_list_cloud['d']['online'] = online
            c._MIoTClient__update_device_msg_sub('d')
        self.assertEqual(list(c._refresh_props_list.values()), [self.prop])
        c._mips_cloud.sub_prop.assert_called_once()

    async def test_drift_recovers_and_limits_resubscriptions(self):
        await self.read(62)
        self.handler.assert_called_once_with(dict(self.prop, value=62), None)
        self.loop.time.return_value = 602
        await self.read(61)
        self.assertEqual(self.handler.call_count, 2)
        self.client._mips_cloud.unsub_prop.assert_called_once_with(did='d')
        self.client._mips_cloud.sub_prop.assert_called_once()

    async def test_unchanged_value(self):
        await self.read(60)
        self.client._mips_cloud.unsub_prop.assert_not_called()

    async def test_push_during_http_request_wins(self):
        c = self.client
        async def push(params):
            c._MIoTClient__on_prop_msg(dict(self.prop, value=65), None)
            return [dict(self.prop, value=62)]
        c._http.get_props_async.side_effect = push
        await self.read(62)
        self.handler.assert_called_once_with(dict(self.prop, value=65), None)
        c._mips_cloud.unsub_prop.assert_not_called()

    def test_skip_recent_local_offline_and_unsubscribed(self):
        c = self.client
        self.loop.time.return_value = 10
        c._MIoTClient__reconcile_cloud()
        self.loop.time.return_value = 301
        for source in ('lan', 'gateway', None):
            c._sub_source_list['d'] = source
            c._MIoTClient__reconcile_cloud()
        c._sub_source_list['d'] = 'cloud'
        c._network.network_status = False
        c._MIoTClient__reconcile_cloud()
        c._network.network_status = True
        c.unsub_prop(**self.prop)
        c._MIoTClient__reconcile_cloud()
        self.assertFalse(c._refresh_props_list)


if __name__ == '__main__':
    unittest.main()
