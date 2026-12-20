# -*- coding: utf-8 -*-
"""Cloud property refresh tests for MIoTClient."""
import sys
from collections import Counter
from unittest.mock import AsyncMock, Mock, patch

import pytest

# pylint: disable=protected-access


@pytest.fixture(name='client')
def miot_client():
    # The test runner does not install Home Assistant or its HTTP client.
    with patch.dict(sys.modules, {
        'aiohttp': Mock(),
        'homeassistant.core': Mock(),
        'homeassistant.components': Mock(),
    }):
        # pylint: disable=import-outside-toplevel
        from miot.miot_client import MIoTClient

    instance = MIoTClient.__new__(MIoTClient)
    instance._network = Mock(network_status=True)
    instance._http = Mock(get_props_async=AsyncMock())
    instance._device_list_cache = {
        'a': {'model': 'chuangmi.camera.81ac1'},
        'b': {'model': 'chuangmi.camera.81ac1'},
        'other': {'model': 'other.model'},
    }
    instance._refresh_props_list = {}
    instance._refresh_props_timer = Mock()
    instance._MIoTClient__on_prop_msg = Mock()
    return instance


@pytest.mark.github
@pytest.mark.asyncio
async def test_camera_batches(client):
    for did in ('a', 'b', 'other'):
        for piid in range(1, 18):
            client.request_refresh_prop(did, 2, piid)

    def respond(params):
        return [dict(prop, value=False) for prop in params]

    fetch = client._http.get_props_async
    fetch.side_effect = respond
    for _ in range(3):
        assert await client._MIoTClient__refresh_props_from_cloud()
        if not client._refresh_props_list:
            break

    assert [Counter(p['did'] for p in call.kwargs['params'])
            for call in fetch.call_args_list] == [
        {'a': 8, 'b': 8, 'other': 17}, {'a': 8, 'b': 8}, {'a': 1, 'b': 1}]
    assert not client._refresh_props_list
    assert client._MIoTClient__on_prop_msg.call_count == 51


@pytest.mark.github
@pytest.mark.asyncio
async def test_partial_camera_response(client):
    for piid in range(1, 5):
        client.request_refresh_prop('a', 2, piid)
    client.request_refresh_prop('other', 2, 1)
    first, second, third, fourth, other = client._refresh_props_list.values()
    fetch = client._http.get_props_async
    fetch.side_effect = [
        [dict(first, value=0), dict(second, code=-704220043, value=False),
         dict(third, value=None), dict(other, code=-1)],
        [dict(second, value=False), dict(third, code=-704220043)],
    ]
    assert await client._MIoTClient__refresh_props_from_cloud()
    assert fetch.await_count == 2
    assert fetch.call_args.kwargs['params'] == [second, third, fourth]
    assert not client._refresh_props_list
    calls = client._MIoTClient__on_prop_msg.call_args_list
    assert [call.kwargs['params'] for call in calls] == [
        dict(first, value=0), dict(second, value=False)]


@pytest.mark.github
@pytest.mark.asyncio
async def test_empty_camera_response(client):
    for piid in range(1, 10):
        client.request_refresh_prop('a', 2, piid)
    queued = client._refresh_props_list.copy()
    client._http.get_props_async.return_value = []
    assert not await client._MIoTClient__refresh_props_from_cloud()
    assert client._refresh_props_list == queued
    client._MIoTClient__on_prop_msg.assert_not_called()
