# -*- coding: utf-8 -*-
"""Device availability and cloud subscriptions in MIoTClient."""
import asyncio
import sys
from unittest.mock import AsyncMock, Mock, call

import pytest
import pytest_asyncio

# pylint: disable=import-outside-toplevel, protected-access


@pytest_asyncio.fixture(name='cloud_client')
async def make_cloud_client(monkeypatch, test_uid, test_cloud_server, did):
    # The standalone MIoT tests do not install Home Assistant.
    monkeypatch.setitem(sys.modules, 'homeassistant.core', Mock())
    monkeypatch.setitem(sys.modules, 'homeassistant.components', Mock())
    from miot import miot_client as miot

    storage = Mock(spec=miot.MIoTStorage)
    storage.load_async.return_value = {did: {'did': did, 'online': True}}
    storage.save_async.return_value = True
    client = miot.MIoTClient(
        entry_id='test',
        entry_data={
            'uid': test_uid, 'cloud_server': test_cloud_server,
            'ctrl_mode': 'cloud', 'display_devices_changed_notify': []},
        network=Mock(spec=miot.MIoTNetwork), storage=storage,
        mips_service=Mock(spec=miot.MipsService),
        miot_lan=Mock(spec=miot.MIoTLan))
    client._mips_cloud = Mock(spec=miot.MipsCloudClient)
    client._http = Mock(spec=miot.MIoTHttpClient)
    client._persistence_notify = Mock()
    await client._MIoTClient__load_cache_device_async()
    return client


@pytest.mark.github
@pytest.mark.asyncio
@pytest.mark.parametrize('did, message', [
    ('blt.1', {'piid': 1, 'value': 23}),
    ('blt.1', {'eiid': 1, 'arguments': [], 'from': 'cloud'}),
])
async def test_offline_ble_recovers_on_push(cloud_client, did, message):
    from miot.miot_mips import MIoTDeviceState

    client = cloud_client
    cloud = client._mips_cloud
    on_state = Mock()
    client.sub_device_state(did, on_state)
    # Both the startup cache and the first cloud response say offline.
    await client._MIoTClient__update_devices_from_cloud_async(
        {did: {'did': did, 'online': False}})
    assert client.device_list[did]['online'] is False
    on_state.assert_not_called()

    on_message = Mock()
    if 'piid' in message:
        client.sub_prop(did, on_message)
        subscription = cloud.sub_prop
    else:
        client.sub_event(did, on_message)
        subscription = cloud.sub_event
    subscription.assert_called_once()
    args = subscription.call_args.kwargs
    assert args['did'] == did
    params = {'did': did, 'siid': 2, **message}
    args['handler'](params, args.get('handler_ctx'))
    assert client.device_list[did]['online'] is True
    on_state.assert_called_once_with(did, MIoTDeviceState.ONLINE, None)
    on_message.assert_called_once_with(params, None)


@pytest.mark.github
@pytest.mark.asyncio
@pytest.mark.parametrize('did, online, subscribed', [
    ('blt.1', False, True),
    ('proxy.1', True, True),
    ('123456', False, False),
])
async def test_cloud_offline_report(cloud_client, did, online, subscribed):
    from miot.miot_mips import MIoTDeviceState

    client = cloud_client
    cloud = client._mips_cloud
    await client._MIoTClient__update_devices_from_cloud_async(
        {did: {'did': did, 'online': True}})
    assert client.device_list[did]['online'] is True
    cloud.sub_prop.assert_called_once()
    cloud.sub_event.assert_called_once()
    on_state = Mock()
    client.sub_device_state(did, on_state)
    await client._MIoTClient__update_devices_from_cloud_async(
        {did: {'did': did, 'online': False}})
    assert client.device_list[did]['online'] is online
    if subscribed:
        cloud.unsub_prop.assert_not_called()
        cloud.unsub_event.assert_not_called()
    else:
        cloud.unsub_prop.assert_called_once_with(did=did)
        cloud.unsub_event.assert_called_once_with(did=did)

    # A cached property read is not evidence that the device is back.
    client._MIoTClient__on_prop_msg(
        {'did': did, 'siid': 2, 'piid': 1, 'value': 23}, None)
    assert client.device_list[did]['online'] is online
    if online:
        on_state.assert_not_called()
    else:
        on_state.assert_called_once_with(did, MIoTDeviceState.OFFLINE, None)


@pytest.mark.github
@pytest.mark.asyncio
@pytest.mark.parametrize('did', ['blt.1'])
async def test_ble_refresh_and_local_recovery(cloud_client, did):
    from miot.miot_client import CtrlMode

    client = cloud_client
    client._main_loop = Mock()
    client._main_loop.time.return_value = 0
    client._ctrl_mode = CtrlMode.AUTO
    gateway = client._mips_local['hub'] = Mock()
    client._device_list_gateway[did].update(
        group_id='hub', online=True, push_available=True)
    await client._MIoTClient__update_devices_from_cloud_async(
        {did: {'did': did, 'online': True}})
    push = gateway.sub_prop.call_args.kwargs['handler']
    read = client._http.get_devices_with_dids_async
    read.return_value = {did: {'online': False}}
    await client._MIoTClient__refresh_ble_status_async()
    read.assert_awaited_once_with(dids=[did])
    assert client.device_list[did]['online'] is False
    gateway.unsub_prop.assert_not_called()

    # A local push arriving during a refresh wins over the older snapshot.
    async def stale_snapshot(dids):
        client._main_loop.time.return_value = 1
        push({'did': dids[0], 'siid': 2, 'piid': 1, 'value': 23}, None)
        return {did: {'online': False}}

    read.side_effect = stale_snapshot
    await client._MIoTClient__refresh_ble_status_async()
    assert client.device_list[did]['online'] is True
    # The first 30-minute poll and the last second of the hour are protected.
    read.side_effect = None
    pushed_at = client._main_loop.time.return_value
    for elapsed in (30 * 60, 60 * 60 - 1):
        client._main_loop.time.return_value = pushed_at + elapsed
        await client._MIoTClient__refresh_ble_status_async()
        assert client.device_list[did]['online'] is True
    # At one hour a cached gateway status cannot override explicit offline.
    client._main_loop.time.return_value = pushed_at + 60 * 60
    read.side_effect = [None, {}, {did: {}}, {did: {'online': False}},
                        {did: {'online': True}}]
    for expected in (True, True, True, False, True):
        await client._MIoTClient__refresh_ble_status_async()
        assert client.device_list[did]['online'] is expected


@pytest.mark.github
@pytest.mark.asyncio
@pytest.mark.parametrize('did', ['blt.1'])
async def test_ble_push_renews_grace_period(cloud_client, did):
    from miot.miot_mips import MIoTDeviceState

    client = cloud_client
    client._main_loop = Mock()
    client._main_loop.time.return_value = 0
    update = client._MIoTClient__update_devices_from_cloud_async
    await update({did: {'did': did, 'online': True}})
    on_state = Mock()
    client.sub_device_state(did, on_state)
    prop = {'did': did, 'siid': 2, 'piid': 1, 'value': 23}
    client._mips_cloud.sub_prop.call_args.kwargs['handler'](prop, None)
    client._main_loop.time.return_value = 600
    await update({did: {'online': False}}, refresh_started=600)
    assert client.device_list[did]['online'] is True

    # An event while already online starts a new window for this device.
    client._mips_cloud.sub_event.call_args.kwargs['handler'](
        {'did': did, 'siid': 2, 'eiid': 1, 'arguments': []}, None)
    expires_at = client._main_loop.time.return_value + 60 * 60
    client._main_loop.time.return_value = expires_at
    # The response crosses the boundary. Use the request start time.
    await update({did: {'online': False}}, refresh_started=expires_at - 1)
    assert client.device_list[did]['online'] is True
    on_state.assert_not_called()
    # A property read does not restart the window.
    client._MIoTClient__on_prop_msg(prop, None)
    await update({did: {'online': False}}, refresh_started=expires_at)
    assert client.device_list[did]['online'] is False
    on_state.assert_called_once_with(did, MIoTDeviceState.OFFLINE, None)


@pytest.mark.github
@pytest.mark.asyncio
@pytest.mark.parametrize('did', ['blt.1'])
async def test_ble_refresh_after_failure(cloud_client, did, monkeypatch):
    from miot import miot_client as miot

    client = cloud_client
    await client._MIoTClient__update_devices_from_cloud_async(
        {did: {'did': did, 'online': True}})
    read = client._http.get_devices_with_dids_async
    read.side_effect = [TimeoutError(), {did: {'online': True}}]
    on_state = Mock()
    client.sub_device_state(did, on_state)
    sleep = AsyncMock(side_effect=[None, None, asyncio.CancelledError()])
    monkeypatch.setattr(miot, 'asyncio', Mock(sleep=sleep))
    with pytest.raises(asyncio.CancelledError):
        await client._MIoTClient__refresh_ble_states_async()
    assert sleep.await_args_list == [call(1800)] * 3
    assert read.await_count == 2
    assert client.device_list[did]['online'] is True
    on_state.assert_not_called()


@pytest.mark.github
@pytest.mark.asyncio
@pytest.mark.parametrize('did', ['blt.1', '123456'])
async def test_ble_refresh_lifecycle(cloud_client, did):
    client = cloud_client
    client._MIoTClient__request_refresh_cloud_devices = Mock()
    on_connect = client._MIoTClient__on_mips_cloud_state_changed
    await client._MIoTClient__update_devices_from_cloud_async(
        {did: {'did': did, 'online': False}})
    client._mips_cloud.reset_mock()
    await on_connect('cloud', True)
    task = client._ble_refresh_task
    assert (task is not None) == did.startswith('blt.')
    if task:
        client._mips_cloud.sub_prop.assert_called_once()
        client._mips_cloud.sub_event.assert_called_once()
    await on_connect('cloud', False)
    await asyncio.sleep(0)
    assert client._ble_refresh_task is None
    if task:
        assert task.cancelled()


@pytest.mark.github
@pytest.mark.asyncio
@pytest.mark.parametrize('did', ['blt.1'])
async def test_ble_missing_cloud_status(cloud_client, did):
    from miot.miot_cloud import MIoTHttpClient

    http = cloud_client._http
    device = {'did': did, 'name': 'test', 'spec_type': 'test', 'model': 'a.b.c'}
    http._MIoTHttpClient__mihome_api_post_async = AsyncMock(
        return_value={'result': {'list': [device]}})
    get_page = MIoTHttpClient._MIoTHttpClient__get_device_list_page_async
    devices = await get_page(http, [did])
    assert 'online' not in devices[did]
    # The initial cache can lack the field too. Keep listening for reports.
    cloud_client._device_list_cloud[did].pop('online')
    await cloud_client._MIoTClient__update_devices_from_cloud_async(devices)
    cloud_client._mips_cloud.sub_prop.assert_called_once()
    assert did not in cloud_client._ble_offline
    device['isOnline'] = False
    assert (await get_page(http, [did]))[did]['online'] is False
