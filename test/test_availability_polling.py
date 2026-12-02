# -*- coding: utf-8 -*-
"""Availability polling tests without cloud access or physical devices."""
import asyncio
import importlib
import sys
import types
from unittest.mock import AsyncMock, Mock

import pytest

# pylint: disable=protected-access, redefined-outer-name

pytestmark = [pytest.mark.github, pytest.mark.asyncio]


@pytest.fixture
def client_module(monkeypatch, load_py_file):
    """Import the production client with optional HA imports stubbed."""
    del load_py_file
    core = types.ModuleType('homeassistant.core')
    core.HomeAssistant = object
    components = types.ModuleType('homeassistant.components')
    components.zeroconf = Mock()
    monkeypatch.setitem(
        sys.modules, 'homeassistant', types.ModuleType('homeassistant'))
    monkeypatch.setitem(sys.modules, 'homeassistant.core', core)
    monkeypatch.setitem(sys.modules, 'homeassistant.components', components)
    module = importlib.import_module('miot.miot_client')
    yield module
    sys.modules.pop('miot.miot_client', None)


@pytest.fixture
def client(client_module):
    """Create a client using mock transports and real state reconciliation."""
    instance = object.__new__(client_module.MIoTClient)
    instance._entry_data = {
        'device_availability_polling': True,
        'device_availability_poll_interval': 120}
    instance._network = Mock(network_status=True)
    instance._main_loop = Mock()
    instance._main_loop.create_task.side_effect = asyncio.create_task
    instance._refresh_cloud_devices_lock = asyncio.Lock()
    instance._refresh_cloud_devices_task = None
    instance._refresh_cloud_devices_stopped = False
    instance._refresh_cloud_devices_timer = None
    instance._ctrl_mode = client_module.CtrlMode.CLOUD
    instance._i18n = Mock()
    instance._MIoTClient__show_client_error_notify = Mock()
    instance._MIoTClient__request_show_devices_changed_notify = Mock()
    instance._http = Mock(get_devices_with_dids_async=AsyncMock())
    instance._cloud_state_revision = 0
    instance._device_list_cache = {'device': {'online': False}}
    instance._device_list_cloud = {'device': {'online': False}}
    instance._device_list_gateway = {}
    instance._device_list_lan = {}
    instance._storage = Mock(save_async=AsyncMock(return_value=True))
    instance._uid = 'test'
    instance._cloud_server = 'cn'
    instance._sub_device_state = {}
    instance._MIoTClient__update_device_msg_sub = Mock()
    return instance


async def refresh(client):
    """Run a periodic check through the production refresh entry point."""
    await client._MIoTClient__refresh_cloud_devices_async(reconcile_only=True)


async def test_recovers_without_push(client_module, client):
    """A status read recovers an offline device through its real callback."""
    callback = Mock()
    client._sub_device_state['device'] = types.SimpleNamespace(
        handler=callback, handler_ctx=None)
    client._http.get_devices_with_dids_async.return_value = {
        'device': {'online': True}}
    await refresh(client)
    await refresh(client)
    assert client._device_list_cache['device']['online'] is True
    callback.assert_called_once_with(
        'device', client_module.MIoTDeviceState.ONLINE, None)
    assert client._main_loop.call_later.call_args.args[0] == 120


@pytest.mark.parametrize('enabled', [None, False, True])
async def test_polling_is_opt_in(client, enabled):
    """Successful discovery schedules polling only when explicitly enabled."""
    client._entry_data.pop('device_availability_polling')
    if enabled is not None:
        client._entry_data['device_availability_polling'] = enabled
    client._http.get_devices_async = AsyncMock(return_value={
        'devices': {'device': {'online': False}}})
    await client._MIoTClient__refresh_cloud_devices_async()
    assert client._main_loop.call_later.call_count == int(enabled is True)


async def test_disabled_periodic_check_skips_request(client):
    """A disabled entry cannot issue a periodic query."""
    client._entry_data['device_availability_polling'] = False
    await refresh(client)
    client._http.get_devices_with_dids_async.assert_not_awaited()
    client._main_loop.call_later.assert_not_called()


async def test_enabled_entry_without_interval_uses_default(client):
    """An enabled entry without a stored interval uses the 30-second default."""
    client._entry_data.pop('device_availability_poll_interval')
    client._http.get_devices_with_dids_async.return_value = {}
    await refresh(client)
    assert client._main_loop.call_later.call_args.args[0] == 30


@pytest.mark.parametrize('value', [0, 9, 86401, True, '30', None])
async def test_invalid_interval_uses_default(client, value):
    """Invalid persisted values cannot create a rapid refresh loop."""
    client._entry_data['device_availability_poll_interval'] = value
    client._http.get_devices_with_dids_async.return_value = {}
    await refresh(client)
    assert client._main_loop.call_later.call_args.args[0] == 30


@pytest.mark.parametrize('value', [10, 30, 60, 300, 86400])
async def test_supported_intervals(client, value):
    """The minimum and maximum intervals are supported."""
    client._entry_data['device_availability_poll_interval'] = value
    client._http.get_devices_with_dids_async.return_value = {}
    await refresh(client)
    assert client._main_loop.call_later.call_args.args[0] == value


async def test_failure_retries_with_backoff(client):
    """Short user intervals still back off on cloud request failures."""
    client._entry_data['device_availability_poll_interval'] = 10
    client._http.get_devices_with_dids_async.side_effect = [
        RuntimeError('transport failure'), {'device': {'online': True}}]
    await refresh(client)
    assert client._device_list_cache['device']['online'] is False
    assert client._main_loop.call_later.call_args.args[0] == 60
    await refresh(client)
    assert client._device_list_cache['device']['online'] is True
    assert client._main_loop.call_later.call_args.args[0] == 10


@pytest.mark.parametrize('response', [None, [], {}, {'device': None}, {
    'device': {'online': 'yes'}, 'unknown': {'online': True}}])
async def test_invalid_or_missing_data_preserves_state(client, response):
    """Missing and malformed data cannot remove or create devices."""
    client._http.get_devices_with_dids_async.return_value = response
    await refresh(client)
    assert client._device_list_cache == {'device': {'online': False}}


async def test_cloud_changes_during_query(client):
    """State changes invalidate responses even after returning to old values."""
    async def query(**kwargs):
        del kwargs
        client._cloud_state_revision += 2
        return {'device': {'online': True}}

    client._http.get_devices_with_dids_async.side_effect = query
    await refresh(client)
    assert client._device_list_cache['device']['online'] is False


async def test_network_loss_during_query(client):
    """Network loss prevents state updates and timer rearming."""
    async def query(**kwargs):
        del kwargs
        client._network.network_status = False
        return {'device': {'online': True}}

    client._http.get_devices_with_dids_async.side_effect = query
    await refresh(client)
    assert client._device_list_cache['device']['online'] is False
    client._main_loop.call_later.assert_not_called()


async def test_network_offline_skips_query(client):
    """No cloud request is made while the network is offline."""
    client._network.network_status = False
    await refresh(client)
    client._http.get_devices_with_dids_async.assert_not_awaited()
    client._main_loop.call_later.assert_not_called()


async def test_local_availability_preserved(client):
    """Gateway availability takes precedence over a cloud offline value."""
    client._device_list_gateway['device'] = {'online': True}
    client._http.get_devices_with_dids_async.return_value = {
        'device': {'online': False}}
    await refresh(client)
    assert client._device_list_cache['device']['online'] is True


async def test_timer_runs_next_check(client):
    """The shared timer starts the next periodic check after completion."""
    client._http.get_devices_with_dids_async.return_value = {}
    await refresh(client)
    callback = client._main_loop.call_later.call_args.args[1]
    callback()
    await asyncio.sleep(0)
    assert client._http.get_devices_with_dids_async.await_count == 2


async def test_full_and_targeted_refresh_share_lock(client):
    """Discovery, periodic and targeted reads never overlap."""
    started = asyncio.Event()
    release = asyncio.Event()
    active = 0
    peak = 0

    async def query(**kwargs):
        nonlocal active, peak
        del kwargs
        active += 1
        peak = max(peak, active)
        started.set()
        await release.wait()
        active -= 1
        return {'device': {'online': True}}

    async def discovery(**kwargs):
        return {'devices': await query(**kwargs)}

    client._http.get_devices_with_dids_async.side_effect = query
    client._http.get_devices_async = AsyncMock(side_effect=discovery)
    periodic = asyncio.create_task(refresh(client))
    await started.wait()
    full = asyncio.create_task(
        client._MIoTClient__refresh_cloud_devices_async())
    targeted = asyncio.create_task(
        client._MIoTClient__refresh_cloud_device_with_dids_async(['device']))
    await asyncio.sleep(0)
    assert client._http.get_devices_async.await_count == 0
    release.set()
    await asyncio.gather(periodic, full, targeted)
    assert peak == 1
    assert client._device_list_cache['device']['online'] is True


async def test_failed_discovery_retries_when_polling_disabled(client):
    """Disabling optional polling preserves failed discovery retries."""
    client._entry_data['device_availability_polling'] = False
    client._http.get_devices_async = AsyncMock(return_value=None)
    await client._MIoTClient__refresh_cloud_devices_async()
    assert client._main_loop.call_later.call_args.args[0] == 60
    client._http.get_devices_async.return_value = {
        'devices': {'device': {'online': False}}}
    callback = client._main_loop.call_later.call_args.args[1]
    callback()
    await asyncio.sleep(0)
    assert client._http.get_devices_async.await_count == 2
    assert client._refresh_cloud_devices_timer is None


async def test_unload_cancels_request_and_pending_refreshes(
        client_module, client):
    """Unload cancels the active read and suppresses queued reads."""
    started = asyncio.Event()
    canceled = asyncio.Event()

    async def query(**kwargs):
        del kwargs
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            canceled.set()

    async def close_http():
        assert canceled.is_set()

    client._http.get_devices_with_dids_async.side_effect = query
    client._http.deinit_async = AsyncMock(side_effect=close_http)
    client._oauth = Mock(deinit_async=AsyncMock())
    client._mips_cloud = Mock()
    client._ctrl_mode = client_module.CtrlMode.CLOUD
    client._refresh_props_list = {}
    for name in ('_refresh_props_timer', '_refresh_token_timer',
                 '_refresh_cert_timer', '_show_devices_changed_notify_timer'):
        setattr(client, name, None)
    client._persistence_notify = Mock()
    running = asyncio.create_task(refresh(client))
    await started.wait()
    queued = asyncio.create_task(refresh(client))
    await asyncio.sleep(0)
    await client.deinit_async()
    with pytest.raises(asyncio.CancelledError):
        await running
    await queued
    assert client._refresh_cloud_devices_task is None
    client._http.deinit_async.assert_awaited_once()
    client._http.get_devices_with_dids_async.assert_awaited_once()
    client._main_loop.call_later.assert_not_called()
