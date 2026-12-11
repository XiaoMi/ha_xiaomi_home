# -*- coding: utf-8 -*-
"""Offline unit tests for MIoTClient state reconciliation and entities."""
import asyncio
import importlib.machinery
import sys
import types
from unittest.mock import AsyncMock, MagicMock
import pytest

# pylint: disable=import-outside-toplevel, protected-access, unused-argument


class _DummyEnumMeta(type):
    def __getattr__(cls, name: str) -> str:
        return name.lower()


class _DummyUnit(metaclass=_DummyEnumMeta):
    pass


def _make_stub_module(name: str, is_pkg: bool = False) -> types.ModuleType:
    mod = types.ModuleType(name)
    mod.__spec__ = importlib.machinery.ModuleSpec(
        name, loader=None, is_package=is_pkg)
    if is_pkg:
        mod.__path__ = []
    return mod


def _install_homeassistant_stubs() -> dict[str, types.ModuleType | None]:
    """Install minimal homeassistant module stubs when running without HA."""
    if 'homeassistant' in sys.modules:
        return {}

    module_names = [
        'homeassistant',
        'homeassistant.core',
        'homeassistant.components',
        'homeassistant.components.zeroconf',
        'homeassistant.components.switch',
        'homeassistant.components.sensor',
        'homeassistant.components.event',
        'homeassistant.components.binary_sensor',
        'homeassistant.helpers',
        'homeassistant.helpers.entity',
        'homeassistant.const',
    ]
    saved = {name: sys.modules.get(name) for name in module_names}

    ha_mod = _make_stub_module('homeassistant', is_pkg=True)
    ha_core = _make_stub_module('homeassistant.core')
    ha_core.HomeAssistant = type('HomeAssistant', (), {})

    ha_components = _make_stub_module('homeassistant.components', is_pkg=True)
    ha_zc = _make_stub_module('homeassistant.components.zeroconf')
    ha_switch = _make_stub_module('homeassistant.components.switch')
    ha_switch.SwitchDeviceClass = _DummyUnit
    ha_sensor = _make_stub_module('homeassistant.components.sensor')
    ha_sensor.SensorDeviceClass = _DummyUnit
    ha_sensor.SensorStateClass = _DummyUnit
    ha_event = _make_stub_module('homeassistant.components.event')
    ha_event.EventDeviceClass = _DummyUnit
    ha_binary = _make_stub_module('homeassistant.components.binary_sensor')
    ha_binary.BinarySensorDeviceClass = _DummyUnit
    ha_components.zeroconf = ha_zc
    ha_components.switch = ha_switch
    ha_components.sensor = ha_sensor
    ha_components.event = ha_event
    ha_components.binary_sensor = ha_binary

    ha_helpers = _make_stub_module('homeassistant.helpers', is_pkg=True)
    ha_entity = _make_stub_module('homeassistant.helpers.entity')

    class _StubEntity:
        def async_write_ha_state(self) -> None:
            pass

    ha_entity.Entity = _StubEntity
    ha_entity.DeviceInfo = dict
    ha_helpers.entity = ha_entity

    ha_const = _make_stub_module('homeassistant.const')
    for attr in [
        'DEGREE', 'LIGHT_LUX', 'REVOLUTIONS_PER_MINUTE',
        'SIGNAL_STRENGTH_DECIBELS', 'PERCENTAGE',
        'CONCENTRATION_MICROGRAMS_PER_CUBIC_METER',
        'CONCENTRATION_MILLIGRAMS_PER_CUBIC_METER',
        'CONCENTRATION_PARTS_PER_BILLION',
        'CONCENTRATION_PARTS_PER_MILLION',
    ]:
        setattr(ha_const, attr, attr.lower())
    for unit_cls in [
        'EntityCategory',
        'UnitOfBloodGlucoseConcentration', 'UnitOfEnergy',
        'UnitOfElectricCurrent', 'UnitOfElectricPotential',
        'UnitOfFrequency', 'UnitOfInformation', 'UnitOfLength',
        'UnitOfMass', 'UnitOfSpeed', 'UnitOfTime', 'UnitOfTemperature',
        'UnitOfPressure', 'UnitOfPower', 'UnitOfVolume',
        'UnitOfVolumeFlowRate', 'UnitOfDataRate',
        'UnitOfDensity', 'UnitOfRatio',
    ]:
        setattr(ha_const, unit_cls, _DummyUnit)

    stubs = {
        'homeassistant': ha_mod,
        'homeassistant.core': ha_core,
        'homeassistant.components': ha_components,
        'homeassistant.components.zeroconf': ha_zc,
        'homeassistant.components.switch': ha_switch,
        'homeassistant.components.sensor': ha_sensor,
        'homeassistant.components.event': ha_event,
        'homeassistant.components.binary_sensor': ha_binary,
        'homeassistant.helpers': ha_helpers,
        'homeassistant.helpers.entity': ha_entity,
        'homeassistant.const': ha_const,
    }
    sys.modules.update(stubs)
    return saved


@pytest.fixture(scope='module', autouse=True)
def ha_stubs():
    saved = _install_homeassistant_stubs()
    yield
    for name, orig in saved.items():
        if orig is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = orig
    for mod_name in ['miot.miot_client', 'miot.miot_device']:
        sys.modules.pop(mod_name, None)


def _make_client(loop: asyncio.AbstractEventLoop, devices: dict[str, dict]):
    from miot.miot_client import MIoTClient
    from miot.miot_mdns import MipsService
    from miot.miot_network import MIoTNetwork
    from miot.miot_storage import MIoTStorage

    network = MagicMock(spec=MIoTNetwork)
    network.network_status = True
    storage = MagicMock(spec=MIoTStorage)
    storage.save_async = AsyncMock(return_value=True)
    storage.load_user_config_async = AsyncMock(return_value={})
    storage.update_user_config_async = AsyncMock(return_value=True)
    mips_service = MagicMock(spec=MipsService)
    miot_lan = MagicMock()
    miot_lan.init_done = False

    client = MIoTClient(
        entry_id='entry-1',
        entry_data={
            'uid': '10001',
            'cloud_server': 'cn',
            'virtual_did': '99999',
            'uuid': 'test-uuid',
            'oauth_redirect_url': 'http://homeassistant.local:8123',
            'home_selected': {'home1': {'group_id': 'grp1', 'home_name': 'H'}},
        },
        network=network,
        storage=storage,
        mips_service=mips_service,
        miot_lan=miot_lan,
        loop=loop,
    )
    client._mips_cloud = MagicMock()
    client._mips_cloud.mips_state = True
    client._http = MagicMock()
    client._oauth = MagicMock()
    client._i18n = MagicMock()
    client._i18n.translate.return_value = 'msg'
    client._persistence_notify = MagicMock()

    client._device_list_cache = {
        did: dict(info) for did, info in devices.items()
    }
    client._device_list_cloud = {
        did: dict(info) for did, info in devices.items()
    }
    client._device_list_gateway = {
        did: {
            'did': did,
            'group_id': info.get('group_id', 'grp1'),
            'online': False,
            'push_available': False,
        }
        for did, info in devices.items()
    }
    return client


@pytest.mark.github
@pytest.mark.asyncio
async def test_parent_online_triggers_fast_child_reconcile_and_stops(
    monkeypatch
):
    import miot.miot_client as mc
    from miot.miot_mips import MIoTDeviceState

    monkeypatch.setattr(mc, 'PARENT_ONLINE_RECONCILE_DELAY', 0.02)
    monkeypatch.setattr(mc, 'OFFLINE_RECONCILE_DELAYS', (0.05, 0.1, 0.2))

    loop = asyncio.get_running_loop()
    client = _make_client(loop, {
        'gw1': {
            'did': 'gw1', 'name': 'Gateway', 'online': False,
            'group_id': 'grp1'},
        'lumi.c1': {
            'did': 'lumi.c1', 'name': 'Sensor 1', 'online': False,
            'parent_id': 'gw1', 'group_id': 'grp1'},
        'lumi.c2': {
            'did': 'lumi.c2', 'name': 'Sensor 2', 'online': False,
            'parent_id': 'gw1', 'group_id': 'grp1'},
    })

    state_events: list[tuple[str, MIoTDeviceState]] = []
    for did in ['gw1', 'lumi.c1', 'lumi.c2']:
        client.sub_device_state(
            did, lambda d, s, _ctx: state_events.append((d, s)))

    queried_dids: list[list[str]] = []

    async def fake_get_devices_with_dids(dids: list[str]):
        queried_dids.append(list(dids))
        return {
            did: {'did': did, 'online': True, 'parent_id': 'gw1'}
            for did in dids
        }

    client._http.get_devices_with_dids_async = AsyncMock(
        side_effect=fake_get_devices_with_dids)

    # Parent gateway recovers online via cloud MQTT, while children miss pushes.
    client._MIoTClient__on_cloud_device_state_changed(
        'gw1', MIoTDeviceState.ONLINE, None)
    assert client._device_list_cache['gw1']['online'] is True
    assert client._reconcile_offline_timer is not None

    await asyncio.sleep(0.08)

    # Reconciler queries only offline children, restores them, and stops.
    assert queried_dids == [['lumi.c1', 'lumi.c2']]
    assert client._device_list_cache['lumi.c1']['online'] is True
    assert client._device_list_cache['lumi.c2']['online'] is True
    assert client._reconcile_offline_timer is None
    assert ('lumi.c1', MIoTDeviceState.ONLINE) in state_events
    assert ('lumi.c2', MIoTDeviceState.ONLINE) in state_events
    assert client._sub_source_list['lumi.c1'] == 'cloud'
    assert client._sub_source_list['lumi.c2'] == 'cloud'

    client._MIoTClient__cancel_offline_reconcile_timer()


@pytest.mark.github
@pytest.mark.asyncio
async def test_reconcile_skips_deleted_and_online_and_recovers_gw_failure(
    monkeypatch
):
    import miot.miot_client as mc

    monkeypatch.setattr(mc, 'OFFLINE_RECONCILE_DELAYS', (0.02, 0.05, 0.1))
    monkeypatch.setattr(mc, 'REFRESH_GATEWAY_DEVICES_DELAY', 0.02)

    loop = asyncio.get_running_loop()
    client = _make_client(loop, {
        'deleted_dev': {
            'did': 'deleted_dev', 'online': None, 'group_id': 'grp1'},
        'online_cloud_only': {
            'did': 'online_cloud_only', 'online': True, 'group_id': 'grp1'},
        'offline_dev': {
            'did': 'offline_dev', 'online': False, 'group_id': 'grp1'},
    })
    client._device_list_cloud['deleted_dev']['online'] = None
    client._device_list_cloud['online_cloud_only']['online'] = True
    client._device_list_cloud['offline_dev']['online'] = False

    local_mips = MagicMock()
    local_mips.group_id = 'grp1'
    local_mips.mips_state = True
    local_mips.get_dev_list_async = AsyncMock(return_value={
        'offline_dev': {
            'did': 'offline_dev', 'online': True,
            'specv2_access': True, 'push_available': True}
    })
    client._mips_local['grp1'] = local_mips

    cloud_queries: list[list[str]] = []

    async def fake_cloud_query(dids: list[str]):
        cloud_queries.append(list(dids))
        return {'offline_dev': {'did': 'offline_dev', 'online': False}}

    client._http.get_devices_with_dids_async = AsyncMock(
        side_effect=fake_cloud_query)

    # First test that a failed incremental devListChange schedules a retry.
    local_mips_fail = MagicMock()
    local_mips_fail.group_id = 'grp1'
    local_mips_fail.mips_state = True
    local_mips_fail.get_dev_list_async = AsyncMock(return_value=None)
    await client._MIoTClient__on_gw_device_list_changed(
        local_mips_fail, ['offline_dev'])
    assert 'grp1' in client._mips_local_state_changed_timers
    client._mips_local_state_changed_timers.pop('grp1').cancel()

    # Run reconciler directly via scheduling and verify filtering + convergence.
    client._MIoTClient__schedule_offline_reconcile(reset=True)
    await asyncio.sleep(0.06)

    assert cloud_queries == [['offline_dev']]
    local_mips.get_dev_list_async.assert_awaited_once()
    assert client._device_list_cache['offline_dev']['online'] is True
    assert client._reconcile_offline_timer is None


@pytest.mark.github
@pytest.mark.asyncio
async def test_cloud_update_skips_storage_save_when_unchanged():
    loop = asyncio.get_running_loop()
    client = _make_client(loop, {
        'd1': {
            'did': 'd1', 'name': 'Sensor', 'online': False, 'group_id': 'grp1'},
    })
    client._mips_cloud.mips_state = False

    # Same metadata and same online=False should not write storage.
    await client._MIoTClient__update_devices_from_cloud_async(
        cloud_list={'d1': {'did': 'd1', 'name': 'Sensor', 'online': False}},
        filter_dids=['d1'])
    client._storage.save_async.assert_not_awaited()

    # Transitioning to online=True must persist the updated cache.
    await client._MIoTClient__update_devices_from_cloud_async(
        cloud_list={'d1': {'did': 'd1', 'name': 'Sensor', 'online': True}},
        filter_dids=['d1'])
    client._storage.save_async.assert_awaited_once()


@pytest.mark.github
@pytest.mark.asyncio
async def test_entity_available_reflects_device_online_across_startup_race():
    from miot.miot_device import (
        MIoTActionEntity, MIoTDevice, MIoTEntityData, MIoTEventEntity,
        MIoTPropertyEntity, MIoTServiceEntity)
    from miot.miot_mips import MIoTDeviceState
    from miot.miot_spec import MIoTSpecService

    loop = asyncio.get_running_loop()
    client = _make_client(loop, {
        'lumi.c1': {'did': 'lumi.c1', 'name': 'Plug', 'online': False},
    })
    client.request_refresh_prop = MagicMock()

    spec_service = MagicMock(spec=MIoTSpecService)
    spec_service.iid = 2
    spec_service.name = 'switch'
    spec_service.description = 'switch'
    spec_service.description_trans = 'Switch'
    spec_service.proprietary = False
    spec_service.entity_category = None

    spec_prop = MagicMock()
    spec_prop.iid = 1
    spec_prop.name = 'on'
    spec_prop.description_trans = 'On'
    spec_prop.proprietary = False
    spec_prop.readable = True
    spec_prop.notifiable = True
    spec_prop.writable = True
    spec_prop.platform = 'switch'
    spec_prop.device_class = None
    spec_prop.value_range = None
    spec_prop.value_list = None
    spec_prop.service = spec_service

    spec_event = MagicMock()
    spec_event.iid = 1
    spec_event.name = 'click'
    spec_event.description_trans = 'Click'
    spec_event.proprietary = False
    spec_event.platform = 'event'
    spec_event.device_class = None
    spec_event.argument = []
    spec_event.service = spec_service

    spec_action = MagicMock()
    spec_action.iid = 1
    spec_action.name = 'toggle'
    spec_action.description_trans = 'Toggle'
    spec_action.proprietary = False
    spec_action.platform = 'button'
    spec_action.device_class = None
    spec_action.service = spec_service

    spec_instance = MagicMock()
    spec_instance.services = [spec_service]

    device = MIoTDevice(
        miot_client=client,
        device_info={
            'did': 'lumi.c1', 'name': 'Plug', 'model': 'lumi.plug.v1',
            'online': False},
        spec_instance=spec_instance)

    entity_data = MIoTEntityData(platform='switch', spec=spec_service)
    entity_data.props.add(spec_prop)

    class _ConcreteEventEntity(MIoTEventEntity):
        def on_event_occurred(self, name, arguments=None):
            pass

    svc_entity = MIoTServiceEntity(device, entity_data)
    prop_entity = MIoTPropertyEntity(device, spec_prop)
    evt_entity = _ConcreteEventEntity(device, spec_event)
    act_entity = MIoTActionEntity(device, spec_action)

    # All entities start unavailable before the cloud snapshot returns.
    assert svc_entity.available is False
    assert prop_entity.available is False
    assert evt_entity.available is False
    assert act_entity.available is False

    # Device becomes online BEFORE entities run async_added_to_hass().
    device._MIoTDevice__on_device_state_changed(
        'lumi.c1', MIoTDeviceState.ONLINE, None)

    assert svc_entity.available is True
    assert prop_entity.available is True
    assert evt_entity.available is True
    assert act_entity.available is True

    await svc_entity.async_added_to_hass()
    await prop_entity.async_added_to_hass()
    await evt_entity.async_added_to_hass()
    await act_entity.async_added_to_hass()

    # Readable entities immediately request initial property refresh.
    assert client.request_refresh_prop.call_count == 2

    await svc_entity.async_will_remove_from_hass()
    await prop_entity.async_will_remove_from_hass()
    await evt_entity.async_will_remove_from_hass()
    await act_entity.async_will_remove_from_hass()


@pytest.mark.github
@pytest.mark.asyncio
async def test_oauth_refresh_retries_transient_error_but_not_unauthorized(
    monkeypatch
):
    import miot.miot_client as mc
    from miot.miot_error import MIoTErrorCode, MIoTOauthError

    monkeypatch.setattr(mc, 'REFRESH_OAUTH_RETRY_DELAY', 0.02)

    loop = asyncio.get_running_loop()
    client = _make_client(loop, {})
    client._mips_cloud.mips_state = False
    client._storage.load_user_config_async = AsyncMock(return_value={
        'auth_info': {
            'access_token': 'old_access_token_12345',
            'refresh_token': 'refresh_token_12345',
            'expires_ts': 0,
        }
    })

    # Transient failure schedules a retry; next attempt reconnects cloud mips.
    client._oauth.refresh_access_token_async = AsyncMock(side_effect=[
        RuntimeError('temporary dns error'),
        {
            'access_token': 'new_access_token_12345',
            'refresh_token': 'refresh_token_12345',
            'expires_ts': 9999999999,
        }
    ])

    ok = await client.refresh_oauth_info_async()
    assert ok is False
    assert client._refresh_token_timer is not None

    await asyncio.sleep(0.06)
    client._mips_cloud.connect.assert_called_once()
    if client._refresh_token_timer:
        client._refresh_token_timer.cancel()
        client._refresh_token_timer = None

    # Explicit 401 unauthorized must NOT schedule retries.
    client._oauth.refresh_access_token_async = AsyncMock(
        side_effect=MIoTOauthError(
            'unauthorized(401)', MIoTErrorCode.CODE_OAUTH_UNAUTHORIZED))
    ok = await client.refresh_oauth_info_async()
    assert ok is False
    assert client._refresh_token_timer is None
