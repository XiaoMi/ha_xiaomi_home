# -*- coding: utf-8 -*-
"""Offline subscription tests for the Xiaomi Home MIPS client."""
import asyncio
import threading
from unittest.mock import Mock, patch

import pytest
from paho.mqtt.client import Client, MQTT_ERR_CONN_LOST, MQTT_ERR_SUCCESS


@pytest.mark.github
@pytest.mark.parametrize('dids', [('1',), ('1', '2')])
def test_disconnect_during_subscribe(dids):
    """A disconnect during a batch must not resurrect old subscriptions."""
    # The session fixture makes the MIoT modules available after collection.
    from miot.miot_mips import MipsCloudClient  # pylint: disable=import-outside-toplevel

    loop = Mock(spec=asyncio.AbstractEventLoop)
    loop.call_soon_threadsafe.side_effect = lambda fn, *args: fn(*args)
    client = MipsCloudClient('test', 'cn', 'test', 'test', loop=loop)
    mqtt = Mock(spec=Client)
    mqtt.is_connected.return_value = True
    # Drive the MIPS callbacks on this thread without a live broker.
    # pylint: disable=protected-access
    client._internal_loop = loop
    client._mips_thread = threading.current_thread()
    client._mqtt = mqtt
    client._mqtt_state = True

    for did in dids:
        client.sub_prop(did, Mock())
    _, flush_pending, topic = loop.call_later.call_args.args

    def disconnect(*_args, **_kwargs):
        mqtt.is_connected.return_value = False
        client._MipsClient__on_disconnect(mqtt, None, MQTT_ERR_CONN_LOST, None)
        return MQTT_ERR_CONN_LOST, None

    mqtt.subscribe.side_effect = disconnect
    flush_pending(topic)

    mqtt.subscribe.assert_called_once_with(
        'device/1/up/properties_changed/#', qos=client.MIPS_QOS)
    assert not client._mips_sub_pending_map
    assert client._mips_sub_pending_timer is None
    loop.call_later.assert_called_once()


class _TestLoop(asyncio.SelectorEventLoop):
    """Run actual asyncio callbacks using a manually advanced clock."""

    def __init__(self):
        super().__init__()
        self._now = 0.0

    def time(self):
        return self._now

    def advance(self, seconds=0.0):
        self._now += seconds
        self.call_soon(self.stop)
        self.run_forever()


@pytest.fixture(name='connected_client')
def _connected_client():
    from miot.miot_mips import MipsCloudClient  # pylint: disable=import-outside-toplevel

    loop = _TestLoop()
    client = MipsCloudClient('test', 'cn', 'test', 'test', loop=loop)
    mqtt = Mock(spec=Client)
    mqtt.is_connected.return_value = True
    mqtt.subscribe.return_value = (MQTT_ERR_SUCCESS, 1)
    # pylint: disable=protected-access
    client._internal_loop = loop
    client._mips_thread = threading.current_thread()
    client._mqtt = mqtt
    client._mqtt_state = True
    try:
        yield client, mqtt, loop
    finally:
        loop.close()


def _assert_subscribed(client, mqtt, dids):
    topics = [f'device/{did}/up/properties_changed/#' for did in dids]
    assert mqtt.subscribe.call_count == len(topics)
    assert sorted(call.args[0] for call in mqtt.subscribe.call_args_list) == (
        sorted(topics))
    assert all(call.kwargs == {'qos': client.MIPS_QOS}
               for call in mqtt.subscribe.call_args_list)


@pytest.mark.github
@pytest.mark.parametrize('dids', [('1',), ('1', '2')])
@pytest.mark.parametrize('missing_mqtt', [False, True])
def test_disconnected_timer_allows_resubscribe(
        connected_client, dids, missing_mqtt):
    """An expired disconnected timer must not stall the next connection."""
    client, mqtt, loop = connected_client
    # pylint: disable=protected-access
    for did in dids:
        assert client.sub_prop(did, Mock())
    loop.advance()
    old_timer = client._mips_sub_pending_timer
    pending = client._mips_sub_pending_map.copy()
    assert old_timer is not None

    # Let the scheduled callback observe a disconnected (or absent) client
    # before a disconnect callback has cleared its timer.
    mqtt.is_connected.return_value = False
    if missing_mqtt:
        client._mqtt = None
    loop.advance(0.02)
    expired_timer = client._mips_sub_pending_timer
    assert client._mips_sub_pending_map == pending
    mqtt.subscribe.assert_not_called()

    client._mqtt = mqtt
    mqtt.is_connected.return_value = True
    client._MipsClient__on_connect(mqtt, None, {}, 0, None)
    assert client.sub_prop('3', Mock())
    loop.advance()
    new_timer = client._mips_sub_pending_timer
    loop.advance(0.02)

    # Check the real public subscription effect as well as timer ownership.
    _assert_subscribed(client, mqtt, (*dids, '3'))
    assert expired_timer is None
    assert new_timer is not None and new_timer is not old_timer
    assert client._mips_sub_pending_timer is None
    assert not client._mips_sub_pending_map
    loop.advance(2 * client.MIPS_SUB_INTERVAL)
    _assert_subscribed(client, mqtt, (*dids, '3'))


@pytest.mark.github
def test_cancelling_old_timer_keeps_reconnected_batch(connected_client):
    """A cancelled old timer cannot process or clear the new batch."""
    client, mqtt, loop = connected_client
    # pylint: disable=protected-access
    with patch.object(
            client, '_MipsClient__mips_sub_internal_pending_handler',
            wraps=client._MipsClient__mips_sub_internal_pending_handler
    ) as flush_pending:
        assert client.sub_prop('1', Mock())
        loop.advance()
        old_timer = client._mips_sub_pending_timer
        assert old_timer is not None

        def reconnect():
            assert loop.time() >= old_timer.when()
            mqtt.is_connected.return_value = False
            client._MipsClient__on_disconnect(
                mqtt, None, MQTT_ERR_CONN_LOST, None)
            assert old_timer.cancelled()
            assert client._mips_sub_pending_timer is None
            mqtt.is_connected.return_value = True
            client._MipsClient__on_connect(mqtt, None, {}, 0, None)
            assert client.sub_prop('2', Mock())

        # The reconnect callback runs in the same loop turn as the expired
        # old timer, before asyncio would have invoked that timer.
        loop.call_soon(reconnect)
        loop.advance(0.02)
        flush_pending.assert_not_called()
        loop.advance()
        new_timer = client._mips_sub_pending_timer
        assert new_timer is not None and new_timer is not old_timer

        loop.advance(0.02)
        _assert_subscribed(client, mqtt, ('1', '2'))
        assert client._mips_sub_pending_timer is None
        assert not client._mips_sub_pending_map
        loop.advance(2 * client.MIPS_SUB_INTERVAL)
        _assert_subscribed(client, mqtt, ('1', '2'))
        flush_pending.assert_called_once()

@pytest.mark.github
def test_connected_subscription_retry_keeps_single_timer(connected_client):
    """Normal failed subscriptions retry without repeating successes."""
    client, mqtt, loop = connected_client
    # pylint: disable=protected-access
    mqtt.subscribe.side_effect = [
        (MQTT_ERR_CONN_LOST, None),
        (MQTT_ERR_SUCCESS, 2),
        (MQTT_ERR_SUCCESS, 3),
    ]
    assert client.sub_prop('1', Mock())
    assert client.sub_prop('2', Mock())
    loop.advance()
    first_timer = client._mips_sub_pending_timer
    loop.advance(0.02)
    retry_timer = client._mips_sub_pending_timer
    assert retry_timer is not None and retry_timer is not first_timer
    assert client._mips_sub_pending_map == {
        'device/1/up/properties_changed/#': 1}
    assert mqtt.subscribe.call_count == 2

    loop.advance(client.MIPS_SUB_INTERVAL + 0.02)
    assert [call.args[0] for call in mqtt.subscribe.call_args_list] == [
        'device/1/up/properties_changed/#',
        'device/2/up/properties_changed/#',
        'device/1/up/properties_changed/#',
    ]
    assert client._mips_sub_pending_timer is None
    assert not client._mips_sub_pending_map
    loop.advance(2 * client.MIPS_SUB_INTERVAL)
    assert mqtt.subscribe.call_count == 3
