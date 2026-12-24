# -*- coding: utf-8 -*-
"""Offline subscription tests for the Xiaomi Home MIPS client."""
import asyncio
import threading
from unittest.mock import Mock

import pytest
from paho.mqtt.client import Client, MQTT_ERR_CONN_LOST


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
