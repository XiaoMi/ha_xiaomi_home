# -*- coding: utf-8 -*-
"""Unit test for miot_spec.py."""
import json
import logging
import random
import time
from unittest.mock import AsyncMock, patch
from urllib.request import Request, urlopen
import pytest

_LOGGER = logging.getLogger(__name__)

# pylint: disable=import-outside-toplevel, unused-argument


@pytest.mark.github
@pytest.mark.asyncio
@pytest.mark.parametrize('model,siid,piid,raw,expected,unit,step', [
    ('outlet:0000A002:zimi-zncz01:2:0000C816', 3, 1, 1234, 12.34, None, 0.01),
    ('outlet:0000A002:zimi-zncz01:1:0000C816', 3, 1, 1234, 12.34, None, 0.01),
    ('outlet:0000A002:zimi-zncz01:2:0000C816', 3, 2, 1234, 1234, None, 1),
    ('outlet:0000A002:qmi-psv3:1:0000C816', 3, 3, 230000, 230000, 'mV', 1),
    ('outlet:0000A002:qmi-psv3:1:0000C816', 3, 4, 1234, 1234, 'mA', 1),
    ('outlet:0000A002:cuco-cp2d:1', 3, 2, 34, 34, 'mA', 1),
    ('air-monitor:0000A008:cgllc-cgd1st:1', 3, 7, 23.46, 23.5, None, 0.1),
    ('safe-box:0000A042:loock-v1:1', 5, 1, 1, 1, None, 1),
    ('outlet:0000A002:unlisted:1', 3, 1, 1234, 1234, None, 1),
])
async def test_cached_conversions(test_lang, model, siid, piid, raw, expected,
                                  unit, step):
    """Use current numeric overrides offline without changing identity."""
    from miot.miot_spec import MIoTSpecParser

    urn = f'urn:miot-spec-v2:device:{model}'
    prop = {
        'iid': piid, 'type': 'property', 'name': 'original',
        'description': '', 'access': ['read'], 'format': type(raw).__name__,
        'value_range': {'min': 0, 'max': 350000, 'step': 1},
        'precision': 0, 'value_list': None, 'unit': None
    }
    cached = {
        'urn': urn, 'name': 'device', 'description': '',
        'description_trans': '',
        'services': [{
            'iid': siid, 'type': 'service', 'description': '',
            'properties': [prop], 'events': [], 'actions': []
        }]
    }
    storage = AsyncMock()
    storage.load_async.side_effect = [
        {'ts': int(time.time()), 'data': {}}, cached
    ]
    parser = MIoTSpecParser(lang=test_lang, storage=storage)
    with patch('miot.miot_spec.MIoTHttp.get_json_async') as request:
        await parser.init_async()
        instance = await parser.parse(urn)
        assert instance is not None
        storage.load_async.side_effect = [instance.dump()]
        restored = await parser.parse(urn)
        assert restored is not None
        assert restored.dump() == instance.dump()
        request.assert_not_awaited()
        storage.save_async.assert_not_awaited()
    result = instance.services[0].properties[0]
    assert result.name == 'original'
    assert result.unit == unit
    assert result.format_ is type(expected)
    assert result.value_range.step == step
    value = result.eval_expr(result.value_format(str(raw)))
    assert result.value_precision(value) == expected
    assert prop['format'] == type(raw).__name__
    assert prop['unit'] is None


@pytest.mark.github
@pytest.mark.asyncio
@pytest.mark.parametrize('with_range', [True, False])
async def test_cached_rule_changes(tmp_path, test_lang, with_range):
    """An offline restart can change or remove a conversion after refresh."""
    from miot.miot_spec import MIoTSpecParser
    from miot.miot_storage import MIoTStorage

    urn = 'urn:miot-spec-v2:device:outlet:0000A002:example:1'
    prop = {
        'iid': 1, 'type': 'urn:miot-spec-v2:property:power:0000000A:example:1',
        'description': 'Power', 'format': 'uint16', 'unit': 'watt',
        'access': ['read']
    }
    if with_range:
        prop['value-range'] = [0, 5000, 100]
    spec = {
        'type': urn, 'description': 'Outlet', 'services': [{
            'iid': 3, 'description': 'Power', 'properties': [prop],
            'type': 'urn:miot-spec-v2:service:power:00000001:example:1'
        }]
    }
    storage = MIoTStorage(str(tmp_path))
    await storage.save_async('miot_specs', 'spec_std_lib',
                             {'ts': int(time.time()), 'data': {}})
    path = tmp_path / 'spec_modify.yaml'

    async def load(rules):
        path.write_text(json.dumps(rules), encoding='utf-8')
        parser = MIoTSpecParser(lang=test_lang, storage=storage)
        with patch('miot.miot_spec._SpecModify._SPEC_MODIFY_FILE', str(path)):
            await parser.init_async()
        instance = await parser.parse(urn)
        assert instance is not None
        return instance.services[0].properties[0]

    with patch('miot.miot_spec.MIoTHttp.get_json_async',
               side_effect=[spec, {'data': {}}]):
        first = await load({urn: {'prop.3.1': {
            'format': 'float', 'unit': 'kW', 'expr': 'src_value / 1000',
            'value-range': [0, 5, 0.001]
        }}})
    assert first.value_precision(first.eval_expr(1234)) == 1.234

    with (patch('miot.miot_spec.MIoTHttp.get_json_async') as request,
          patch.object(storage, 'save_async') as save):
        changed = await load({urn: {'prop.3.1': {'value-range': [0, 5000, 1]}}})
        assert changed.unit == 'watt'
        assert changed.format_ is int
        assert changed.expr is None
        assert changed.value_precision(1234) == 1234

        original = await load({})
        assert original.unit == 'watt'
        assert original.format_ is int
        assert original.expr is None
        if with_range:
            assert original.value_range.step == 100
            assert original.value_precision(1234) == 1200
            assert original.precision == 0
        else:
            assert original.value_range is None
            assert original.precision == 1
        # A failed rules load must not silently undo the last conversion.
        invalid = await load(None)
        assert invalid.dump() == first.dump()
        request.assert_not_awaited()
        save.assert_not_awaited()


@pytest.mark.parametrize('urn', [
    'urn:miot-spec-v2:device:gateway:0000A019:xiaomi-hub1:3',
    'urn:miot-spec-v2:device:light:0000A001:mijia-group3:3:0000C802',
    'urn:miot-spec-v2:device:air-conditioner:0000A004:xiaomi-ar03r1:1',
    'urn:miot-spec-v2:device:air-purifier:0000A007:xiaomi-va5:1:0000D050',
    'urn:miot-spec-v2:device:humidifier:0000A00E:xiaomi-p800:1',
    'urn:miot-spec-v2:device:curtain:0000A00C:xiaomi-acn010:1:0000D031',
    'urn:miot-spec-v2:device:motion-sensor:0000A014:xiaomi-pir1:2',
    'urn:miot-spec-v2:device:light:0000A001:philips-strip3:2'])
@pytest.mark.asyncio
@pytest.mark.dependency()
async def test_spec_parse_async(test_cache_path, test_lang, urn):
    from miot.miot_spec import MIoTSpecParser
    from miot.miot_storage import MIoTStorage

    storage = MIoTStorage(test_cache_path)
    spec_parser = MIoTSpecParser(lang=test_lang, storage=storage)
    await spec_parser.init_async()
    assert await spec_parser.parse(urn=urn)


@pytest.mark.parametrize('urn_list', [[
    'urn:miot-spec-v2:device:gateway:0000A019:xiaomi-hub1:3',
    'urn:miot-spec-v2:device:light:0000A001:mijia-group3:3:0000C802',
    'urn:miot-spec-v2:device:air-conditioner:0000A004:xiaomi-ar03r1:1',
    'urn:miot-spec-v2:device:air-purifier:0000A007:xiaomi-va5:1:0000D050',
    'urn:miot-spec-v2:device:humidifier:0000A00E:xiaomi-p800:1',
    'urn:miot-spec-v2:device:curtain:0000A00C:xiaomi-acn010:1:0000D031',
    'urn:miot-spec-v2:device:motion-sensor:0000A014:xiaomi-pir1:2',
    'urn:miot-spec-v2:device:light:0000A001:philips-strip3:2']])
@pytest.mark.asyncio
@pytest.mark.dependency()
async def test_spec_refresh_async(test_cache_path, test_lang, urn_list):
    from miot.miot_spec import MIoTSpecParser
    from miot.miot_storage import MIoTStorage

    storage = MIoTStorage(test_cache_path)
    spec_parser = MIoTSpecParser(lang=test_lang, storage=storage)
    await spec_parser.init_async()
    assert await spec_parser.refresh_async(urn_list=urn_list) == len(urn_list)


@pytest.mark.asyncio
@pytest.mark.dependency()
async def test_spec_random_parse_async(test_cache_path, test_lang):
    from miot.miot_spec import MIoTSpecParser
    from miot.miot_storage import MIoTStorage

    test_count = 10
    # get test data

    def get_release_instance() -> list[str]:
        request = Request(
            'https://miot-spec.org/miot-spec-v2/instances?status=released',
            method='GET')
        with urlopen(request) as response:
            content = response.read()
            res_obj = json.loads(str(content, 'utf-8'))
            result: list[str] = []
            for item in res_obj['instances']:
                result.append(item['type'])
            return result
    test_urns: list[str] = get_release_instance()
    test_urn_index: list[int] = random.sample(
        list(range(len(test_urns))), test_count)

    # get local cache
    storage = MIoTStorage(test_cache_path)
    spec_parser = MIoTSpecParser(lang=test_lang, storage=storage)
    await spec_parser.init_async()
    start_ts = time.time()*1000
    for index in test_urn_index:
        urn: str = test_urns[int(index)]
        result = await spec_parser.parse(urn=urn, skip_cache=True)
        assert result is not None
    end_ts = time.time()*1000
    _LOGGER.info('takes time, %s, %s', test_count, end_ts-start_ts)
