"""SCP80 secured-data decoding: GP admin trigger, TS 102 226 PUSH, endpoint."""

import unittest

from simtrace_analyser.decode import (
    _decode_secured_packet,
    decode_scp80_command_data,
    update_sms_reassembly,
)
from simtrace_analyser.server import RequestHandler


def _tlv(tag, value):
    """Encode a single-byte-tag TLV with short/long BER length."""
    if isinstance(value, str):
        value = bytes.fromhex(value)
    if len(value) < 0x80:
        length = bytes([len(value)])
    elif len(value) < 0x100:
        length = bytes([0x81, len(value)])
    else:
        length = bytes([0x82, len(value) >> 8, len(value) & 0xFF])
    return bytes([tag]) + length + value


def _trigger(*sub_tlvs):
    """GP admin trigger: 81 { 83 { sub TLVs } } (GP v2.2-B Table 4-3)."""
    return _tlv(0x81, _tlv(0x83, b''.join(sub_tlvs)))


def _secured(data, spi=b'\x12\x20'):
    """Build a 16-byte secured Command Packet header + *data* (CHL=13)."""
    cpl = 16 + len(data)
    header = (cpl.to_bytes(2, 'big') + bytes([13]) + spi
              + bytes([0x11, 0x15]) + bytes.fromhex('000000')
              + b'\x00' * 5 + b'\x00')
    return header + data


# Corpus connection object set from push_4425_success1 / push_3311_nok_then_ok.
CORPUS_OPEN_CHANNEL = bytes.fromhex(
    '010301400102028182050035010339020200470B076D656761666F6E2E72753C030227BE'
    '3E05214DDD9913')


class TestAdminTrigger(unittest.TestCase):
    def test_corpus_connection_trigger(self):
        # push_4425_success1 (session 190) secured data: 81 -> 83 -> 84.
        data = bytes.fromhex(
            '812F832D842B010301400102028182050035010339020200470B076D656761666F6E'
            '2E72753C030227BE3E05214DDD9913')
        decoded = decode_scp80_command_data(data)
        self.assertEqual(decoded['kind'], 'admin_trigger')
        self.assertNotIn('security', decoded)
        self.assertNotIn('retry', decoded)
        self.assertNotIn('http', decoded)
        self.assertEqual(decoded['connection'], {
            'command_number': 1,
            'command_type': 0x40,
            'command_name': 'OPEN CHANNEL',
            'qualifier': 1,
            'qualifier_name': 'immediate link establishment (bearer-dependent)',
            'device_ids': {'src': 'UICC', 'dst': 'Terminal'},
            'alpha': '',
            'bearer': '0x03',
            'buffer_size': 512,
            'apn': 'megafon.ru',
            'transport': {
                'protocol': 2, 'name': 'TCP client, remote', 'port': 10174,
            },
            'other_address': '77.221.153.19',
        })

    def test_corpus_http_trigger(self):
        # push_9093311_2_ok (session 191): 81 -> 83 -> 89 -> 8C URI.
        decoded = decode_scp80_command_data(bytes.fromhex(
            '810F830D890B8C092F446F776E6C6F6164'))
        self.assertEqual(decoded, {
            'kind': 'admin_trigger',
            'http': {'uri': '/Download'},
        })

    def test_corpus_trigger_with_connection_and_http(self):
        # push_3311_nok_then_ok (session 192): 81 -> 83 -> 84 + 89.
        data = bytes.fromhex(
            '813E833C842B010301400102028182050035010339020400470B076D656761666F6E'
            '2E72753C030227BE3E05214DDD9913890D8A008C092F446F776E6C6F6164')
        decoded = decode_scp80_command_data(data)
        self.assertEqual(decoded['kind'], 'admin_trigger')
        self.assertEqual(decoded['connection']['buffer_size'], 1024)
        self.assertEqual(decoded['connection']['apn'], 'megafon.ru')
        self.assertEqual(decoded['http'], {'host': '', 'uri': '/Download'})

    def test_http_host_agent_uri(self):
        http = _tlv(0x89, _tlv(0x8A, b'admin.example') + _tlv(0x8B, b'agent1')
                    + _tlv(0x8C, b'/Download'))
        decoded = decode_scp80_command_data(_trigger(http))
        self.assertEqual(decoded['http'], {
            'host': 'admin.example', 'agent': 'agent1', 'uri': '/Download',
        })

    def test_http_non_printable_value_uses_hex(self):
        http = _tlv(0x89, _tlv(0x8A, b'\x01\x02\xff'))
        decoded = decode_scp80_command_data(_trigger(http))
        self.assertEqual(decoded['http'], {'host': '0102FF'})

    def test_security_parameters(self):
        identity = b'0123456789ABCDEF0123'  # 20 bytes
        value = bytes([len(identity)]) + identity + bytes([2, 0x40, 0x01])
        decoded = decode_scp80_command_data(_trigger(_tlv(0x85, value)))
        self.assertEqual(decoded['security'], {
            'psk_identity': '0123456789ABCDEF0123',
            'psk_identity_hex': identity.hex().upper(),
            'key_version': '40',
            'key_id': '01',
        })

    def test_security_non_printable_identity(self):
        ident = b'\x01\x02\x03\x04'
        value = bytes([len(ident)]) + ident + bytes([2, 0x40, 0x01])
        decoded = decode_scp80_command_data(_trigger(_tlv(0x85, value)))
        self.assertEqual(decoded['security']['psk_identity'], '01020304')
        self.assertEqual(decoded['security']['psk_identity_hex'], '01020304')

    def test_security_malformed_keeps_raw(self):
        decoded = decode_scp80_command_data(
            _trigger(_tlv(0x85, bytes.fromhex('050102'))))
        self.assertEqual(decoded['security'], {'raw': '050102'})

    def test_connection_malformed_keeps_raw(self):
        decoded = decode_scp80_command_data(
            _trigger(_tlv(0x84, bytes.fromhex('0105'))))
        self.assertEqual(decoded['connection'], {'raw': '0105'})

    def test_retry_policy_with_delay(self):
        # GP 86 counter 3 + TS 102 223 Timer value 25 03 00 00 20 ->
        # semi-octet BCD 00:00:02 (TS 102 223 §8.38).
        decoded = decode_scp80_command_data(
            _trigger(_tlv(0x86, bytes.fromhex('00032503000020'))))
        self.assertEqual(decoded['retry'], {'counter': 3, 'delay': '00:00:02'})

    def test_retry_policy_with_failure_tail(self):
        value = bytes.fromhex('00012503000010') + b'FAIL'
        decoded = decode_scp80_command_data(_trigger(_tlv(0x86, value)))
        self.assertEqual(decoded['retry'], {
            'counter': 1, 'delay': '00:00:01',
            'failure_raw': '4641494C', 'failure_text': 'FAIL',
        })
        value = bytes.fromhex('0002') + b'boom'
        decoded = decode_scp80_command_data(_trigger(_tlv(0x86, value)))
        self.assertEqual(decoded['retry'], {
            'counter': 2, 'failure_raw': '626F6F6D', 'failure_text': 'boom',
        })

    def test_unknown_tlvs_preserved(self):
        # GP tags are literal one-byte tags, preserved with their exact hex.
        trigger = _tlv(0x81, _tlv(0x87, b'\xaa') + _tlv(
            0x83, _tlv(0x84, CORPUS_OPEN_CHANNEL) + _tlv(0x88, b'\xbb')))
        decoded = decode_scp80_command_data(trigger)
        self.assertEqual(decoded['kind'], 'admin_trigger')
        raw = {e['tag']: e['value'] for e in decoded['raw_tlv']}
        self.assertEqual(raw, {'87': 'AA', '88': 'BB'})

    def test_gp_masked_tags_not_accepted(self):
        # 0x04/0x09 inside 83 are not 0x84/0x89; 0x0A inside 89 is not 0x8A.
        masked = _tlv(0x81, _tlv(0x83,
            _tlv(0x04, CORPUS_OPEN_CHANNEL) + _tlv(0x0A, b'host')
            + _tlv(0x09, _tlv(0x0C, b'/x'))))
        self.assertIsNone(decode_scp80_command_data(masked))
        mixed = _tlv(0x81, _tlv(0x83,
            _tlv(0x84, CORPUS_OPEN_CHANNEL) + _tlv(0x04, b'zz')))
        decoded = decode_scp80_command_data(mixed)
        self.assertEqual(decoded['connection']['apn'], 'megafon.ru')
        raw = {e['tag']: e['value'] for e in decoded['raw_tlv']}
        self.assertEqual(raw['04'], b'zz'.hex().upper())
        http_masked = _tlv(0x81, _tlv(0x83, _tlv(0x89,
            _tlv(0x0A, b'host') + _tlv(0x8C, b'/x'))))
        decoded = decode_scp80_command_data(http_masked)
        self.assertEqual(decoded['http'], {'uri': '/x'})
        raw = {e['tag']: e['value'] for e in decoded['raw_tlv']}
        self.assertEqual(raw['0A'], b'host'.hex().upper())

    def test_extra_top_level_tlv_preserved(self):
        data = _trigger(_tlv(0x84, CORPUS_OPEN_CHANNEL)) + _tlv(0x99, b'\xaa')
        decoded = decode_scp80_command_data(data)
        self.assertEqual(decoded['kind'], 'admin_trigger')
        self.assertEqual(decoded['connection']['apn'], 'megafon.ru')
        raw = {e['tag']: e['value'] for e in decoded['raw_tlv']}
        self.assertEqual(raw, {'99': 'AA'})

    def test_strict_tree_requires_81_and_83(self):
        # No 83 (direct 84 under 81) is not accepted.
        self.assertIsNone(decode_scp80_command_data(
            _tlv(0x81, _tlv(0x84, CORPUS_OPEN_CHANNEL))))
        # 83 without a recognised sub-object is not a trigger.
        self.assertIsNone(decode_scp80_command_data(
            _tlv(0x81, _tlv(0x83, _tlv(0x88, b'\xaa')))))


class TestPushCommand(unittest.TestCase):
    def _apdu(self, p2, objects):
        return bytes([0x80, 0xEC, 0x01, p2, len(objects)]) + objects

    def test_push_p2_01_open_channel_objects(self):
        apdu = self._apdu(1, CORPUS_OPEN_CHANNEL)
        decoded = decode_scp80_command_data(apdu)
        self.assertEqual(decoded['kind'], 'push')
        self.assertEqual(decoded['p2'], 1)
        self.assertEqual(decoded['p2_name'], 'BIP channel opening')
        self.assertEqual(decoded['framing'], 'compact')
        self.assertEqual(decoded['raw'], apdu.hex().upper())
        self.assertEqual(decoded['objects']['command_name'], 'OPEN CHANNEL')
        self.assertEqual(decoded['objects']['device_ids'],
                         {'src': 'UICC', 'dst': 'Terminal'})
        self.assertEqual(decoded['objects']['apn'], 'megafon.ru')
        self.assertEqual(decoded['objects']['transport']['port'], 10174)
        self.assertEqual(decoded['objects']['other_address'],
                         '77.221.153.19')

    def test_push_p2_02_transport_and_buffer(self):
        objects = bytes.fromhex('3C030010003902020036020102')
        decoded = decode_scp80_command_data(self._apdu(2, objects))
        self.assertEqual(decoded['p2'], 2)
        self.assertEqual(decoded['p2_name'], 'CAT_TP link establishment')
        self.assertEqual(decoded['objects'], {
            'transport': {'protocol': 0, 'name': 'protocol 0x00',
                          'port': 4096},
            'buffer_size': 512,
            'channel_data': '0102',
        })

    def test_push_p2_03_tcp_connection_objects(self):
        objects = (bytes.fromhex(
            '3501033C030227BE3E05214DDD9913'
            '470B076D656761666F6E2E7275')
            + bytes.fromhex('0D06006C6F67696E')
            + bytes.fromhex('0D090070617373776F7264'))
        decoded = decode_scp80_command_data(self._apdu(3, objects))
        self.assertEqual(decoded['p2'], 3)
        self.assertEqual(decoded['p2_name'], 'TCP connection')
        objs = decoded['objects']
        self.assertEqual(objs['bearer'], '0x03')
        self.assertEqual(objs['transport'], {
            'protocol': 2, 'name': 'TCP client, remote', 'port': 10174})
        self.assertEqual(objs['other_address'], '77.221.153.19')
        self.assertEqual(objs['apn'], 'megafon.ru')
        self.assertEqual(objs['text_strings'], ['login', 'password'])

    def test_push_p2_04_zero_length_channel_data(self):
        decoded = decode_scp80_command_data(
            self._apdu(4, bytes.fromhex('3600')))
        self.assertEqual(decoded['p2'], 4)
        self.assertEqual(decoded['p2_name'], 'Identification Packet')
        self.assertEqual(decoded['objects'], {'channel_data': ''})

    def test_expanded_aa_template(self):
        apdu = self._apdu(1, CORPUS_OPEN_CHANNEL)
        template = _tlv(0xAA, _tlv(0x22, apdu))
        decoded = decode_scp80_command_data(template)
        self.assertEqual(decoded['kind'], 'push')
        self.assertEqual(decoded['framing'], 'expanded')
        self.assertEqual(decoded['objects']['apn'], 'megafon.ru')

    def test_expanded_a2_tag_rejected(self):
        # TS 101 220 V18.3.0 Table 7.18/7.19 p. 18: C-APDU tag is 0x22 with
        # CR flag 0; 0xA2 is reserved for GSMA RSP.
        apdu = self._apdu(1, CORPUS_OPEN_CHANNEL)
        self.assertIsNone(decode_scp80_command_data(
            _tlv(0xAA, _tlv(0xA2, apdu))))
        self.assertIsNone(decode_scp80_command_data(
            b'\xae\x80' + _tlv(0xA2, apdu) + b'\x00\x00'))

    def test_expanded_ae_indefinite_template(self):
        apdu = self._apdu(1, CORPUS_OPEN_CHANNEL)
        template = b'\xae\x80' + _tlv(0x22, apdu) + b'\x00\x00'
        decoded = decode_scp80_command_data(template)
        self.assertEqual(decoded['kind'], 'push')
        self.assertEqual(decoded['framing'], 'expanded')
        self.assertEqual(decoded['p2'], 1)

    def test_not_a_push_template_or_apdu(self):
        self.assertIsNone(decode_scp80_command_data(
            _tlv(0xAA, _tlv(0x22, bytes.fromhex('00A40000023F00')))))
        self.assertIsNone(decode_scp80_command_data(
            bytes.fromhex('80EC0105') + b'\x00'))
        self.assertIsNone(decode_scp80_command_data(
            bytes.fromhex('80EC0101')))  # no Lc/data
        self.assertIsNone(decode_scp80_command_data(bytes.fromhex('AABBCC')))
        self.assertIsNone(decode_scp80_command_data(b''))
        self.assertIsNone(decode_scp80_command_data('not bytes'))


class TestSecuredPacketCommandData(unittest.TestCase):
    def setUp(self):
        self.trigger = bytes.fromhex(
            '812F832D842B010301400102028182050035010339020200470B076D656761666F6E'
            '2E72753C030227BE3E05214DDD9913')

    def test_unencrypted_trigger_gets_command_data(self):
        r = _decode_secured_packet(_secured(self.trigger))
        self.assertFalse(r['ciphered'])
        self.assertEqual(r['command_data']['kind'], 'admin_trigger')
        self.assertEqual(r['command_data']['connection']['apn'], 'megafon.ru')

    def test_ciphered_packet_has_no_command_data(self):
        # SPI1.b3 set (0x16): the data block is ciphertext (TS 102 225
        # Table 2 note 1); do not try to decode it.
        r = _decode_secured_packet(_secured(self.trigger, spi=b'\x16\x20'))
        self.assertTrue(r['ciphered'])
        self.assertNotIn('command_data', r)

    def test_unrecognized_unencrypted_data_has_no_command_data(self):
        r = _decode_secured_packet(_secured(bytes.fromhex('DEADBEEF')))
        self.assertNotIn('command_data', r)

    def test_reassembled_secured_packet_gets_command_data(self):
        body = _secured(self.trigger)
        split = len(body) // 2
        p1 = {
            'mti': 'SMS-DELIVER', 'oa': '+123', 'secured_hint': 'command',
            'concat': {'reference': 1, 'max': 2, 'seq': 1, 'kind': '8-bit'},
            'segment': body[:split].hex().upper(),
        }
        p2 = {
            'mti': 'SMS-DELIVER', 'oa': '+123', 'secured_hint': 'command',
            'concat': {'reference': 1, 'max': 2, 'seq': 2, 'kind': '8-bit'},
            'segment': body[split:].hex().upper(),
        }
        state = {}
        self.assertFalse(update_sms_reassembly({'cmd': {'tpdu': p1}}, state))
        self.assertTrue(update_sms_reassembly({'cmd': {'tpdu': p2}}, state))
        self.assertEqual(
            p2['secured']['command_data']['connection']['apn'], 'megafon.ru')

    def test_reassembled_ciphered_packet_has_no_command_data(self):
        body = _secured(self.trigger, spi=b'\x16\x20')
        split = len(body) // 2
        p1 = {
            'mti': 'SMS-DELIVER', 'oa': '+123', 'secured_hint': 'command',
            'concat': {'reference': 2, 'max': 2, 'seq': 1, 'kind': '8-bit'},
            'segment': body[:split].hex().upper(),
        }
        p2 = {
            'mti': 'SMS-DELIVER', 'oa': '+123', 'secured_hint': 'command',
            'concat': {'reference': 2, 'max': 2, 'seq': 2, 'kind': '8-bit'},
            'segment': body[split:].hex().upper(),
        }
        state = {}
        self.assertFalse(update_sms_reassembly({'cmd': {'tpdu': p1}}, state))
        self.assertTrue(update_sms_reassembly({'cmd': {'tpdu': p2}}, state))
        self.assertTrue(p2['secured']['ciphered'])
        self.assertNotIn('command_data', p2['secured'])


class _DecodeFake(RequestHandler):
    def __init__(self, body=None, error=None):
        self._body = body
        self._error = error
        self._status = None
        self._json = None

    def _read_json(self):
        if self._error is not None:
            raise self._error
        return self._body

    def _send_json(self, data, status=200):
        self._status = status
        self._json = data

    def _send_error(self, status, message, code=None):
        self._status = status
        self._json = {'error': message}


class TestDecodeScp80Endpoint(unittest.TestCase):
    TRIGGER_HEX = (
        '812F832D842B010301400102028182050035010339020200470B076D656761666F6E'
        '2E72753C030227BE3E05214DDD9913'
    )

    def test_valid_hex_returns_decoded_trigger(self):
        h = _DecodeFake({'hex': self.TRIGGER_HEX})
        h._handle_decode_scp80_data()
        self.assertEqual(h._status, 200)
        self.assertEqual(h._json['decoded']['kind'], 'admin_trigger')
        self.assertEqual(h._json['decoded']['connection']['apn'],
                         'megafon.ru')

    def test_valid_unrecognized_hex_returns_null(self):
        h = _DecodeFake({'hex': 'DEADBEEF'})
        h._handle_decode_scp80_data()
        self.assertEqual(h._status, 200)
        self.assertEqual(h._json, {'decoded': None})

    def test_invalid_bodies_return_400(self):
        for body in ({}, {'hex': ''}, {'hex': 'abc'}, {'hex': 'zz'},
                     {'hex': '12 34'}, {'hex': 123}, ['x']):
            h = _DecodeFake(body)
            h._handle_decode_scp80_data()
            self.assertEqual(h._status, 400, body)
            self.assertIn('error', h._json)

    def test_invalid_json_returns_400(self):
        h = _DecodeFake(error=ValueError('bad json'))
        h._handle_decode_scp80_data()
        self.assertEqual(h._status, 400)
        self.assertIn('error', h._json)

    def test_post_route_dispatches(self):
        h = _DecodeFake({'hex': self.TRIGGER_HEX})
        h.path = '/api/decode/scp80-data'
        h.do_POST()
        self.assertEqual(h._status, 200)
        self.assertEqual(h._json['decoded']['kind'], 'admin_trigger')


if __name__ == '__main__':
    unittest.main()
