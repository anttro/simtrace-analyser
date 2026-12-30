"""Tests for server APDU/CAT decoding."""

import unittest

from simtrace_analyser.decode import (
    decode_message,
    decode_sniff_msg,
    CAT_COMMAND_TYPES,
    ENVELOPE_TYPES,
    parse_tlv,
)


class TestParseTlv(unittest.TestCase):
    def test_simple(self):
        data = bytes.fromhex('8103010500')
        self.assertEqual(parse_tlv(data), [(0x81, 3, bytes.fromhex('010500'))])

    def test_multiple(self):
        data = bytes.fromhex('810301050082028182')
        self.assertEqual(parse_tlv(data), [
            (0x81, 3, bytes.fromhex('010500')),
            (0x82, 2, bytes.fromhex('8182')),
        ])

    def test_empty(self):
        self.assertEqual(parse_tlv(b''), [])

    def test_long_form_length(self):
        # D0 81 BC … — a proactive command whose length is 0xBC (188),
        # encoded in BER-TLV long form.
        inner = bytes.fromhex('8103012500') + b'\x82\x02\x81\x82'
        data = b'\xd0' + b'\x81' + bytes([len(inner)]) + inner
        self.assertEqual(parse_tlv(data), [(0xD0, len(inner), inner)])

    def test_long_form_two_byte(self):
        # 0x82 followed by two length bytes.
        value = b'\x00' * 300
        data = b'\x70' + b'\x82\x01\x2c' + value
        self.assertEqual(parse_tlv(data), [(0x70, 300, value)])


class TestAuthenticateNaming(unittest.TestCase):
    def test_ins_88(self):
        r = decode_message(bytes.fromhex('0088008122' + '00' * 34 + '6135'))
        self.assertEqual(r['ins_name'], 'AUTHENTICATE')

    def test_ins_89(self):
        r = decode_message(bytes.fromhex('0089008122' + '00' * 34 + '6135'))
        self.assertEqual(r['ins_name'], 'AUTHENTICATE')


class TestCatDecoding(unittest.TestCase):
    def test_fetch_setup_menu(self):
        r = decode_message(bytes.fromhex(
            '8012000030D02E810301250082028182050B416C6661204D6F62696C65'
            '8F16808112089DB0C1C2C0BEB9BAB82F53657474696E67739000'))
        self.assertEqual(r['ins_name'], 'FETCH')
        self.assertEqual(r['cat_command'], 'SET UP MENU')

    def test_fetch_setup_event_list(self):
        r = decode_message(bytes.fromhex(
            '801200000FD00D810301050082028182990203129000'))
        self.assertEqual(r['cat_command'], 'SET UP EVENT LIST')

    def test_fetch_poll_interval(self):
        r = decode_message(bytes.fromhex(
            '801200000FD00D8103010300820281820402011E9000'))
        self.assertEqual(r['cat_command'], 'POLL INTERVAL')

    def test_fetch_provide_local_info(self):
        r = decode_message(bytes.fromhex(
            '801200000BD0098103012600820281829000'))
        self.assertEqual(r['cat_command'], 'PROVIDE LOCAL INFORMATION')
        self.assertEqual(r['cmd']['qualifier'],
                         '0x00 Location Info (MCC, MNC, LAC/TAC, Cell ID)')

    def test_envelope_event_download(self):
        r = decode_message(bytes.fromhex(
            '80C200000CD60A190103020282811B01029000'))
        self.assertEqual(r['ins_name'], 'ENVELOPE')
        self.assertEqual(r['cat_command'], 'EVENT DOWNLOAD')

    def test_tr_has_response_to(self):
        r = decode_message(bytes.fromhex(
            '801400000C8103010500020282810301009130'))
        self.assertEqual(r['ins_name'], 'TERMINAL RESPONSE')
        self.assertNotIn('cat_command', r)
        self.assertEqual(r['response_to'], 'SET UP EVENT LIST')

    def test_select_no_cat(self):
        r = decode_message(bytes.fromhex('a0a40000023f009000'))
        self.assertEqual(r['ins_name'], 'SELECT')
        self.assertNotIn('cat_command', r)

    def test_envelope_sms_pp_download(self):
        r = decode_message(bytes.fromhex(
            '80C2000022D120020283810607919740430900F40B1104038154F50004'
            '628021410300210248699000'))
        self.assertEqual(r['ins_name'], 'ENVELOPE')
        self.assertEqual(r['cat_command'], 'SMS-PP DOWNLOAD')
        cmd = r['cmd']
        self.assertEqual(cmd['smsc'], '+79043490004')
        self.assertEqual(cmd['device_ids'], {'src': 'Network', 'dst': 'UICC'})
        t = cmd['tpdu']
        self.assertEqual(t['mti'], 'SMS-DELIVER')
        self.assertEqual(t['oa'], '455')
        self.assertEqual(t['text'], 'Hi')
        self.assertEqual(t['scts'], '2026-08-12 14:30:00 (UTC+03:00)')

    def test_envelope_sms_pp_download_status_report_mt(self):
        # SMS-PP DOWNLOAD is SC to MS: MTI 2 decodes as SMS-STATUS-REPORT.
        status_tpdu = bytes.fromhex('02070000') + b'\x00' * 7 + b'\x00' * 7 + b'\x00'
        inner = bytes.fromhex('02028381') + bytes([0x0B, len(status_tpdu)]) + status_tpdu
        body = bytes([0xD1, len(inner)]) + inner
        apdu = bytes([0x80, 0xC2, 0x00, 0x00, len(body)]) + body + b'\x90\x00'
        r = decode_message(apdu)
        self.assertEqual(r['cat_command'], 'SMS-PP DOWNLOAD')
        self.assertEqual(r['cmd']['tpdu']['mti'], 'SMS-STATUS-REPORT')
        self.assertEqual(r['cmd']['tpdu']['mr'], 0x07)
        self.assertNotIn('ct', r['cmd']['tpdu'])

    def test_envelope_mo_short_message_control(self):
        # D5 envelope: device ids + SMSC address + destination address
        # (first address TLV → smsc, second → tp_da).
        r = decode_message(bytes.fromhex(
            '80C2000018'
            'D516820283818607919733824009F08607919721436587F9'
            '9000'))
        self.assertEqual(r['ins_name'], 'ENVELOPE')
        self.assertEqual(r['cat_command'], 'MO SHORT MESSAGE CONTROL')
        cmd = r['cmd']
        self.assertEqual(cmd['smsc'], '+79332804900')
        self.assertEqual(cmd['tp_da'], '+79123456789')
        self.assertEqual(r['summary'], 'SMSC +79332804900, DA +79123456789')


class TestCommandTypeTables(unittest.TestCase):
    def test_known_values(self):
        self.assertEqual(CAT_COMMAND_TYPES[0x03], 'POLL INTERVAL')
        self.assertEqual(CAT_COMMAND_TYPES[0x05], 'SET UP EVENT LIST')
        self.assertEqual(CAT_COMMAND_TYPES[0x25], 'SET UP MENU')
        self.assertEqual(CAT_COMMAND_TYPES[0x21], 'DISPLAY TEXT')
        self.assertEqual(CAT_COMMAND_TYPES[0x24], 'SELECT ITEM')
        self.assertEqual(CAT_COMMAND_TYPES[0x26], 'PROVIDE LOCAL INFORMATION')

    def test_envelope_known_values(self):
        self.assertEqual(ENVELOPE_TYPES[0xD3], 'MENU SELECTION')
        self.assertEqual(ENVELOPE_TYPES[0xD6], 'EVENT DOWNLOAD')

    def test_unassigned_envelope_tags_unnamed(self):
        # TS 31.111 §9.1: 'E1'-'E3' reserved for 3GPP (for future usage);
        # no name exists, so no placeholder label may be shown.
        for tag in (0xE1, 0xE2, 0xE3):
            self.assertNotIn(tag, ENVELOPE_TYPES)


class TestChangeAndFidiDecoding(unittest.TestCase):
    def test_change_reset_assert(self):
        r = decode_sniff_msg(b'', 'change', flags=1 << 2)
        self.assertEqual(r['type'], 'change')
        self.assertEqual(r['flags'], ['Reset asserted'])

    def test_change_card_insert(self):
        r = decode_sniff_msg(b'', 'change', flags=1 << 0)
        self.assertEqual(r['flags'], ['Card inserted'])

    def test_change_multiple_flags(self):
        r = decode_sniff_msg(b'', 'change', flags=(1 << 2) | (1 << 3))
        self.assertEqual(r['flags'], ['Reset asserted', 'Reset de-asserted'])

    def test_change_no_flags(self):
        r = decode_sniff_msg(b'', 'change', flags=0)
        self.assertEqual(r['flags'], ['no changes'])

    def test_fidi(self):
        r = decode_sniff_msg(b'\x97', 'fidi')
        self.assertEqual(r['type'], 'fidi')
        self.assertEqual(r['fi'], 9)
        self.assertEqual(r['di'], 7)
        self.assertEqual(r['fi_val'], 512)
        self.assertEqual(r['di_val'], 64)

    def test_tpdu_error_flags_surfaced(self):
        r = decode_sniff_msg(bytes.fromhex('00a40000023f009000'), 'tpdu',
                             flags=(1 << 7) | (1 << 6))
        self.assertEqual(r['errors'], ['malformed', 'checksum error'])

    def test_tpdu_no_error_flags(self):
        r = decode_sniff_msg(bytes.fromhex('00a40000023f009000'), 'tpdu', flags=0)
        self.assertNotIn('errors', r)

    def test_atr_error_flags_surfaced(self):
        r = decode_sniff_msg(bytes.fromhex('3b00'), 'atr', flags=(1 << 5))
        self.assertEqual(r['errors'], ['incomplete'])


class TestTerminalResponse(unittest.TestCase):
    def test_tr_setup_event_list(self):
        r = decode_message(bytes.fromhex(
            '801400000C8103010500020282810301009130'))
        self.assertEqual(r['ins_name'], 'TERMINAL RESPONSE')
        self.assertEqual(r['response_to'], 'SET UP EVENT LIST')

    def test_tr_setup_menu(self):
        r = decode_message(bytes.fromhex(
            '801400000C810301250002028281830100910F'))
        self.assertEqual(r['response_to'], 'SET UP MENU')

    def test_tr_poll_interval(self):
        r = decode_message(bytes.fromhex(
            '80140000108103010300020282810301000402011E9000'))
        self.assertEqual(r['response_to'], 'POLL INTERVAL')


class TestPliQualifier(unittest.TestCase):
    def test_tr_pli_imei(self):
        r = decode_message(bytes.fromhex(
            '8014000016810301260102028281030106130952F0991EC57A68009F'))
        self.assertEqual(r['response_to'], 'PROVIDE LOCAL INFORMATION')
        self.assertEqual(r['response']['qualifier'], '0x01 IMEI')

    def test_fetch_pli_location(self):
        r = decode_message(bytes.fromhex(
            '801200000BD0098103012600820281829000'))
        self.assertEqual(r['cat_command'], 'PROVIDE LOCAL INFORMATION')
        self.assertEqual(r['cmd']['qualifier'],
                         '0x00 Location Info (MCC, MNC, LAC/TAC, Cell ID)')

    def test_fetch_pli_date_time(self):
        r = decode_message(bytes.fromhex(
            '801200000BD0098103012603820281829000'))
        self.assertEqual(r['cat_command'], 'PROVIDE LOCAL INFORMATION')
        self.assertEqual(r['cmd']['qualifier'], '0x03 Date, time and time zone')

    def test_fetch_pli_meid(self):
        # '0B' = MEID of the terminal (TS 102 223 §8.6).
        r = decode_message(bytes.fromhex(
            '801200000BD009810301260B820281829000'))
        self.assertEqual(r['cat_command'], 'PROVIDE LOCAL INFORMATION')
        self.assertEqual(r['cmd']['qualifier'], '0x0B MEID of the terminal')

    def test_non_pli_no_qualifier(self):
        r = decode_message(bytes.fromhex(
            '801400000C810301250002028281830100910F'))
        self.assertEqual(r['response_to'], 'SET UP MENU')


class TestGetResponseContext(unittest.TestCase):
    GET_RESPONSE = bytes.fromhex('00C000002962278202782183023F00A50A800171')

    def test_with_prev_select(self):
        r = decode_message(self.GET_RESPONSE, prev={'ins_name': 'SELECT', 'sw1': '61'})
        self.assertEqual(r['response_for'], 'SELECT')

    def test_with_prev_non_61(self):
        r = decode_message(self.GET_RESPONSE, prev={'ins_name': 'SELECT', 'sw1': '90'})
        self.assertIsNone(r['response_for'])

    def test_orphaned(self):
        r = decode_message(self.GET_RESPONSE, prev=None)
        self.assertIsNone(r['response_for'])

    def test_get_response_por(self):
        # GET RESPONSE after ENVELOPE SMS-PP DOWNLOAD → Response Packet (PoR).
        r = decode_message(
            bytes.fromhex('00C0000024') +
            bytes.fromhex('027100001F0AB0000100000000C100000290000080041C043004400438044FD83CDF37FF') +
            bytes.fromhex('9000'),
            prev={'ins': 0xC2, 'ins_name': 'ENVELOPE', 'sw1': '61'})
        self.assertEqual(r['response_for'], 'ENVELOPE')
        self.assertEqual(r['response']['rpl'], 31)
        self.assertEqual(r['response']['rhl'], 10)
        self.assertEqual(r['response']['tar'], 'B00001')
        self.assertEqual(r['response']['cntr'], '00000000C1')
        self.assertEqual(r['response']['status'], {'code': '00', 'name': 'PoR OK'})
        self.assertEqual(r['response']['data'], '0290000080041C043004400438044FD83CDF37FF')
        self.assertIn('PoR OK · TAR B00001', r['summary'])

    def test_get_response_non_por_not_parsed(self):
        # A GET RESPONSE after ENVELOPE that is not a PoR must stay undecoded.
        r = decode_message(bytes.fromhex('00C0000004') + bytes.fromhex('AABBCCDD') + bytes.fromhex('9000'),
                           prev={'ins': 0xC2, 'ins_name': 'ENVELOPE', 'sw1': '61'})
        self.assertEqual(r['response_for'], 'ENVELOPE')
        self.assertNotIn('response', r)


class TestFcpResponse(unittest.TestCase):
    GET_RESPONSE = bytes.fromhex(
        '00C000002962278202782183023F00A50A8001718302F9628701018A01058B032F0601C60990014083010183010A9000')

    def test_select_response_fcp(self):
        r = decode_message(self.GET_RESPONSE, prev={'ins': 0xA4, 'ins_name': 'SELECT', 'sw1': '61'})
        self.assertEqual(r['response_for'], 'SELECT')
        resp = r['response']
        self.assertEqual(resp['template'], 'FCP')
        self.assertEqual(resp['file_id'], '3F00')
        self.assertEqual(resp['file_id_name'], 'MF')
        self.assertEqual(resp['file_descriptor']['file_type'], 'DF or ADF')
        self.assertEqual(resp['file_descriptor']['shareable'], 'shareable')
        self.assertEqual(resp['life_cycle'], 'operational state (activated)')

    def test_ef_descriptor_transparent(self):
        from simtrace_analyser.decode import _decode_file_descriptor
        fd = _decode_file_descriptor(bytes.fromhex('0121'))
        self.assertEqual(fd['file_type'], 'Working EF')
        self.assertEqual(fd['structure'], 'transparent')

    def test_ef_descriptor_linear_fixed(self):
        from simtrace_analyser.decode import _decode_file_descriptor
        fd = _decode_file_descriptor(bytes.fromhex('0221'))
        self.assertEqual(fd['file_type'], 'Working EF')
        self.assertEqual(fd['structure'], 'linear fixed')

    def test_fcp_file_size(self):
        from simtrace_analyser.decode import _decode_fcp
        # FCP: file descriptor (transparent EF) + FID 6F07 + file size 9 + total 9
        fcp = _decode_fcp(bytes.fromhex('8202012183026f07800109810109'))
        self.assertEqual(fcp['file_descriptor']['file_type'], 'Working EF')
        self.assertEqual(fcp['file_descriptor']['structure'], 'transparent')
        self.assertEqual(fcp['file_id_name'], 'EF_IMSI')
        self.assertEqual(fcp['file_size'], 9)
        self.assertEqual(fcp['total_file_size'], 9)

    def test_fcp_sfi(self):
        # FCP SFI tag 0x88 carries the SFI in bits b8..b4 (value >> 3).
        from simtrace_analyser.decode import _decode_fcp
        fcp = _decode_fcp(bytes.fromhex('8202412183026f7e880158'))
        self.assertEqual(fcp['sfi'], 11)

    def test_fcp_sfi_empty(self):
        # FCP SFI tag 0x88 with length 0 → file does not support SFI.
        from simtrace_analyser.decode import _decode_fcp
        fcp = _decode_fcp(bytes.fromhex('82054221005a0d83026f068800'))
        self.assertIsNone(fcp['sfi'])

    def test_fcp_sfi_absent_uses_fid_lsbs(self):
        # No SFI tag → SFI = 5 LSBs of the FID (TS 102 221 §11.1.1.4.8).
        from simtrace_analyser.decode import _decode_fcp
        fcp = _decode_fcp(bytes.fromhex('8202412183022f06'))
        self.assertEqual(fcp['sfi'], 0x06)
        # …but only for an EF: a DF/ADF's FCP carries no SFI.
        df = _decode_fcp(bytes.fromhex('82017883025f3a'))
        self.assertEqual(df['file_descriptor']['file_type'], 'DF or ADF')
        self.assertNotIn('sfi', df)

    def test_fcp_summary_transparent(self):
        # GET RESPONSE (FCP) for a transparent EF of 9 bytes
        gr = bytes.fromhex('00c000000c') + bytes.fromhex('620c8202012183026f07800109810109') + bytes.fromhex('9000')
        r = decode_message(gr, prev={'ins': 0xA4, 'ins_name': 'SELECT', 'sw1': '61'})
        self.assertEqual(r['summary'], 'response for SELECT, Working EF, transparent, 9 B')

    def test_fcp_summary_linear_fixed(self):
        # linear fixed EF, 3 records x 64 bytes
        gr = bytes.fromhex('00c000000e') + bytes.fromhex('620e8205022100400383026f07800109') + bytes.fromhex('9000')
        r = decode_message(gr, prev={'ins': 0xA4, 'ins_name': 'SELECT', 'sw1': '61'})
        self.assertEqual(r['summary'], 'response for SELECT, Working EF, linear fixed, 3 rec × 64 B')

    def test_fcp_summary_df(self):
        r = decode_message(self.GET_RESPONSE, prev={'ins': 0xA4, 'ins_name': 'SELECT', 'sw1': '61'})
        self.assertEqual(r['summary'], 'response for SELECT, DF or ADF (MF)')

    def test_fcp_summary_blank_descriptor(self):
        # Blank file-type row (descriptor 0x30): no file_type, so the
        # summary names the descriptor instead of ending in ", ".
        gr = (bytes.fromhex('00c0000005') + bytes.fromhex('6203820130')
              + bytes.fromhex('9000'))
        r = decode_message(gr, prev={'ins': 0xA4, 'ins_name': 'SELECT',
                                     'sw1': '61'})
        self.assertEqual(r['response']['file_descriptor'],
                         {'descriptor_byte': '30',
                          'shareable': 'not shareable'})
        self.assertEqual(r['summary'], 'response for SELECT, descriptor 0x30')


class TestAuthResponse(unittest.TestCase):
    def test_3g_success(self):
        from simtrace_analyser.decode import _decode_auth
        data = bytes.fromhex('DB084CFA9017FD0DD85A101A2622F60E8ABD2C2497B9A8EFAF55E510CAA393329FF97868B9537369D5266A4F084D417B05ABFAFAEE')
        r = _decode_auth(data)
        self.assertEqual(r['type'], '3G/EPS/5G')
        self.assertEqual(r['status'], 'success')
        self.assertEqual(r['res'], '4CFA9017FD0DD85A')
        self.assertEqual(r['ck'], '1A2622F60E8ABD2C2497B9A8EFAF55E5')
        self.assertEqual(r['ik'], 'CAA393329FF97868B9537369D5266A4F')

    def test_3g_sync_fail(self):
        from simtrace_analyser.decode import _decode_auth
        data = bytes.fromhex('DC0E' + '00' * 14)
        r = _decode_auth(data)
        self.assertEqual(r['type'], '3G/EPS/5G')
        self.assertEqual(r['status'], 'sync fail')
        self.assertEqual(r['auts'], '00' * 14)

    def test_gsm(self):
        from simtrace_analyser.decode import _decode_auth
        sres = bytes.fromhex('AABBCCDD')
        kc = bytes.fromhex('0011223344556677')
        r = _decode_auth(sres + kc)
        self.assertEqual(r['type'], 'GSM')
        self.assertEqual(r['sres'], 'AABBCCDD')
        self.assertEqual(r['kc'], '0011223344556677')


class TestTrResult(unittest.TestCase):
    def test_success(self):
        r = decode_message(bytes.fromhex('801400000C8103010500020282810301009130'))
        self.assertEqual(r['response']['code'], '0x00')
        self.assertEqual(r['response']['name'], 'Command performed successfully')

    def test_session_terminated(self):
        from simtrace_analyser.decode import _decode_tr_result
        r = _decode_tr_result(bytes.fromhex('810301050002028281030110'))
        self.assertEqual(r['code'], '0x10')
        self.assertEqual(r['name'], 'Proactive UICC session terminated by the user')


class TestTrAdditionalInfo(unittest.TestCase):
    def test_poll_interval_duration(self):
        r = decode_message(bytes.fromhex(
            '80140000108103010300020282810301000402011E9000'))
        self.assertEqual(r['response_to'], 'POLL INTERVAL')
        self.assertEqual(r['response']['duration'], {'value': 30, 'unit': 'seconds'})

    def test_pli_location_info(self):
        r = decode_message(bytes.fromhex(
            '8014000017810301260002028281030106130952F0991EC57A43C09F9000'))
        self.assertEqual(
            r['response']['local_info']['Location'],
            'MCC 250 MNC 99 · LAC 0x1EC5 · Cell 0x7A43C09F')

    def test_pli_imei(self):
        r = decode_message(bytes.fromhex(
            '801400001681030126010202828103010014088A763201652428089000'))
        self.assertEqual(r['response']['local_info']['IMEI'],
                         '867231056428280')

    def test_pli_datetime(self):
        from simtrace_analyser.decode import _decode_datetime
        self.assertEqual(
            _decode_datetime(bytes.fromhex('62802141030021')),
            '2026-08-12 14:30:00 (UTC+03:00)')
        self.assertEqual(
            _decode_datetime(bytes.fromhex('628021410300FF')),
            '2026-08-12 14:30:00 (UTCunknown)')

    def test_datetime_invalid_bcd(self):
        from simtrace_analyser.decode import _decode_datetime
        self.assertIsNone(_decode_datetime(bytes.fromhex('A505326C333939')))

    def test_datetime_invalid_semantics(self):
        from simtrace_analyser.decode import _decode_datetime
        self.assertIsNone(_decode_datetime(bytes.fromhex('62310100000000')))

    def test_pli_language(self):
        from simtrace_analyser.decode import _decode_local_info, PLI_LANGUAGE
        self.assertEqual(_decode_local_info(PLI_LANGUAGE, b'en'),
                         {'label': 'Language', 'value': 'en'})

    def test_pli_battery(self):
        from simtrace_analyser.decode import _decode_local_info, PLI_BATTERY
        self.assertEqual(_decode_local_info(PLI_BATTERY, b'\x05'),
                         {'label': 'Battery', 'value': 'full'})

    def test_pli_access_tech(self):
        # TS 102 223 V18.3.0 §8.61 pp. 182-183: 03 = UTRAN, 08 = E-UTRAN.
        from simtrace_analyser.decode import _decode_local_info, PLI_ACCESS_TECH
        self.assertEqual(_decode_local_info(PLI_ACCESS_TECH, bytes([0x03, 0x08])),
                         {'label': 'Access technology', 'value': 'UTRAN, E-UTRAN'})


class TestAuthCommand(unittest.TestCase):
    def test_3g_rand_autn(self):
        r = decode_message(bytes.fromhex(
            '0088008122104A75BA425D438C549EF35BA5E3DD53051065E04D80E4DC8000A5C7FD842F41395E6135'))
        cmd = r['cmd']
        self.assertNotIn('context', cmd)
        self.assertEqual(cmd['specific_key'], True)
        self.assertEqual(cmd['rand'], '4A75BA425D438C549EF35BA5E3DD5305')
        self.assertEqual(cmd['autn'], '65E04D80E4DC8000A5C7FD842F41395E')
        self.assertEqual(cmd['sqn_ak'], '65E04D80E4DC')
        self.assertEqual(cmd['amf'], '8000')
        self.assertEqual(cmd['mac'], 'A5C7FD842F41395E')

    def test_auth_p2_context(self):
        r = decode_message(bytes.fromhex(
            '0088008122104A75BA425D438C549EF35BA5E3DD53051065E04D80E4DC8000A5C7FD842F41395E6135'))
        p2 = r['p2']
        self.assertEqual(p2['raw'], '81')
        self.assertIn('3G/EPS/5G context', p2['bits'])
        self.assertIn('Specific reference data', p2['bits'])

    def test_gsm_rand_only(self):
        from simtrace_analyser.decode import _decode_auth_cmd
        r = _decode_auth_cmd(bytes.fromhex('10' + '00' * 16), 0x00)
        self.assertNotIn('context', r)
        self.assertNotIn('specific_key', r)
        self.assertEqual(r['rand'], '00' * 16)
        self.assertNotIn('autn', r)

    def test_sync_fail_auts(self):
        from simtrace_analyser.decode import _decode_auth
        auts = bytes.fromhex('010203040506' + '0a0b0c0d0e0f1011')
        r = _decode_auth(b'\xdc' + bytes([len(auts)]) + auts)
        self.assertEqual(r['status'], 'sync fail')
        self.assertEqual(r['auts'], auts.hex().upper())
        self.assertEqual(r['sqn_ak'], '010203040506')
        self.assertEqual(r['mac_s'], '0A0B0C0D0E0F1011')


class TestEventDownload(unittest.TestCase):
    def test_location_status(self):
        r = decode_message(bytes.fromhex(
            '80C2000017D615190103020282811B0100130952F0991EC57A43C09F9000'))
        cmd = r['cmd']
        self.assertEqual(cmd['type'], 'EVENT DOWNLOAD')
        self.assertEqual(cmd['events'], ['Location status'])
        self.assertEqual(cmd['location_status'], 'Normal service')
        self.assertEqual(r['summary'], 'Location status: Normal service')

    def test_event_no_service(self):
        r = decode_message(bytes.fromhex(
            '80C200000CD60A190103020282811B01029000'))
        self.assertEqual(r['cmd']['events'], ['Location status'])
        self.assertEqual(r['cmd']['location_status'], 'No service')
        self.assertEqual(r['summary'], 'Location status: No service')

    def test_location_status_with_info(self):
        r = decode_message(bytes.fromhex(
            '80C2000017D615190103020282811B0100130952F02026ADBC51A16F9000'))
        cmd = r['cmd']
        self.assertEqual(cmd['location_status'], 'Normal service')
        self.assertEqual(cmd['location_info'],
                         'MCC 250 MNC 02 · LAC 0x26AD · Cell 0xBC51A16F')

    def test_mt_call(self):
        r = decode_message(bytes.fromhex(
            '80C2000014D612190100020283811C010586069121436587099000'))
        cmd = r['cmd']
        self.assertEqual(cmd['events'], ['MT call'])
        self.assertEqual(cmd['transaction_id'], 5)
        self.assertEqual(cmd['caller'], '+1234567890')

    def test_cell_broadcast(self):
        cbp = ('4C511002F211' +
               '040000313A0103035E047FFB0F31303238322A333036343835363234' +
               '0D' * 54)
        r = decode_message(bytes.fromhex(
            '80C2000060D25E020283810C58' + cbp + '9000'))
        cmd = r['cmd']
        self.assertEqual(cmd['type'], 'CELL BROADCAST DOWNLOAD')
        self.assertEqual(cmd['cb_page']['serial'], '4C51')
        self.assertEqual(cmd['cb_page']['message_id'], '0x1002')
        self.assertEqual(cmd['cb_page']['page'], '1/1')
        self.assertEqual(cmd['cb_page']['content'],
                         '040000313A0103035E047FFB0F31303238322A333036343835363234' + '0D' * 54)


class TestSmTpdu(unittest.TestCase):
    def _bcd(self, number):
        d = [int(c) for c in number]
        out = bytearray()
        for i in range(0, len(d), 2):
            lo = d[i]
            hi = d[i + 1] if i + 1 < len(d) else 0xF
            out.append((hi << 4) | lo)
        return bytes(out)

    def test_deliver_gsm7(self):
        from simtrace_analyser.decode import _decode_sm_tpdu
        oa = b'\x91' + self._bcd('79031234567')
        tpdu = (b'\x00' + bytes([11]) + oa + b'\x00\x00' + b'\x00' * 7 +
                b'\x05' + bytes.fromhex('E8329BFD06'))
        r = _decode_sm_tpdu(tpdu)
        self.assertEqual(r['mti'], 'SMS-DELIVER')
        self.assertEqual(r['oa'], '+79031234567')
        self.assertEqual(r['encoding'], 'GSM 7-bit')
        self.assertEqual(r['text'], 'hello')

    def test_deliver_ucs2(self):
        from simtrace_analyser.decode import _decode_sm_tpdu
        oa = b'\x91' + self._bcd('79031234567')
        ucs2 = '\u041f\u0440\u0438\u0432\u0435\u0442'.encode('utf-16-be')
        tpdu = (b'\x00' + bytes([11]) + oa + b'\x00\x08' + b'\x00' * 7 +
                bytes([len(ucs2)]) + ucs2)
        r = _decode_sm_tpdu(tpdu)
        self.assertEqual(r['encoding'], 'UCS2')
        self.assertEqual(r['text'], '\u041f\u0440\u0438\u0432\u0435\u0442')

    def test_8bit_no_text(self):
        from simtrace_analyser.decode import _decode_sm_tpdu
        oa = b'\x91' + self._bcd('79031234567')
        # Mixed low/high bytes are treated as binary → no text decode.
        payload = bytes.fromhex('00018081A0FF07')
        tpdu = (b'\x00' + bytes([11]) + oa + b'\x00\x04' + b'\x00' * 7 +
                bytes([len(payload)]) + payload)
        r = _decode_sm_tpdu(tpdu)
        self.assertEqual(r['encoding'], '8-bit data')
        self.assertNotIn('text', r)
        self.assertEqual(r['payload'], '00018081A0FF07')

    def test_sim_data_download(self):
        from simtrace_analyser.decode import _decode_sm_tpdu
        oa = b'\x91' + self._bcd('79031234567')
        ud = bytes.fromhex('02700000200d000000000000020000000000000010100102a2090804420435044104420600')
        tpdu = (b'\x44' + bytes([11]) + oa + b'\x7f\x04' + b'\x00' * 7 +
                bytes([len(ud)]) + ud)
        r = _decode_sm_tpdu(tpdu)
        self.assertEqual(r['pid_name'], 'SIM data download (secured packet)')
        self.assertEqual(r['udh'][0]['name'], 'Command Packet Identifier (CPI)')
        self.assertEqual(r['secured']['cpl'], 32)
        self.assertEqual(r['secured']['chl'], 13)
        self.assertEqual(r['secured']['spi']['counter'], 'no counter')
        self.assertEqual(r['secured']['spi']['rc_cc_ds'], 'none')
        self.assertEqual(r['secured']['tar'], '000002')
        self.assertEqual(r['secured']['cntr'], '0000000000')
        self.assertEqual(r['secured']['data'], '0010100102A2090804420435044104420600')

    def test_response_packet(self):
        from simtrace_analyser.decode import _decode_response_packet
        body = bytes.fromhex('001f0a00000000000000500000ab12800101230d08a0000001510000000f9a9000')
        r = _decode_response_packet(body)
        self.assertEqual(r['rpl'], 31)
        self.assertEqual(r['rhl'], 10)
        self.assertEqual(r['tar'], '000000')
        self.assertEqual(r['cntr'], '0000000050')
        self.assertEqual(r['pcntr'], 0)
        self.assertEqual(r['status'], {'code': '00', 'name': 'PoR OK'})
        self.assertEqual(r['data'], 'AB12800101230D08A0000001510000000F9A9000')

    def test_secured_packet_fallback(self):
        from simtrace_analyser.decode import _decode_secured_packet
        self.assertEqual(_decode_secured_packet(bytes.fromhex('0001')), {'raw': '0001'})

    def test_send_sm_response_packet(self):
        from simtrace_analyser.decode import _decode_sm_tpdu
        tpdu = bytes.fromhex('41000481112200f624027100001f0a00000000000000500000ab12800101230d08a0000001510000000f9a9000')
        r = _decode_sm_tpdu(tpdu)
        self.assertEqual(r['mti'], 'SMS-SUBMIT')
        self.assertEqual(r['da'], '1122')
        self.assertEqual(r['udh'][0]['name'], 'Response Packet Identifier (RPI)')
        self.assertEqual(r['response_packet']['rpl'], 31)
        self.assertEqual(r['response_packet']['cntr'], '0000000050')
        self.assertEqual(r['response_packet']['status'], {'code': '00', 'name': 'PoR OK'})
        self.assertEqual(r['response_packet']['data'], 'AB12800101230D08A0000001510000000F9A9000')

    def test_deliver_scts(self):
        from simtrace_analyser.decode import _decode_sm_tpdu
        oa = b'\x91' + self._bcd('79031234567')
        scts = bytes.fromhex('62802141030021')
        tpdu = (b'\x00' + bytes([11]) + oa + b'\x00\x00' + scts + b'\x00')
        r = _decode_sm_tpdu(tpdu)
        self.assertEqual(r['scts'], '2026-08-12 14:30:00 (UTC+03:00)')

    def test_deliver_pid_name(self):
        from simtrace_analyser.decode import _decode_sm_tpdu
        oa = b'\x91' + self._bcd('79031234567')
        tpdu = (b'\x00' + bytes([11]) + oa + b'\x48\x00' + b'\x00' * 7 + b'\x00')
        r = _decode_sm_tpdu(tpdu)
        self.assertEqual(r['pid_name'], 'Device Triggering Short Message')

    def test_deliver_dcs_info(self):
        from simtrace_analyser.decode import _decode_sm_tpdu
        oa = b'\x91' + self._bcd('79031234567')
        tpdu = (b'\x00' + bytes([11]) + oa + b'\x00\x11' + b'\x00' * 7 + b'\x00')
        r = _decode_sm_tpdu(tpdu)
        self.assertEqual(r['dcs_info']['group'], 'Message Marked for Automatic Deletion')
        self.assertEqual(r['dcs_info']['has_class'], True)
        self.assertEqual(r['dcs_info']['msg_class'], 1)

    def test_dcs_mwi(self):
        from simtrace_analyser.decode import _decode_dcs_full
        d = _decode_dcs_full(0xD0)
        self.assertEqual(d['group'], 'Message Waiting Indication')
        self.assertEqual(d['action'], 'store')
        self.assertEqual(d['sense'], 'inactive')
        self.assertEqual(d['indication'], 'voicemail')

    def test_udh_concat_8bit(self):
        from simtrace_analyser.decode import _decode_udh
        el = _decode_udh(bytes.fromhex('0003A10201'))
        self.assertEqual(el[0]['name'], 'Concatenated short messages, 8-bit reference number')
        self.assertEqual(el[0]['data'], {'reference': 0xA1, 'max': 2, 'seq': 1})

    def test_udh_concat_16bit(self):
        from simtrace_analyser.decode import _decode_udh
        el = _decode_udh(bytes.fromhex('080403000201'))
        self.assertEqual(el[0]['name'], 'Concatenated short message, 16-bit reference number')
        self.assertEqual(el[0]['data'], {'reference': 0x0300, 'max': 2, 'seq': 1})

    def test_udh_app_port_8bit(self):
        from simtrace_analyser.decode import _decode_udh
        el = _decode_udh(bytes.fromhex('0402B5A5'))
        self.assertEqual(el[0]['data'], {'dest_port': 0xB5, 'orig_port': 0xA5})

    def test_udh_app_port_16bit(self):
        from simtrace_analyser.decode import _decode_udh
        el = _decode_udh(bytes.fromhex('05040B8423F0'))
        self.assertEqual(el[0]['data'], {'dest_port': 0x0B84, 'orig_port': 0x23F0})

    def test_udh_special_sms(self):
        from simtrace_analyser.decode import _decode_udh
        el = _decode_udh(bytes.fromhex('01028102'))
        self.assertEqual(el[0]['data'], {'store': True, 'indication': 'fax', 'count': 2})

    def test_deliver_udh_ucs2(self):
        from simtrace_analyser.decode import _decode_sm_tpdu
        oa = b'\x91' + self._bcd('79031234567')
        ud = bytes.fromhex('050003A10201') + 'Hi'.encode('utf-16-be')
        tpdu = (b'\x40' + bytes([11]) + oa + b'\x00\x08' + b'\x00' * 7 +
                bytes([len(ud)]) + ud)
        r = _decode_sm_tpdu(tpdu)
        self.assertEqual(r['udh'][0]['data'], {'reference': 0xA1, 'max': 2, 'seq': 1})
        self.assertEqual(r['text'], 'Hi')

    def test_submit_vp_relative(self):
        from simtrace_analyser.decode import _decode_sm_tpdu
        da = b'\x81' + self._bcd('999')
        # 0x11 = SMS-SUBMIT + TP-VPF 10 (relative, TS 23.040 §9.2.3.3 p. 63).
        tpdu = b'\x11' + b'\x2A' + bytes([len(da)]) + da + b'\x00\x00' + b'\x8F' + b'\x00'
        r = _decode_sm_tpdu(tpdu)
        self.assertEqual(r['mti'], 'SMS-SUBMIT')
        self.assertEqual(r['vp'], '720 min')

    def test_submit_vp_absolute(self):
        from simtrace_analyser.decode import _decode_sm_tpdu
        da = b'\x81' + self._bcd('999')
        scts = bytes.fromhex('62802141030021')
        # 0x19 = SMS-SUBMIT + TP-VPF 11 (absolute).
        tpdu = b'\x19' + b'\x2A' + bytes([len(da)]) + da + b'\x00\x00' + scts + b'\x00'
        r = _decode_sm_tpdu(tpdu)
        self.assertEqual(r['vp'], '2026-08-12 14:30:00 (UTC+03:00)')

    def test_submit_no_ud_encoding(self):
        # Real capture: 0x11 = SMS-SUBMIT + TP-VPF 10 (relative), so the VP
        # is the single octet 0xA5 (23h00m), then TP-UDL 05 + 8-bit text.
        from simtrace_analyser.decode import _decode_sm_tpdu
        tpdu = bytes.fromhex('11FF038154F50004A505326C333939')
        r = _decode_sm_tpdu(tpdu)
        self.assertEqual(r['da'], '455')
        self.assertEqual(r['encoding'], '8-bit data')
        self.assertEqual(r['msg_class'], 0)
        self.assertEqual(r['vp'], '23h00m')
        self.assertEqual(r['payload'], '326C333939')
        self.assertEqual(r['text'], '2l399')

    def _submit_vp(self, first, vp):
        da = b'\x81' + self._bcd('999')
        return (bytes([first, 0x2A, len(da)]) + da + b'\x00\x00' +
                vp + b'\x00')

    def test_submit_vp_enhanced_formats(self):
        # TS 23.040 V19.0.0 §9.2.3.12.3 pp. 67-68.
        from simtrace_analyser.decode import _decode_sm_tpdu
        # 0x09 = SMS-SUBMIT + TP-VPF 01 (enhanced).
        r = _decode_sm_tpdu(self._submit_vp(0x09, bytes.fromhex('00000000000000')))
        self.assertEqual(r['mti'], 'SMS-SUBMIT')
        self.assertEqual(r['vp'], 'enhanced: no validity period')
        r = _decode_sm_tpdu(self._submit_vp(0x09, bytes.fromhex('018F0000000000')))
        self.assertEqual(r['vp'], 'enhanced: relative 720 min')
        r = _decode_sm_tpdu(self._submit_vp(0x09, bytes.fromhex('021E0000000000')))
        self.assertEqual(r['vp'], 'enhanced: relative 30 s')
        r = _decode_sm_tpdu(self._submit_vp(0x09, bytes.fromhex('03325400000000')))
        self.assertEqual(r['vp'], 'enhanced: relative 23:45:00')

    def test_submit_vp_enhanced_single_shot_and_fallbacks(self):
        from simtrace_analyser.decode import _decode_sm_tpdu, _decode_vp_enhanced
        r = _decode_sm_tpdu(self._submit_vp(0x09, bytes.fromhex('418F0000000000')))
        self.assertEqual(r['vp'], 'enhanced: relative 720 min, single shot')
        r = _decode_sm_tpdu(self._submit_vp(0x09, bytes.fromhex('40000000000000')))
        self.assertEqual(r['vp'], 'enhanced: no validity period, single shot')
        # Reserved format 100, zero relative seconds, extension bit and
        # non-zero reserved bits all fall back to the raw VP hex.
        for vp in ('04123456789012', '02000000000000',
                   '80123456789012', '09123456789012'):
            r = _decode_sm_tpdu(self._submit_vp(0x09, bytes.fromhex(vp)))
            self.assertEqual(r['vp'], vp.upper(), vp)
        self.assertEqual(_decode_vp_enhanced(bytes.fromhex('0000')), '0000')

    def test_8bit_ascii_text(self):
        from simtrace_analyser.decode import _decode_sm_tpdu
        oa = b'\x91' + self._bcd('79031234567')
        payload = b'Hello World'
        tpdu = (b'\x00' + bytes([11]) + oa + b'\x00\x04' + b'\x00' * 7 +
                bytes([len(payload)]) + payload)
        r = _decode_sm_tpdu(tpdu)
        self.assertEqual(r['encoding'], '8-bit data')
        self.assertEqual(r['text'], 'Hello World')

    def test_8bit_ascii_ctrl_replaced(self):
        from simtrace_analyser.decode import _decode_sm_tpdu
        oa = b'\x91' + self._bcd('79031234567')
        payload = b'Hi\x00There'
        tpdu = (b'\x00' + bytes([11]) + oa + b'\x00\x04' + b'\x00' * 7 +
                bytes([len(payload)]) + payload)
        r = _decode_sm_tpdu(tpdu)
        self.assertEqual(r['text'], 'Hi\u00b7There')

    def test_8bit_high_text(self):
        from simtrace_analyser.decode import _decode_sm_tpdu
        oa = b'\x91' + self._bcd('79031234567')
        payload = '\u00e9\u00fc\u00f1'.encode('latin-1')
        tpdu = (b'\x00' + bytes([11]) + oa + b'\x00\x04' + b'\x00' * 7 +
                bytes([len(payload)]) + payload)
        r = _decode_sm_tpdu(tpdu)
        self.assertEqual(r['text'], '\u00e9\u00fc\u00f1')

    def test_8bit_mixed_no_text(self):
        from simtrace_analyser.decode import _decode_sm_tpdu
        oa = b'\x91' + self._bcd('79031234567')
        payload = b'\x00\x01\xff\xfe'
        tpdu = (b'\x00' + bytes([11]) + oa + b'\x00\x04' + b'\x00' * 7 +
                bytes([len(payload)]) + payload)
        r = _decode_sm_tpdu(tpdu)
        self.assertNotIn('text', r)
        self.assertEqual(r['payload'], '0001FFFE')


class TestSmsStatusReportAndCommand(unittest.TestCase):
    """TS 23.040 V19.0.0 §9.2.2.3 pp. 59-61 (SMS-STATUS-REPORT), §9.2.2.4
    pp. 61-62 (SMS-COMMAND), §9.2.3.27 p. 109 (TP-PI), §9.2.3.15 pp. 68-69
    (TP-ST), §9.2.3.19 p. 70 (TP-CT), §9.2.3.24.5/6 pp. 80-81 (UDH 06/07)."""

    def _bcd(self, number):
        d = [int(c) for c in number]
        out = bytearray()
        for i in range(0, len(d), 2):
            lo = d[i]
            hi = d[i + 1] if i + 1 < len(d) else 0xF
            out.append((hi << 4) | lo)
        return bytes(out)

    def _status_tpdu(self, first, tail=b''):
        ra = b'\x91' + self._bcd('79031234567')
        scts = bytes.fromhex('62802141030021')
        dt = bytes.fromhex('52502141030021')
        return (bytes([first, 0x42, 11]) + ra + scts + dt +
                bytes([33]) + tail)  # TP-ST = 33 SME busy

    def test_status_report_fields(self):
        from simtrace_analyser.decode import _decode_sm_tpdu
        # 0x2E = MTI 2 + TP-MMS(bit2) + TP-LP(bit3) + TP-SRQ(bit5).
        r = _decode_sm_tpdu(self._status_tpdu(0x2E), direction='mt')
        self.assertEqual(r['mti'], 'SMS-STATUS-REPORT')
        self.assertTrue(r['mm'])
        self.assertTrue(r['lp'])
        self.assertTrue(r['srq'])
        self.assertEqual(r['mr'], 0x42)
        self.assertEqual(r['ra'], '+79031234567')
        self.assertEqual(r['scts'], '2026-08-12 14:30:00 (UTC+03:00)')
        self.assertEqual(r['dt'], '2025-05-12 14:30:00 (UTC+03:00)')
        self.assertEqual(r['status_code'], 33)
        self.assertEqual(r['status_name'], 'SME busy')
        self.assertNotIn('pi', r)
        self.assertNotIn('dcs', r)

    def test_status_report_flag_bits_clear(self):
        from simtrace_analyser.decode import _decode_sm_tpdu
        r = _decode_sm_tpdu(self._status_tpdu(0x02), direction='mt')
        self.assertFalse(r['mm'])
        self.assertFalse(r['lp'])
        self.assertFalse(r['srq'])

    def test_status_report_pi_only_udl_defaults_dcs(self):
        from simtrace_analyser.decode import _decode_sm_tpdu
        # TP-PI bit2 = TP-UDL present, DCS absent -> DCS defaults to 0x00.
        tail = bytes([0x04, 0x05]) + bytes.fromhex('E8329BFD06')
        r = _decode_sm_tpdu(self._status_tpdu(0x02, tail), direction='mt')
        self.assertEqual(r['pi'], '04')
        self.assertEqual(r['dcs'], 0)
        self.assertEqual(r['encoding'], 'GSM 7-bit')
        self.assertEqual(r['text'], 'hello')
        self.assertNotIn('pid', r)

    def test_status_report_pi_pid_dcs_udl(self):
        from simtrace_analyser.decode import _decode_sm_tpdu
        tail = bytes([0x07, 0x00, 0x04, 0x02]) + b'Hi'
        r = _decode_sm_tpdu(self._status_tpdu(0x02, tail), direction='mt')
        self.assertEqual(r['pi'], '07')
        self.assertEqual(r['pid'], 0)
        self.assertEqual(r['pid_name'], 'SME-to-SME (implicit)')
        self.assertEqual(r['dcs'], 4)
        self.assertEqual(r['encoding'], '8-bit data')
        self.assertEqual(r['dcs_info']['encoding'], '8-bit data')
        self.assertEqual(r['text'], 'Hi')
        self.assertEqual(r['payload'], '4869')

    def test_status_report_pi_zero_has_no_optional_data(self):
        from simtrace_analyser.decode import _decode_sm_tpdu
        r = _decode_sm_tpdu(self._status_tpdu(0x02, bytes([0x00])), direction='mt')
        self.assertEqual(r['pi'], '00')
        self.assertNotIn('pid', r)
        self.assertNotIn('dcs', r)
        self.assertNotIn('text', r)

    def test_status_report_pi_extension_bit(self):
        from simtrace_analyser.decode import _decode_sm_tpdu
        # Bit7 set: a second TP-PI octet follows (its bit2 marks TP-UDL).
        tail = bytes([0x80, 0x04, 0x05]) + bytes.fromhex('E8329BFD06')
        r = _decode_sm_tpdu(self._status_tpdu(0x02, tail), direction='mt')
        self.assertEqual(r['pi'], '80 04')
        self.assertEqual(r['dcs'], 0)
        self.assertEqual(r['text'], 'hello')

    def test_status_report_udhi_ud_with_udh(self):
        from simtrace_analyser.decode import _decode_sm_tpdu
        # First octet with TP-UDHI (bit6) + MTI 2.
        udh = bytes.fromhex('050003010201')
        tail = bytes([0x07, 0x00, 0x04, len(udh) + 2]) + udh + b'Hi'
        r = _decode_sm_tpdu(self._status_tpdu(0x42, tail), direction='mt')
        self.assertTrue(r['udhi'])
        self.assertEqual(r['udh'][0]['data'], {'reference': 1, 'max': 2, 'seq': 1})
        self.assertEqual(r['concat'], {'reference': 1, 'max': 2, 'seq': 1,
                                       'kind': '8-bit'})
        self.assertEqual(r['text'], 'Hi')

    def test_status_report_status_names(self):
        from simtrace_analyser.decode import _decode_status_report_status
        expected = {
            0: 'received by SME',
            1: 'forwarded by SC to SME, unable to confirm delivery',
            2: 'replaced by SC',
            32: 'Congestion', 33: 'SME busy', 34: 'No response from SME',
            35: 'Service rejected', 36: 'Quality of service not available',
            37: 'Error in SME',
            64: 'Remote procedure error', 65: 'Incompatible destination',
            66: 'Connection rejected by SME', 67: 'Not obtainable',
            68: 'Quality of service not available', 69: 'No interworking available',
            70: 'SM Validity Period Expired', 71: 'SM Deleted by originating SME',
            72: 'SM Deleted by SC Administration', 73: 'SM does not exist',
            96: 'Congestion', 97: 'SME busy', 98: 'No response from SME',
            99: 'Service rejected', 100: 'Quality of service not available',
            101: 'Error in SME',
        }
        for code, name in expected.items():
            self.assertEqual(_decode_status_report_status(code), name, code)
        for code in (3, 15, 38, 47, 74, 79, 102, 111, 128, 255):
            self.assertEqual(_decode_status_report_status(code), 'reserved', code)
        for code in (16, 31, 48, 63, 80, 95, 112, 127):
            self.assertEqual(_decode_status_report_status(code), 'SC-specific', code)

    def test_command_ct_names(self):
        from simtrace_analyser.decode import _decode_command_type
        self.assertEqual(_decode_command_type(0),
                         'Enquiry relating to previously submitted short message')
        self.assertEqual(_decode_command_type(1), 'Cancel Status Report Request')
        self.assertEqual(_decode_command_type(2),
                         'Delete previously submitted Short Message')
        self.assertEqual(_decode_command_type(3), 'Enable Status Report Request')
        self.assertEqual(_decode_command_type(4), 'reserved')
        self.assertEqual(_decode_command_type(31), 'reserved')
        self.assertEqual(_decode_command_type(0x20), 'unknown')
        self.assertEqual(_decode_command_type(0xDF), 'unknown')
        self.assertEqual(_decode_command_type(0xE0), 'SC-specific')
        self.assertEqual(_decode_command_type(0xFF), 'SC-specific')

    def test_command_fields_and_zero_address_length(self):
        from simtrace_analyser.decode import _decode_sm_tpdu
        cd = bytes.fromhex('050003110201AABB')
        # 0x62 = MTI 2 (SMS-COMMAND, MS to SC) + TP-UDHI + TP-SRR.
        tpdu = (bytes([0x62, 0x07, 0x00, 0x00, 0x05, 0x00, 0x00, len(cd)]) + cd)
        r = _decode_sm_tpdu(tpdu, direction='mo')
        self.assertEqual(r['mti'], 'SMS-COMMAND')
        self.assertTrue(r['udhi'])
        self.assertTrue(r['srr'])
        self.assertEqual(r['mr'], 7)
        self.assertEqual(r['pid'], 0)
        self.assertEqual(r['pid_name'], 'SME-to-SME (implicit)')
        self.assertEqual(r['ct'], 0)
        self.assertEqual(r['ct_name'],
                         'Enquiry relating to previously submitted short message')
        self.assertEqual(r['mn'], 5)
        # Address length 0 still carries its TON/NPI octet (note 4), so the
        # following byte is TP-CDL = 8.
        self.assertEqual(r['da'], '')
        self.assertEqual(r['cdl'], 8)
        self.assertEqual(r['cd'], '050003110201AABB')
        self.assertEqual(r['udhl'], 5)
        self.assertEqual(r['udh'][0]['data'],
                         {'reference': 0x11, 'max': 2, 'seq': 1})
        self.assertEqual(r['concat'], {'reference': 0x11, 'max': 2, 'seq': 1,
                                       'kind': '8-bit'})

    def test_command_without_udh_keeps_cd(self):
        from simtrace_analyser.decode import _decode_sm_tpdu
        cd = bytes.fromhex('A1B2')
        # 0x02 = MTI 2 (SMS-COMMAND, MS to SC), TP-UDHI/TP-SRR clear.
        tpdu = (bytes([0x02, 0x01, 0x00, 0x01, 0x02, 0x00, 0x00, len(cd)]) + cd)
        r = _decode_sm_tpdu(tpdu, direction='mo')
        self.assertFalse(r['srr'])
        self.assertFalse(r['udhi'])
        self.assertEqual(r['ct'], 1)
        self.assertEqual(r['ct_name'], 'Cancel Status Report Request')
        self.assertEqual(r['cd'], 'A1B2')
        self.assertNotIn('udh', r)

    def test_mti2_direction_selects_status_report_or_command(self):
        from simtrace_analyser.decode import _decode_sm_tpdu
        cd = bytes.fromhex('A1B2')
        tpdu = (bytes([0x02, 0x01, 0x00, 0x01, 0x02, 0x00, 0x00, len(cd)]) + cd)
        mo = _decode_sm_tpdu(tpdu, direction='mo')
        self.assertEqual(mo['mti'], 'SMS-COMMAND')
        self.assertEqual(mo['ct'], 1)
        mt = _decode_sm_tpdu(tpdu, direction='mt')
        self.assertEqual(mt['mti'], 'SMS-STATUS-REPORT')
        self.assertNotIn('ct', mt)
        self.assertNotIn('ct_name', mt)
        self.assertEqual(_decode_sm_tpdu(tpdu, direction='MO')['mti'],
                         'SMS-COMMAND')
        self.assertEqual(_decode_sm_tpdu(tpdu, direction='MT')['mti'],
                         'SMS-STATUS-REPORT')
        # No direction keeps the historical status-report reading.
        self.assertEqual(_decode_sm_tpdu(tpdu)['mti'], 'SMS-STATUS-REPORT')

    def test_mti3_reserved_uses_deliver_layout(self):
        from simtrace_analyser.decode import _decode_sm_tpdu
        oa = b'\x91' + self._bcd('79031234567')
        tpdu = (b'\x03' + bytes([11]) + oa + b'\x00\x00' + b'\x00' * 7 +
                b'\x05' + bytes.fromhex('E8329BFD06'))
        r = _decode_sm_tpdu(tpdu, direction='mt')
        self.assertEqual(r['mti'], 'Reserved')
        self.assertEqual(r['oa'], '+79031234567')
        self.assertEqual(r['text'], 'hello')
        self.assertNotIn('ct', r)
        self.assertNotIn('ct_name', r)
        self.assertEqual(_decode_sm_tpdu(b'\x03')['mti'], 'Reserved')

    def test_udh_06_smsc_control_parameters(self):
        from simtrace_analyser.decode import _decode_udh
        el = _decode_udh(bytes.fromhex('0601C1'))
        d = el[0]['data']
        self.assertEqual(d['raw'], 'C1')
        self.assertTrue(d['selective_status_report'])
        self.assertFalse(d['permanent_error_no_more_retries'])
        self.assertFalse(d['temporary_error_no_more_retries'])
        self.assertFalse(d['temporary_error_sc_still_retrying'])
        self.assertTrue(d['cancel_srr_for_concatenated'])
        self.assertTrue(d['include_original_udh_in_status_report'])
        d2 = _decode_udh(bytes.fromhex('06010E'))[0]['data']
        self.assertTrue(d2['permanent_error_no_more_retries'])
        self.assertTrue(d2['temporary_error_no_more_retries'])
        self.assertTrue(d2['temporary_error_sc_still_retrying'])
        self.assertFalse(d2['selective_status_report'])

    def test_udh_07_source_indicator(self):
        from simtrace_analyser.decode import _decode_udh
        for raw, expected in (('070101', 'original sender'),
                              ('070102', 'original receiver'),
                              ('070103', 'SMSC')):
            d = _decode_udh(bytes.fromhex(raw))[0]['data']
            self.assertEqual(d['source'], expected)
            self.assertEqual(d['raw'], raw[4:6])
        d = _decode_udh(bytes.fromhex('070104'))[0]['data']
        self.assertIn('reserved', d['source'])
        self.assertEqual(d['indicator'], 4)

    def test_malformed_status_and_command_never_raise(self):
        from simtrace_analyser.decode import _decode_sm_tpdu
        for direction in (None, 'mt', 'mo'):
            for raw in (b'\x02', b'\x03', b'\x62', b'\x63', b'\x6312',
                        b'\x62\x01\x03\x91\x01', b'\x63\x00\x00\x00\x00\x00\x00\xff'):
                r = _decode_sm_tpdu(raw, direction=direction)
                self.assertIsInstance(r, dict)


class TestSmsConcatAndReassembly(unittest.TestCase):
    """Concatenated SMS metadata (TS 23.040 §9.2.3.24.1/8) and reassembly
    (TS 31.115 §4.3 pp. 9-10, TS 23.040 TP-UDL p. 69)."""

    SEC_BODY = (bytes.fromhex('0010') + bytes.fromhex('0D') +
                bytes.fromhex('0000') + bytes.fromhex('00') +
                bytes.fromhex('00') + bytes.fromhex('000002') +
                bytes.fromhex('0000000000') + bytes.fromhex('00') +
                bytes.fromhex('AABBCCDDEEFF00112233'))

    def _bcd(self, number):
        d = [int(c) for c in number]
        out = bytearray()
        for i in range(0, len(d), 2):
            lo = d[i]
            hi = d[i + 1] if i + 1 < len(d) else 0xF
            out.append((hi << 4) | lo)
        return bytes(out)

    def _deliver(self, pid, dcs, ud, udl=None):
        oa = b'\x91' + self._bcd('79031234567')
        return (b'\x40' + bytes([11]) + oa + bytes([pid, dcs]) +
                b'\x00' * 7 + bytes([len(ud) if udl is None else udl]) + ud)

    def _gsm7_udh_ud(self, udh, text):
        from simtrace_analyser.decode import GSM7_ALPHABET
        bits = []

        def put(value, count):
            for i in range(count):
                bits.append((value >> i) & 1)

        for byte in udh:
            put(byte, 8)
        put(0, (7 - (len(udh) * 8) % 7) % 7)
        for ch in text:
            put(GSM7_ALPHABET.index(ch), 7)
        while len(bits) % 8:
            bits.append(0)
        packed = bytes(sum(bits[i + j] << j for j in range(8))
                       for i in range(0, len(bits), 8))
        udl = (len(udh) * 8 + 6) // 7 + len(text)
        return udh + packed[len(udh):], udl

    def _submit(self, pid, dcs, ud):
        da = b'\x81' + self._bcd('1122')
        return (b'\x41' + b'\x00' + bytes([4]) + da + bytes([pid, dcs]) +
                bytes([len(ud)]) + ud)

    def _concat_udh(self, ref, mx, seq, extra=b''):
        body = bytes([0x00, 0x03, ref, mx, seq]) + extra
        return bytes([len(body)]) + body

    def test_concat_metadata_16bit(self):
        from simtrace_analyser.decode import _decode_sm_tpdu
        udh = bytes.fromhex('06080403000201')
        tpdu = self._deliver(0x00, 0x04, udh + b'Hi')
        r = _decode_sm_tpdu(tpdu)
        self.assertEqual(r['concat'], {'reference': 0x0300, 'max': 2,
                                       'seq': 1, 'kind': '16-bit'})
        self.assertEqual(r['segment'], '4869')
        self.assertEqual(r['text'], 'Hi')

    def test_concat_metadata_8bit(self):
        from simtrace_analyser.decode import _decode_sm_tpdu
        udh = bytes.fromhex('050003A10201')
        tpdu = self._deliver(0x00, 0x04, udh + b'Hi')
        r = _decode_sm_tpdu(tpdu)
        self.assertEqual(r['concat'], {'reference': 0xA1, 'max': 2,
                                       'seq': 1, 'kind': '8-bit'})

    def test_gsm7_udhi_fill_bits_text(self):
        # TS 23.040 V19.0.0 §9.2.3.24 Figure 9.2.3.24(a) p. 73 + p. 75:
        # UDH 6 bytes (48 bits) not septet-aligned -> 1 fill bit before the
        # packed septets; TP-UDL 0D counts header septets incl. padding + 6.
        from simtrace_analyser.decode import _decode_sm_tpdu
        ud = bytes.fromhex('050003070201906536FB0D02')
        r = _decode_sm_tpdu(self._deliver(0x00, 0x00, ud, udl=0x0D))
        self.assertEqual(r['text'], 'Hello ')
        self.assertEqual(r['segment'], '906536FB0D02')
        self.assertEqual(r['concat'], {'reference': 7, 'max': 2, 'seq': 1,
                                       'kind': '8-bit'})

    def test_invalid_concat_ie_ignored(self):
        # TS 23.040 V19.0.0 §9.2.3.24.1 p. 77 / §9.2.3.24.8 p. 82:
        # max=0, seq=0 or seq>max -> ignore the whole IE.
        from simtrace_analyser.decode import _decode_udh, _extract_concat
        for raw in ('0003070001',       # max = 0
                    '0003070200',       # seq = 0
                    '0003070203',       # seq > max
                    '080400010001'):    # 16-bit max = 0
            self.assertIsNone(_extract_concat(_decode_udh(bytes.fromhex(raw))), raw)
        # Invalid IE skipped; a later valid concat IE is still used.
        udh = _decode_udh(bytes.fromhex('0003070001' '0003080201'))
        self.assertEqual(_extract_concat(udh), {
            'reference': 8, 'max': 2, 'seq': 1, 'kind': '8-bit'})
        # Reference outside the IE's width is ignored too.
        out_of_range = _decode_udh(bytes.fromhex('0003070201'))
        out_of_range[0]['data']['reference'] = 256
        self.assertIsNone(_extract_concat(out_of_range))

    def test_invalid_concat_ie_does_not_hide_secured_packet(self):
        # Invalid concat IE in a secured SMS must not mark it as a fragment:
        # it decodes normally as `secured` (no `secured_hint`).
        from simtrace_analyser.decode import _decode_sm_tpdu
        udh = bytes.fromhex('0700030900017000')  # max=0 + CPI
        r = _decode_sm_tpdu(self._deliver(0x7F, 0x04, udh + self.SEC_BODY))
        self.assertNotIn('concat', r)
        self.assertNotIn('secured_hint', r)
        self.assertIn('secured', r)
        self.assertEqual(r['secured']['cpl'], 16)

    def test_secured_fragment_not_parsed_as_packet(self):
        from simtrace_analyser.decode import _decode_sm_tpdu
        chunk = self.SEC_BODY[:9]
        udh = self._concat_udh(9, 3, 1, b'\x70\x00')
        r = _decode_sm_tpdu(self._deliver(0x7F, 0x04, udh + chunk))
        self.assertNotIn('secured', r)
        self.assertEqual(r['secured_hint'], 'command')
        self.assertEqual(r['payload'], chunk.hex().upper())
        self.assertEqual(r['concat'], {'reference': 9, 'max': 3, 'seq': 1,
                                       'kind': '8-bit'})

    def test_secured_command_reassembly_three_parts(self):
        from simtrace_analyser.decode import _decode_sm_tpdu, update_sms_reassembly
        chunks = [self.SEC_BODY[:9], self.SEC_BODY[9:18], self.SEC_BODY[18:]]
        parts = []
        for idx, chunk in enumerate(chunks, start=1):
            extra = b'\x70\x00' if idx == 1 else b''
            udh = self._concat_udh(9, 3, idx, extra)
            parts.append(_decode_sm_tpdu(self._deliver(0x7F, 0x04, udh + chunk)))
        state = {}
        self.assertFalse(update_sms_reassembly({'cmd': {'tpdu': parts[0]}}, state))
        self.assertFalse(update_sms_reassembly({'cmd': {'tpdu': parts[1]}}, state))
        for p in parts[:2]:
            self.assertNotIn('secured', p)
            self.assertEqual(p['secured_hint'], 'command')
        self.assertTrue(update_sms_reassembly({'cmd': {'tpdu': parts[2]}}, state))
        t = parts[2]
        self.assertEqual(t['reassembled'], {
            'reference': 9, 'max': 3, 'parts': 3, 'complete': True,
            'payload': self.SEC_BODY.hex().upper()})
        self.assertEqual(t['secured']['cpl'], 16)
        self.assertEqual(t['secured']['chl'], 13)
        self.assertEqual(t['secured']['tar'], '000002')
        self.assertEqual(t['secured']['data'], 'AABBCCDDEEFF00112233')
        self.assertEqual(state, {})

    def test_secured_response_reassembly(self):
        from simtrace_analyser.decode import (_decode_sm_tpdu, _decode_response_packet,
                                               update_sms_reassembly)
        body = bytes.fromhex('00100A00000000000000500000AB12')
        chunks = [body[:7], body[7:]]
        p1_udh = self._concat_udh(21, 2, 1, b'\x71\x00')
        p2_udh = self._concat_udh(21, 2, 2)
        p1 = _decode_sm_tpdu(self._submit(0x00, 0x04, p1_udh + chunks[0]))
        p2 = _decode_sm_tpdu(self._submit(0x00, 0x04, p2_udh + chunks[1]))
        self.assertEqual(p1['secured_hint'], 'response')
        self.assertNotIn('response_packet', p1)
        state = {}
        self.assertFalse(update_sms_reassembly({'file': {'tpdu': p1}}, state))
        self.assertTrue(update_sms_reassembly({'file': {'tpdu': p2}}, state))
        self.assertEqual(p2['reassembled']['reference'], 21)
        self.assertEqual(p2['reassembled']['max'], 2)
        self.assertEqual(p2['response_packet'], _decode_response_packet(body))
        self.assertEqual(p2['response_packet']['status']['name'], 'PoR OK')
        self.assertEqual(state, {})

    def test_text_reassembly_and_duplicate_seq_replaces(self):
        from simtrace_analyser.decode import _decode_sm_tpdu, update_sms_reassembly

        def part(text, seq):
            udh = self._concat_udh(7, 2, seq)
            return _decode_sm_tpdu(self._deliver(0x00, 0x04, udh + text.encode()))

        state = {}
        p1 = part('old', 1)
        self.assertFalse(update_sms_reassembly({'cmd': {'tpdu': p1}}, state))
        p1b = part('Hello ', 1)  # repeated seq replaces the stored part
        self.assertFalse(update_sms_reassembly({'cmd': {'tpdu': p1b}}, state))
        p2 = part('world', 2)
        self.assertTrue(update_sms_reassembly({'cmd': {'tpdu': p2}}, state))
        self.assertEqual(p2['reassembled']['text'], 'Hello world')
        self.assertNotIn('payload', p2['reassembled'])
        self.assertTrue(p2['reassembled']['complete'])
        self.assertEqual(state, {})

    def test_peer_address_separates_groups(self):
        from simtrace_analyser.decode import _decode_sm_tpdu, update_sms_reassembly
        # Same reference/max/seq from a different sender must not complete.
        udh = self._concat_udh(5, 2, 1)
        p1 = _decode_sm_tpdu(self._deliver(0x00, 0x04, udh + b'A'))
        oa = b'\x91' + self._bcd('79031234568')
        tpdu2 = (b'\x40' + bytes([11]) + oa + b'\x00\x04' + b'\x00' * 7 +
                 bytes([len(udh) + 1]) + udh + b'B')
        p2 = _decode_sm_tpdu(tpdu2)
        state = {}
        self.assertFalse(update_sms_reassembly({'cmd': {'tpdu': p1}}, state))
        self.assertFalse(update_sms_reassembly({'cmd': {'tpdu': p2}}, state))
        self.assertEqual(len(state), 2)

    def test_reassembly_defensive(self):
        from simtrace_analyser.decode import update_sms_reassembly
        state = {}
        self.assertFalse(update_sms_reassembly(None, state))
        self.assertFalse(update_sms_reassembly({}, None))
        self.assertFalse(update_sms_reassembly(
            {'cmd': {'tpdu': {'concat': {'reference': 'x'}}}}, state))
        self.assertFalse(update_sms_reassembly(
            {'cmd': {'tpdu': {'concat': {'reference': 1, 'max': 0, 'seq': 1}}}},
            state))


class TestSmsReassemblyDatabase(unittest.TestCase):
    """Database._decode_rows / _replay_context reassembly hook."""

    SEC_BODY = TestSmsConcatAndReassembly.SEC_BODY

    def _bcd(self, number):
        return TestSmsConcatAndReassembly._bcd(self, number)

    @staticmethod
    def _ber_len(n):
        if n < 0x80:
            return bytes([n])
        if n < 0x100:
            return bytes([0x81, n])
        return bytes([0x82, n >> 8, n & 0xFF])

    def _envelope(self, tpdu):
        inner = bytes([0x0B]) + self._ber_len(len(tpdu)) + tpdu
        body = bytes([0xD1]) + self._ber_len(len(inner)) + inner
        return bytes([0x80, 0xC2, 0x00, 0x00, len(body)]) + body + b'\x90\x00'

    def _deliver(self, dcs, ud, pid=0x00, udl=None):
        oa = b'\x91' + self._bcd('79031234567')
        tpdu = (b'\x40' + bytes([11]) + oa + bytes([pid, dcs]) +
                b'\x00' * 7 + bytes([len(ud) if udl is None else udl]) + ud)
        return self._envelope(tpdu)

    def _gsm7_udh_ud(self, udh, text):
        from simtrace_analyser.decode import GSM7_ALPHABET
        bits = []

        def put(value, count):
            for i in range(count):
                bits.append((value >> i) & 1)

        for byte in udh:
            put(byte, 8)
        put(0, (7 - (len(udh) * 8) % 7) % 7)
        for ch in text:
            put(GSM7_ALPHABET.index(ch), 7)
        while len(bits) % 8:
            bits.append(0)
        packed = bytes(sum(bits[i + j] << j for j in range(8))
                       for i in range(0, len(bits), 8))
        udl = (len(udh) * 8 + 6) // 7 + len(text)
        return udh + packed[len(udh):], udl

    def _concat_udh(self, ref, mx, seq, extra=b''):
        body = bytes([0x00, 0x03, ref, mx, seq]) + extra
        return bytes([len(body)]) + body

    def test_db_reassembles_secured_three_parts(self):
        import tempfile
        from simtrace_analyser.database import Database
        chunks = [self.SEC_BODY[:9], self.SEC_BODY[9:18], self.SEC_BODY[18:]]
        with tempfile.NamedTemporaryFile(suffix='.db') as tmp:
            db = Database(tmp.name)
            sid = db.create_session('capture')
            for idx, chunk in enumerate(chunks, start=1):
                extra = b'\x70\x00' if idx == 1 else b''
                udh = self._concat_udh(9, 3, idx, extra)
                db.insert_message(sid, 0.1 * idx, 'tpdu',
                                  self._deliver(0x04, udh + chunk, pid=0x7F))
            msgs = db.get_messages(sid)
            t0 = msgs[0]['decoded']['cmd']['tpdu']
            t1 = msgs[1]['decoded']['cmd']['tpdu']
            t2 = msgs[2]['decoded']['cmd']['tpdu']
            self.assertNotIn('secured', t0)
            self.assertNotIn('secured', t1)
            self.assertNotIn('reassembled', t0)
            self.assertNotIn('reassembled', t1)
            self.assertEqual(t2['reassembled']['reference'], 9)
            self.assertEqual(t2['reassembled']['max'], 3)
            self.assertEqual(t2['reassembled']['parts'], 3)
            self.assertTrue(t2['reassembled']['complete'])
            self.assertEqual(t2['reassembled']['payload'],
                             self.SEC_BODY.hex().upper())
            self.assertEqual(t2['secured']['cpl'], 16)
            self.assertEqual(t2['secured']['chl'], 13)
            self.assertEqual(t2['secured']['tar'], '000002')
            self.assertEqual(t2['secured']['data'], 'AABBCCDDEEFF00112233')
            self.assertIn('(reassembled)', msgs[2]['decoded']['summary'])

    def test_db_reassembles_text_and_summary(self):
        import tempfile
        from simtrace_analyser.database import Database
        with tempfile.NamedTemporaryFile(suffix='.db') as tmp:
            db = Database(tmp.name)
            sid = db.create_session('capture')
            for seq, text in ((1, b'Hello '), (2, b'world')):
                udh = self._concat_udh(7, 2, seq)
                db.insert_message(sid, 0.1 * seq, 'tpdu',
                                  self._deliver(0x04, udh + text))
            msgs = db.get_messages(sid)
            self.assertNotIn('reassembled', msgs[0]['decoded']['cmd']['tpdu'])
            t2 = msgs[1]['decoded']['cmd']['tpdu']
            self.assertEqual(t2['reassembled']['text'], 'Hello world')
            self.assertIn('Hello world', msgs[1]['decoded']['summary'])

    def test_db_replay_context_preserves_partial_across_page(self):
        import tempfile
        from simtrace_analyser.database import Database
        with tempfile.NamedTemporaryFile(suffix='.db') as tmp:
            db = Database(tmp.name)
            sid = db.create_session('capture')
            for seq, text in ((1, b'Hello '), (2, b'world')):
                udh = self._concat_udh(7, 2, seq)
                db.insert_message(sid, 0.1 * seq, 'tpdu',
                                  self._deliver(0x04, udh + text))
            # Second page only: part 1 is replayed into the initial state.
            page = db.get_messages(sid, offset=1, limit=200)
            self.assertEqual(len(page), 1)
            t2 = page[0]['decoded']['cmd']['tpdu']
            self.assertEqual(t2['reassembled']['text'], 'Hello world')
            self.assertIn('Hello world', page[0]['decoded']['summary'])

    def test_db_atr_resets_pending_reassembly(self):
        import tempfile
        from simtrace_analyser.database import Database
        with tempfile.NamedTemporaryFile(suffix='.db') as tmp:
            db = Database(tmp.name)
            sid = db.create_session('capture')
            udh1 = self._concat_udh(7, 2, 1)
            udh2 = self._concat_udh(7, 2, 2)
            db.insert_message(sid, 0.1, 'tpdu', self._deliver(0x04, udh1 + b'Hello '))
            db.insert_message(sid, 0.2, 'atr', b'\x3b\x00')
            db.insert_message(sid, 0.3, 'tpdu', self._deliver(0x04, udh2 + b'world'))
            msgs = db.get_messages(sid)
            t2 = msgs[2]['decoded']['cmd']['tpdu']
            self.assertNotIn('reassembled', t2)

    def test_db_reassembles_gsm7_concat_text(self):
        import tempfile
        from simtrace_analyser.database import Database
        with tempfile.NamedTemporaryFile(suffix='.db') as tmp:
            db = Database(tmp.name)
            sid = db.create_session('capture')
            for seq, text in ((1, 'Hello '), (2, 'world')):
                udh = self._concat_udh(7, 2, seq)
                ud, udl = self._gsm7_udh_ud(udh, text)
                db.insert_message(sid, 0.1 * seq, 'tpdu',
                                  self._deliver(0x00, ud, udl=udl))
            msgs = db.get_messages(sid)
            self.assertEqual(msgs[0]['decoded']['cmd']['tpdu']['text'], 'Hello ')
            self.assertNotIn('reassembled', msgs[0]['decoded']['cmd']['tpdu'])
            t2 = msgs[1]['decoded']['cmd']['tpdu']
            self.assertEqual(t2['text'], 'world')
            self.assertEqual(t2['reassembled']['text'], 'Hello world')

    def test_db_replay_matches_full_decode_across_resets(self):
        import tempfile
        from simtrace_analyser.database import Database
        cases = [
            ('rst asserted', 'rst', bytes.fromhex('010000'), 0, False),
            ('vcc removed', 'vcc', bytes.fromhex('000000'), 0, False),
            ('rst de-asserted', 'rst', bytes.fromhex('000100'), 0, True),
            ('vcc applied', 'vcc', bytes.fromhex('010100'), 0, True),
            ('non-card change', 'change', b'', 0, True),
            ('card-level change', 'change', b'', 1, False),
        ]
        for label, msg_type, data, flags, survives in cases:
            with self.subTest(label), \
                    tempfile.NamedTemporaryFile(suffix='.db') as tmp:
                db = Database(tmp.name)
                sid = db.create_session('capture')
                udh1 = self._concat_udh(7, 2, 1)
                udh2 = self._concat_udh(7, 2, 2)
                db.insert_message(sid, 0.1, 'tpdu',
                                  self._deliver(0x04, udh1 + b'Hello '))
                db.insert_message(sid, 0.2, msg_type, data, flags)
                db.insert_message(sid, 0.3, 'tpdu',
                                  self._deliver(0x04, udh2 + b'world'))
                full = db.get_messages(sid)
                paged = db.get_messages(sid, offset=2)
                full_t = full[-1]['decoded']['cmd']['tpdu']
                paged_t = paged[0]['decoded']['cmd']['tpdu']
                self.assertEqual(full_t.get('reassembled'),
                                 paged_t.get('reassembled'))
                if survives:
                    self.assertEqual(paged_t['reassembled']['text'],
                                     'Hello world')
                else:
                    self.assertNotIn('reassembled', paged_t)

    def test_db_get_message_is_context_aware(self):
        import tempfile
        from simtrace_analyser.database import Database
        chunks = [self.SEC_BODY[:9], self.SEC_BODY[9:18], self.SEC_BODY[18:]]
        with tempfile.NamedTemporaryFile(suffix='.db') as tmp:
            db = Database(tmp.name)
            sid = db.create_session('capture')
            for idx, chunk in enumerate(chunks, start=1):
                extra = b'\x70\x00' if idx == 1 else b''
                udh = self._concat_udh(9, 3, idx, extra)
                db.insert_message(sid, 0.1 * idx, 'tpdu',
                                  self._deliver(0x04, udh + chunk, pid=0x7F))
            msgs = db.get_messages(sid)
            last_id = msgs[-1]['id']
            single = db.get_message(last_id)
            self.assertEqual(single['id'], last_id)
            tpdu = single['decoded']['cmd']['tpdu']
            self.assertEqual(tpdu['reassembled']['parts'], 3)
            self.assertEqual(tpdu['secured']['data'], 'AABBCCDDEEFF00112233')
            self.assertIsNone(db.get_message(10 ** 9))


class TestBcdAddress(unittest.TestCase):
    def test_international(self):
        from simtrace_analyser.decode import _decode_bcd_address
        self.assertEqual(_decode_bcd_address(bytes.fromhex('912143658709')), '+1234567890')

    def test_national(self):
        from simtrace_analyser.decode import _decode_bcd_address
        self.assertEqual(_decode_bcd_address(bytes.fromhex('A12143658709')), '1234567890')

    def test_odd_digits(self):
        from simtrace_analyser.decode import _decode_bcd_address
        self.assertEqual(_decode_bcd_address(bytes.fromhex('9121436587F9')), '+123456789')


class TestProactiveDecode(unittest.TestCase):
    def test_setup_menu(self):
        r = decode_message(bytes.fromhex(
            '8012000030D02E810301250082028182050B416C6661204D6F62696C'
            '658F16808112089DB0C1C2C0BEB9BAB82F53657474696E67739000'))
        cmd = r['cmd']
        self.assertEqual(cmd['type'], 'SET UP MENU')
        self.assertEqual(cmd['title'], 'Alfa Mobile')
        self.assertEqual(cmd['items'], [{'id': 0x80, 'text': 'Настройки/Settings'}])

    def test_setup_event_list(self):
        r = decode_message(bytes.fromhex(
            '801200000FD00D810301050082028182990203129000'))
        self.assertEqual(r['cmd']['events'], ['Location status', 'Network Rejection'])

    def test_poll_interval_duration(self):
        r = decode_message(bytes.fromhex(
            '801200000FD00D8103010300820281820402011E9000'))
        self.assertEqual(r['cmd']['duration'], {'value': 30, 'unit': 'seconds'})

    def test_send_short_message_tpdu(self):
        r = decode_message(bytes.fromhex(
            '801200004AD04881030113008202818305000B3B11FF038199F90004A531'
            '494D45492038363732333130353634323832383020494D53492032353031'
            '3937373030313932373935204556454E5420319000'))
        self.assertEqual(r['cmd']['type'], 'SEND SHORT MESSAGE')
        self.assertEqual(r['cmd']['tpdu']['mti'], 'SMS-SUBMIT')
        self.assertEqual(r['cmd']['tpdu']['da'], '999')

    def test_send_short_message_rich_tpdu(self):
        r = decode_message(bytes.fromhex(
            '801200001AD01881030113008202818305000B0B0101038199F9000402'
            '48699000'))
        t = r['cmd']['tpdu']
        self.assertEqual(r['cmd']['type'], 'SEND SHORT MESSAGE')
        self.assertEqual(t['mti'], 'SMS-SUBMIT')
        self.assertEqual(t['da'], '999')
        self.assertEqual(t['pid_name'], 'SME-to-SME (implicit)')
        self.assertEqual(t['encoding'], '8-bit data')
        self.assertEqual(t['text'], 'Hi')

    def test_send_short_message_command_mo(self):
        # SEND SHORT MESSAGE is MS to SC: MTI 2 decodes as SMS-COMMAND.
        cmd_tpdu = bytes([0x02, 0x01, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00])
        inner = (bytes.fromhex('8103011300') + bytes.fromhex('82028283') +
                 bytes([0x0B, len(cmd_tpdu)]) + cmd_tpdu)
        body = bytes([0xD0, len(inner)]) + inner
        apdu = bytes([0x80, 0x12, 0x00, 0x00, len(body)]) + body + b'\x90\x00'
        r = decode_message(apdu)
        self.assertEqual(r['cat_command'], 'SEND SHORT MESSAGE')
        self.assertEqual(r['cmd']['tpdu']['mti'], 'SMS-COMMAND')
        self.assertEqual(r['cmd']['tpdu']['ct'], 1)
        self.assertEqual(r['cmd']['tpdu']['mn'], 2)

    def test_setup_menu_long_form_length(self):
        # Real Mi A1 startup trace: D0 length encoded as 0x81 0xBC (188 bytes).
        r = decode_message(bytes.fromhex(
            '80120000BFD081BC810301250082028182051580004D0065006700610046'
            '006F006E00500052004F8F100180041C0435043304300424043E043D8F18'
            '02800420043004370432043B043504470435043D0438044F8F0C03800421'
            '043F043E044004428F100480041D043E0432043E0441044204388F100580'
            '04240438043D0430043D0441044B8F1006800421043F044004300432043A'
            '04308F100780041E043104490435043D043804358F188080041A0430043B'
            '043504390434043E0441043A043E043F9000'))
        self.assertEqual(r['cat_command'], 'SET UP MENU')
        self.assertEqual(r['cmd']['title'], 'MegaFonPRO')
        self.assertEqual(r['cmd']['items'][0], {'id': 1, 'text': 'МегаФон'})


class TestAnnexA(unittest.TestCase):
    def test_gsm_default(self):
        from simtrace_analyser.decode import _decode_annex_a
        self.assertEqual(_decode_annex_a(b'Alfa Mobile'), 'Alfa Mobile')

    def test_ucs2_variant1(self):
        from simtrace_analyser.decode import _decode_annex_a
        self.assertEqual(_decode_annex_a(b'\x80' + 'Привет'.encode('utf_16_be')), 'Привет')

    def test_ucs2_variant2_base_ptr(self):
        from simtrace_analyser.decode import _decode_annex_a
        # 'Н' = U+041D, base 0x08<<7 = 0x400, offset 0x1D
        self.assertEqual(_decode_annex_a(bytes.fromhex('8101089D')), 'Н')

    def test_ucs2_variant_90(self):
        from simtrace_analyser.decode import _decode_annex_a
        self.assertEqual(_decode_annex_a(b'\x90' + 'Привет'.encode('utf_16_be')), 'Привет')

    def test_gsm7_packed(self):
        from simtrace_analyser.decode import _decode_annex_a
        self.assertEqual(_decode_annex_a(bytes.fromhex('41b6390c')), 'Alfa')


class TestPnnSpn(unittest.TestCase):
    def test_pnn_full_name(self):
        from simtrace_analyser.decode import _decode_pnn
        r = _decode_pnn(bytes.fromhex('43058441b6390c' + 'ff' * 13))
        self.assertEqual(r['full'], 'Alfa')

    def test_pnn_ucs2(self):
        from simtrace_analyser.decode import _decode_pnn
        v = b'\x90' + 'Привет'.encode('utf-16-be')
        r = _decode_pnn(b'\x43' + bytes([len(v)]) + v)
        self.assertEqual(r['full'], 'Привет')

    def test_spn_ucs2_90(self):
        from simtrace_analyser.decode import _decode_spn
        r = _decode_spn(b'\x00' + b'\x90' + 'Привет'.encode('utf-16-be'))
        self.assertEqual(r['name'], 'Привет')

    def test_spn_gsm7(self):
        from simtrace_analyser.decode import _decode_spn
        r = _decode_spn(b'\x00' + bytes.fromhex('41b6390c'))
        self.assertEqual(r['name'], 'Alfa')


class TestDcsText(unittest.TestCase):
    def test_gsm7(self):
        from simtrace_analyser.decode import _decode_dcs_text
        self.assertEqual(_decode_dcs_text(b'\x00Alfa'), 'Alfa')

    def test_ucs2(self):
        from simtrace_analyser.decode import _decode_dcs_text
        self.assertEqual(_decode_dcs_text(b'\x08' + 'OK'.encode('utf_16_be')), 'OK')

    def test_latin1(self):
        from simtrace_analyser.decode import _decode_dcs_text
        self.assertEqual(_decode_dcs_text(b'\x04caf\xe9'), 'café')


class TestAtrPps(unittest.TestCase):
    def test_atr_simple_t0_only(self):
        from simtrace_analyser.decode import _decode_atr
        # 3B 00: direct, T0=00, no interface bytes, 0 historical bytes, only T=0 → no TCK
        r = _decode_atr(bytes.fromhex('3B00'))
        self.assertEqual(r['convention'], 'direct')
        self.assertEqual(r['t0'], '00')
        self.assertEqual(r['historical_len'], 0)
        self.assertNotIn('tck', r)

    def test_atr_ta1(self):
        from simtrace_analyser.decode import _decode_atr
        # 3B 12 11 00 00: TA1=11 (Fi=1,Di=1), 2 historical bytes, T=0 → no TCK
        r = _decode_atr(bytes.fromhex('3B12110000'))
        self.assertEqual(r['convention'], 'direct')
        self.assertEqual(r['interface'][0]['name'], 'TA1')
        self.assertEqual(r['interface'][0]['f'], 372)
        self.assertEqual(r['interface'][0]['d'], 1)
        self.assertEqual(r['historical_len'], 2)
        self.assertNotIn('tck', r)

    def test_atr_data_rate_from_clk(self):
        from simtrace_analyser.decode import _decode_atr
        # TA1=11 → F=372, D=1; CLK 3.579545 MHz → 9622 bit/s, ETU 103.9 µs
        r = _decode_atr(bytes.fromhex('3B12110000'), clk_hz=3579545)
        self.assertEqual(r['clk_hz'], 3579545)
        self.assertEqual(r['data_rate'], 9622)
        self.assertEqual(r['etu_us'], 103.9)

    def test_atr_data_rate_uses_ta1_fidi(self):
        from simtrace_analyser.decode import _decode_atr
        # TA1=95 → F=512, D=16; CLK 4 MHz → 125000 bit/s, ETU 8.0 µs
        r = _decode_atr(bytes.fromhex('3B1095'), clk_hz=4000000)
        self.assertEqual(r['data_rate'], 125000)
        self.assertEqual(r['etu_us'], 8.0)

    def test_atr_data_rate_defaults_without_ta1(self):
        from simtrace_analyser.decode import _decode_atr
        # No TA1 → default F=372, D=1
        r = _decode_atr(bytes.fromhex('3B00'), clk_hz=4000000)
        self.assertEqual(r['data_rate'], 10753)
        self.assertEqual(r['etu_us'], 93.0)

    def test_atr_no_clk_no_rate(self):
        from simtrace_analyser.decode import _decode_atr
        r = _decode_atr(bytes.fromhex('3B12110000'))
        self.assertNotIn('clk_hz', r)
        self.assertNotIn('data_rate', r)
        self.assertNotIn('etu_us', r)

    def test_atr_td1_t1_has_tck(self):
        from simtrace_analyser.decode import _decode_atr
        # 3B 80 01 80 31 80 66 ... : construct T=1 with TCK
        # T0=80 → TD1 present, 0 historical; TD1=01 (T=1, no more interface); then TCK
        # bytes: 3B 80 01 xx where xx = XOR(80,01) = 81
        r = _decode_atr(bytes.fromhex('3B800181'))
        self.assertEqual(r['protocols'], ['T=1'])
        self.assertIn('tck', r)
        self.assertTrue(r['tck_valid'])
        self.assertEqual(r['tck'], '81')

    def test_atr_inverse_convention(self):
        from simtrace_analyser.decode import _decode_atr
        # Inverse: TS=3F, then inverted bytes. Take direct ATR "3B 00" and invert body.
        # Inverted 0x00 is 0x00, so ATR = 3F 00 → convention inverse, T0=00.
        r = _decode_atr(bytes.fromhex('3F00'))
        self.assertEqual(r['convention'], 'inverse')
        self.assertEqual(r['t0'], '00')

    def test_atr_historical_life_cycle(self):
        from simtrace_analyser.decode import _decode_atr
        # T0 = 0x03 (3 historical bytes).  Category '80' (the value a UICC
        # always uses, TS 102 221 §6.3.1) carries COMPACT-TLV objects; the
        # trailing '81' object is a status indicator holding the LCS
        # (ISO 7816-4 §8.1.1.3).
        r = _decode_atr(bytes.fromhex('3B03808105'))
        self.assertEqual(r['historical_len'], 3)
        self.assertEqual(r['historical']['category'], 'COMPACT-TLV objects')
        self.assertEqual(r['historical']['life_cycle'],
                         'operational state (activated)')
        self.assertEqual(r['historical']['objects'], [])

    def test_atr_historical_status_bytes(self):
        from simtrace_analyser.decode import _decode_atr
        # '82' = SW1-SW2, '83' = LCS + SW1-SW2 (ISO 7816-4 §8.1.1.3).
        r = _decode_atr(bytes.fromhex('3B0480829000'))
        self.assertEqual(r['historical']['sw'], '9000')
        r = _decode_atr(bytes.fromhex('3B058083059000'))
        self.assertEqual(r['historical']['life_cycle'],
                         'operational state (activated)')
        self.assertEqual(r['historical']['sw'], '9000')

    def test_atr_historical_status_category_00(self):
        from simtrace_analyser.decode import _decode_atr
        # Category '00': the last three bytes are the status indicator, the
        # bytes before it optional COMPACT-TLVs.
        r = _decode_atr(bytes.fromhex('3B0400059000'))
        self.assertEqual(r['historical']['category'],
                         'COMPACT-TLV objects + status indicator')
        self.assertEqual(r['historical']['life_cycle'],
                         'operational state (activated)')
        self.assertEqual(r['historical']['sw'], '9000')

    def test_atr_card_capabilities(self):
        from simtrace_analyser.decode import _decode_atr
        # A real workspace-card ATR's historical bytes: '31 E0' card service
        # data, '73 FE 21 1B' card capabilities (3 tables: selection methods
        # FE, data coding 21, 1B = card-assigned channels, 4 maximum) and
        # '66 ...' pre-issuing data.  TS 102 221 §6.3.1 pins the first two
        # objects.
        r = _decode_atr(bytes.fromhex('3B0E8031E073FE211B66D0022A761300'))
        hist = r['historical']
        self.assertEqual(hist['category'], 'COMPACT-TLV objects')
        self.assertEqual([o['tag'] for o in hist['objects']], ['3', '7', '6'])
        cs = hist['objects'][0]['card_service']
        self.assertEqual(cs['selection'], ['full DF name', 'partial DF name'])
        self.assertTrue(cs['ber_tlv_in_dir'])
        self.assertFalse(cs['ber_tlv_in_atr'])
        self.assertTrue(cs['card_with_mf'])
        caps = hist['card_capabilities']
        self.assertEqual(caps['tables'], 3)
        self.assertEqual(caps['max_channels'], 4)
        # b5/b4 declare the assignment methods the card supports (here both).
        self.assertEqual(caps['channel_assignment'],
                         ['by the card', 'by the interface device'])
        self.assertFalse(caps['command_chaining'])
        self.assertFalse(caps['extended_lc_le'])
        self.assertIn('full DF name', caps['selection_methods'])
        self.assertEqual(caps['data_coding']['write'], 'proprietary')

    def test_atr_card_capabilities_extended(self):
        from simtrace_analyser.decode import _decode_atr
        # '73 FE 21 57': y=z=t=1 → "eight or more" logical channels
        # (ISO 7816-4 Table 88) — the extended-channel capable cards.
        r = _decode_atr(bytes.fromhex('3B0E8031E073FE215766D0022A761300'))
        caps = r['historical']['card_capabilities']
        self.assertEqual(caps['max_channels'], '8 or more')
        self.assertEqual(caps['channel_assignment'], ['by the card'])
        self.assertTrue(caps['extended_lc_le'])

    def test_atr_historical_reserved_and_proprietary(self):
        from simtrace_analyser.decode import _decode_atr
        r = _decode_atr(bytes.fromhex('3B018F'))
        self.assertEqual(r['historical']['category'],
                         'reserved (ISO 7816-4)')
        r = _decode_atr(bytes.fromhex('3B01A0'))
        self.assertEqual(r['historical']['category'], 'proprietary')
        r = _decode_atr(bytes.fromhex('3B021001'))
        self.assertEqual(r['historical']['category'], 'DIR data reference')
        self.assertEqual(r['historical']['dir_reference'], '01')

    def test_manage_channel_response(self):
        # MANAGE CHANNEL open: the card returns the assigned channel as the
        # response data byte (ISO 7816-4 §7.1.5); a close carries none.
        from simtrace_analyser.decode import decode_message
        r = decode_message(bytes.fromhex('0070000001019110'))
        self.assertEqual(r['p1']['name'], 'Open channel')
        self.assertEqual(r['response'], {'channel': 1})
        r = decode_message(bytes.fromhex('0070000001029000'))
        self.assertEqual(r['response'], {'channel': 2})
        r = decode_message(bytes.fromhex('00708002009000'))
        self.assertEqual(r['p1']['name'], 'Close channel')
        self.assertNotIn('response', r)
        # The extended channels are assigned the same way (1-19).
        r = decode_message(bytes.fromhex('0070000001139000'))
        self.assertEqual(r['response'], {'channel': 0x13})

    def test_atr_t15_is_pps_capability(self):
        from simtrace_analyser.decode import _decode_atr
        # Real UICC ATR: T0=9F (TA1+TD1, 15 hist bytes), TA1=95, TD1=80 (T=0),
        # TD2=1F (T=15 → PPS capability), TA3=C7 (clock stop + classes A/B/C).
        r = _decode_atr(bytes.fromhex('3B9F95801FC78031E073FE21136364035B83079000F7'))
        self.assertEqual(r['protocols'], ['T=0'])
        self.assertTrue(r['pps'])
        ta3 = r['interface'][1]
        self.assertEqual(ta3['name'], 'TA3')
        self.assertEqual(ta3['clock_stop'], 'no preference')
        self.assertEqual(ta3['classes'], ['A', 'B', 'C'])
        self.assertTrue(r['tck_valid'])

    def test_pps(self):
        from simtrace_analyser.decode import _decode_pps
        # FF 10 11 xx: PPS0=10 (T=0, PPS1 present), PPS1=11 (Fi=1,Di=1), PCK=XOR(FF,10,11)=FE
        r = _decode_pps(bytes.fromhex('FF1011FE'))
        self.assertEqual(r['protocol'], 'T=0')
        self.assertEqual(r['fi_di']['f'], 372)
        self.assertEqual(r['fi_di']['d'], 1)
        self.assertTrue(r['pck_valid'])
        self.assertEqual(r['pck'], 'FE')


class TestPacketSummaries(unittest.TestCase):
    """APDU-list descriptions for ATR/PPS/RST/VCC packets."""

    def _dec(self, hexstr, kind, clk_hz=None):
        from simtrace_analyser.decode import decode_sniff_msg
        return decode_sniff_msg(bytes.fromhex(hexstr), kind, clk_hz=clk_hz)

    def test_atr_simple(self):
        self.assertEqual(self._dec('3B00', 'atr')['summary'], 'T=0')

    def test_atr_ta1(self):
        self.assertEqual(self._dec('3B12110000', 'atr')['summary'],
                         'T=0 \u00b7 F=372, D=1, F/D=372')

    def test_atr_classes_and_data_rate(self):
        r = self._dec('3B9F95801FC78031E073FE21136364035B83079000F7', 'atr',
                      clk_hz=3582090)
        self.assertEqual(
            r['summary'],
            'T=0 \u00b7 F=512, D=16, F/D=32 \u00b7 classes A, B, C \u00b7 111940 bit/s')

    def test_atr_unparsed_has_no_summary(self):
        self.assertIsNone(self._dec('3B', 'atr')['summary'])

    def test_pps_summary(self):
        self.assertEqual(self._dec('FF10957A', 'pps')['summary'],
                         'T=0 \u00b7 F=512, D=16, F/D=32')

    def test_rst_clk_summary(self):
        self.assertEqual(self._dec('0001010036A88A', 'rst')['summary'],
                         'CLK 3.582 MHz')

    def test_rst_without_clk_has_no_summary(self):
        self.assertIsNone(self._dec('010000', 'rst').get('summary'))

    def test_vcc_has_no_summary(self):
        self.assertIsNone(self._dec('010100', 'vcc').get('summary'))


class TestTerminalProfile(unittest.TestCase):
    """TERMINAL PROFILE device characteristics (regression anchors from
    projects/docs/TERMINAL_PROFILE.md §10)."""

    def _dec(self, profile_hex):
        data = bytes.fromhex(profile_hex)
        raw = '80100000%02x' % len(data) + profile_hex + '9000'
        return decode_message(bytes.fromhex(raw))

    def test_xiaomi_mi_a1(self):
        r = self._dec('FFFFFFFF7F9F00DFFF03021FE2000000C3FB0007041178'
                      '00710100000038428003')
        tp = r['tp']
        self.assertEqual(r['body']['label'], 'Profile')
        self.assertTrue(tp['bip'])
        self.assertEqual(tp['bip_channels'], 7)
        self.assertEqual(tp['bip_bearers'], ['GPRS'])
        self.assertEqual(tp['bip_transports'],
                         ['TCP client, remote', 'UDP client, remote'])
        self.assertTrue(tp['hsdpa'])
        self.assertTrue(tp['eutran'])
        self.assertEqual(tp['generation'], '3G/4G')
        self.assertTrue(tp['utran_ps'])
        self.assertEqual(tp['standards'], '3GPP + CDMA')
        self.assertEqual(tp['summary'], '3G/4G \u00b7 BIP')
        self.assertEqual(r['summary'], '3G/4G \u00b7 BIP')

    def test_quectel_gsm_module(self):
        r = self._dec('FFFFFFFF7F1F007FFF00001F230811060700')
        tp = r['tp']
        self.assertTrue(tp['bip'])
        self.assertEqual(tp['bip_channels'], 1)
        self.assertEqual(tp['bip_bearers'], ['CSD', 'GPRS'])
        self.assertNotIn('generation', tp)
        self.assertEqual(tp['summary'], 'BIP')

    def test_huawei_e173_underdeclared(self):
        # The E173 is a 3G modem yet leaves E-UTRAN/HSDPA clear — the TP
        # must not be read as "2G".
        r = self._dec('2965D7E11F90001FD50000000000000000E00000')
        tp = r['tp']
        self.assertIs(tp['bip'], False)
        self.assertNotIn('generation', tp)
        self.assertEqual(tp['standards'], '3GPP')
        self.assertEqual(tp['summary'], 'no BIP')

    def test_nokia_7210(self):
        r = self._dec('FFFFFFFF7F3F00DFFF00001FE28A0D0203290000020040')
        tp = r['tp']
        self.assertTrue(tp['bip'])
        self.assertEqual(tp['bip_channels'], 7)
        self.assertEqual(tp['screen_h'], 10)
        self.assertEqual(tp['screen_w'], 13)
        self.assertNotIn('device_class', tp)
        self.assertEqual(tp['summary'], 'BIP')

    def test_declared_headless_modem(self):
        # byte 14 b6 (0x20) = no display capability (class ND).
        r = self._dec('FFFFFFFF7F9F00DFFF03021F00' + '20' + '00' * 6)
        tp = r['tp']
        self.assertEqual(tp['device_class'], 'modem')
        self.assertIn('declared', tp['class_reason'])
        self.assertIn('no display', tp['class_reason'])
        self.assertEqual(tp['summary'], 'modem \u00b7 BIP')

    def test_handset_class(self):
        r = self._dec('FFFFFFFF7F9F00DFFF03021FE208110000')
        tp = r['tp']
        self.assertEqual(tp['device_class'], 'handset')
        self.assertIn('screen 8\u00d717', tp['class_reason'])
        self.assertEqual(tp['summary'], 'handset \u00b7 BIP')


class TestTerminalCapability(unittest.TestCase):
    """TERMINAL CAPABILITY (TS 102 221 §11.1.19) — real samples captured
    from the local trace sessions (49/55/58/61/206/208)."""

    def _dec(self, body_hex):
        raw = '80AA0000%02x%s9000' % (len(body_hex) // 2, body_hex)
        return decode_message(bytes.fromhex(raw))

    def test_power_supply(self):
        # A9 0A 80 03 04 3C FF 81 00 82 01 00 — class C, 60 mA, clock n/a.
        r = self._dec('A90A8003043CFF8100820100')
        self.assertEqual(r['body']['label'], 'Terminal capability template (A9)')
        ps = r['cmd']['power_supply']
        self.assertEqual(ps['classes'], ['C'])
        self.assertEqual(ps['class_raw'], 0x04)
        self.assertEqual(ps['max_current_ma'], 60)
        self.assertIsNone(ps['clock_mhz'])
        self.assertTrue(r['cmd']['extended_channels'])
        self.assertEqual(r['cmd']['interfaces'], [])
        self.assertEqual(r['summary'],
                         'Class C \u00b7 60 mA \u00b7 CLK n/a \u00b7 extended channels')

    def test_interfaces_and_euicc(self):
        # A9 08 81 00 82 01 01 83 01 87 — UICC-CLF + SGP.22 LPA functions
        # (b8 is an RFU bit and must not affect the function list).
        r = self._dec('A9088100820101830187')
        cmd = r['cmd']
        self.assertNotIn('power_supply', cmd)
        self.assertEqual(cmd['interfaces'], ['UICC-CLF'])
        self.assertEqual(cmd['euicc_sgp22']['raw'], '87')
        self.assertEqual(cmd['euicc_sgp22']['functions'], ['LUId', 'LPDd', 'LDSd'])
        self.assertEqual(r['summary'],
                         'extended channels \u00b7 UICC-CLF \u00b7 '
                         'eUICC: LUId, LPDd, LDSd')

    def test_interfaces_only(self):
        # A9 05 81 00 82 01 01 — phones that omit the power supply TLV.
        r = self._dec('A9058100820101')
        self.assertNotIn('power_supply', r['cmd'])
        self.assertEqual(r['summary'], 'extended channels \u00b7 UICC-CLF')

    def test_extended_channels_nonzero_length(self):
        # A UICC shall interpret any length as zero (TS 102 221 §11.1.19.2.2).
        r = self._dec('A906810100820101')
        self.assertTrue(r['cmd']['extended_channels'])
        self.assertEqual(r['cmd']['extended_channels_raw'], '00')

    def test_private_tlv_preserved(self):
        # Unknown/private TLV ('DD') inside the A9 template must survive.
        r = self._dec('A9088100820101DD017F')
        self.assertEqual(r['cmd']['raw_tlv'], [{'tag': 'DD', 'value': '7F'}])
        self.assertEqual(r['summary'], 'extended channels \u00b7 UICC-CLF')

    def test_no_a9_template(self):
        # Command data without the A9 template stays undecoded (no crash).
        r = self._dec('8003043CFF')
        self.assertNotIn('cmd', r)


class TestSummary(unittest.TestCase):
    def test_select_path_from_mf(self):
        r = decode_message(bytes.fromhex('a0a40804022fe29000'))
        self.assertEqual(r['summary'], 'Path from MF: 2FE2 (EF_ICCID), Return FCI template')

    def test_select_by_file_id(self):
        r = decode_message(bytes.fromhex('a0a40000023f009000'))
        self.assertEqual(r['summary'], 'DF/EF/MF by file ID: 3F00 (MF)')

    def test_read_record(self):
        r = decode_message(bytes.fromhex('a0b2010400'))
        self.assertEqual(r['summary'], 'Record number: 1, absolute mode (record number in P1)')

    def test_verify_pin_no_leak(self):
        # VERIFY PIN with P2 = 0x01 (PIN Appl 1): the PIN value must not leak.
        r = decode_message(bytes.fromhex('0020000108' + '12' * 8))
        self.assertEqual(r['summary'], 'PIN Appl 1')
        self.assertNotIn('12', r['summary'])

    def test_fetch_setup_menu(self):
        r = decode_message(bytes.fromhex(
            '8012000030D02E810301250082028182050B416C6661204D6F62696C'
            '658F16808112089DB0C1C2C0BEB9BAB82F53657474696E67739000'))
        self.assertEqual(r['summary'], 'Alfa Mobile, 1 item')

    def test_envelope_sms_pp(self):
        r = decode_message(bytes.fromhex(
            '80C2000022D120020283810607919740430900F40B1104038154F50004'
            '628021410300210248699000'))
        self.assertEqual(r['summary'], 'SMSC +79043490004, SMS-DELIVER from 455 «Hi»')

    def test_terminal_response(self):
        r = decode_message(bytes.fromhex(
            '80140000108103010300020282810301000402011E9000'))
        self.assertEqual(r['summary'], '→ POLL INTERVAL, Command performed successfully')

    def test_get_response_for(self):
        r = decode_message(bytes.fromhex('a0c000000f'),
                           prev={'ins_name': 'SELECT', 'sw1': '61'})
        self.assertEqual(r['summary'], 'response for SELECT')


class TestSelectPath(unittest.TestCase):
    def test_path_adf_alias(self):
        # 7FFF = current ADF; 6F05 after it → EF_LI (USIM).
        r = decode_message(bytes.fromhex('a0a40804047fff6f059000'))
        self.assertEqual(r['body']['note'], 'current ADF/EF_LI')
        self.assertEqual(r['summary'],
                         'Path from MF: 7FFF6F05 (current ADF/EF_LI), Return FCI template')

    def test_path_full(self):
        r = decode_message(bytes.fromhex('a0a40804067f107f206f079000'))
        self.assertEqual(r['body']['note'], 'DF_TELECOM/DF_GSM/EF_IMSI')

    def test_path_current_df(self):
        # P1 = 0x09 → 'Path from current DF' (no 7FFF/3F00 prefix).
        r = decode_message(bytes.fromhex('a0a40904046f076f049000'))
        self.assertEqual(r['p1']['name'], 'Path from current DF')
        self.assertEqual(r['body']['note'], 'EF_IMSI/EF_IMPU')

    def test_path_isim_adf_alias(self):
        # 7FFF 6F04 → EF_IMPU (ISIM).
        r = decode_message(bytes.fromhex('a0a40804047fff6f049000'))
        self.assertEqual(r['body']['note'], 'current ADF/EF_IMPU')

    def test_path_df_child(self):
        # 7FFF 5F3B 4F20 → current ADF / DF_GSM_ACCESS / EF_Kc.
        r = decode_message(bytes.fromhex('a0a40804067fff5f3b4f209000'))
        self.assertEqual(r['body']['note'], 'current ADF/DF_GSM_ACCESS/EF_Kc')

    def test_path_df_child_disambiguates_fid(self):
        # 7F10 5F3B 4F47 → DF_TELECOM / DF_MULTIMEDIA / EF_MML (5F3B is
        # DF_MULTIMEDIA here, not DF_GSM_ACCESS).
        r = decode_message(bytes.fromhex('a0a40804067f105f3b4f479000'))
        self.assertEqual(r['body']['note'], 'DF_TELECOM/DF_MULTIMEDIA/EF_MML')

    def test_path_phonebook(self):
        r = decode_message(bytes.fromhex('a0a40804067f105f3a4f229000'))
        self.assertEqual(r['body']['note'], 'DF_TELECOM/DF_PHONEBOOK/EF_PSC')

    def test_path_5gs(self):
        r = decode_message(bytes.fromhex('a0a40804067fff5fc04f019000'))
        self.assertEqual(r['body']['note'], 'current ADF/DF_5GS/EF_5GS3GPPLOCI')


class TestFileDecoders(unittest.TestCase):
    def test_imsi(self):
        from simtrace_analyser.decode import _decode_file_data
        f = _decode_file_data('6f07', bytes.fromhex('082905102143658709'))
        self.assertEqual(f['imsi'], '250011234567890')

    def test_imsi_real_card(self):
        # Real capture (Mi A1): 08 length byte + 8 bytes, first nibble is the
        # TS 24.008 type+parity indicator (9 = IMSI, odd).
        from simtrace_analyser.decode import _decode_file_data
        f = _decode_file_data('6f07', bytes.fromhex('082905917700917259'))
        self.assertEqual(f['imsi'], '250197700192795')

    def test_iccid(self):
        from simtrace_analyser.decode import _decode_file_data
        f = _decode_file_data('2fe2', bytes.fromhex('98891020000000460012'))
        self.assertEqual(f['iccid'], '89980102000000640021')

    def test_li(self):
        from simtrace_analyser.decode import _decode_file_data
        f = _decode_file_data('6f05', b'enru')
        self.assertEqual(f['languages'], ['en', 'ru'])

    def test_ef_impu_empty_record(self):
        # EF_IMPU record that is an unused identity: tag 0x80, zero-length
        # value, FF erase filler. Must be reported empty, NOT decoded as text.
        from simtrace_analyser.decode import _decode_file_data
        f = _decode_file_data('6f04', bytes.fromhex('8000' + 'ff' * 73))
        self.assertIn('empty', f)
        self.assertNotIn('text', f)

    def test_ef_impu_all_ff(self):
        from simtrace_analyser.decode import _decode_file_data
        f = _decode_file_data('6f04', b'\xff' * 75)
        self.assertIn('empty', f)

    def test_ef_impu_sip_uri(self):
        from simtrace_analyser.decode import _decode_file_data
        payload = b'\x80' + bytes([len(b'sip:alice@example.com')]) + b'sip:alice@example.com'
        f = _decode_file_data('6f04', payload)
        self.assertEqual(f.get('text'), 'sip:alice@example.com')

    def test_ef_impu_lone_tag(self):
        # A record containing only the identity tag (no length/value) is empty.
        from simtrace_analyser.decode import _decode_file_data
        f = _decode_file_data('6f04', b'\x80')
        self.assertIn('empty', f)

    def test_adn(self):
        from simtrace_analyser.decode import _decode_file_data
        f = _decode_file_data('6f3a', bytes.fromhex(
            '42204841203120536963FFFFFFFFFFFF06810628560810FFFFFFFFFFFFFF'))
        self.assertEqual(f['name'], 'B HA 1 Sic')
        self.assertEqual(f['number'], '6082658001')

    def test_adn_ber_tlv_fallback(self):
        # Non-ADN data (BER-TLV) must not be decoded as a name/number.
        from simtrace_analyser.decode import _decode_file_data
        raw = bytes.fromhex(
            'A0348001078120E823FF53C3E271754A644ED63DEFCF24A916387E3C585F'
            '0820CF3E27841852F7820400000000830400000000840102'
            'FFFFFFFFFFFFFFFFFFFFFFFFFFFF')
        f = _decode_file_data('6fc7', raw)
        self.assertNotIn('name', f)
        self.assertIn('raw', f)

    def test_ust(self):
        from simtrace_analyser.decode import _decode_file_data
        f = _decode_file_data('6f38', bytes.fromhex('07'))
        self.assertEqual([s['n'] for s in f['services']], [1, 2, 3])
        self.assertEqual(f['services'][0]['name'], 'Local Phone Book')

    def test_plmn_list(self):
        from simtrace_analyser.decode import _decode_file_data
        f = _decode_file_data('6f30', bytes.fromhex('42f095'))
        self.assertEqual(len(f['plmns']), 1)
        self.assertIn('mcc', f['plmns'][0])
        self.assertIn('mnc', f['plmns'][0])

    def test_dir(self):
        from simtrace_analyser.decode import _decode_file_data
        f = _decode_file_data('2f00', bytes.fromhex(
            '612b4f10a0000000871002fffff00189000001ff50074d656761466f6e'
            '730ea00c80011781025f408203454150ffffffffffffffffffffffffffffffffffffff'))
        self.assertEqual(f['applications'][0]['label'], 'MegaFon')
        self.assertEqual(f['applications'][0]['aid'], 'A0000000871002FFFFF00189000001FF')
        eap = f['applications'][0]['eap']
        self.assertEqual(eap['eap_types'], ['EAP-AKA'])
        self.assertEqual(eap['dfs'], ['5f40'])
        self.assertEqual(eap['label'], 'EAP')

    def test_nai_empty_record(self):
        from simtrace_analyser.decode import _decode_file_data
        # Unused ISIM record (all FF) must be 'empty', not garbage text.
        f = _decode_file_data('6f04', b'\xff' * 75)
        self.assertTrue(f['empty'])
        self.assertNotIn('text', f)

    def test_nai(self):
        from simtrace_analyser.decode import _decode_file_data
        f = _decode_file_data('6f04', bytes.fromhex(
            '80357369703a32353030323639333537373333363840696d732e6d6e63'
            '3030322e6d63633235302e336770706e6574776f726b2e6f7267'))
        self.assertEqual(f['text'], 'sip:250026935773368@ims.mnc002.mcc250.3gppnetwork.org')

    def test_plmn_wact(self):
        from simtrace_analyser.decode import _decode_file_data
        # TS 51.011 §10.3.35: 5-byte entries (3 PLMN + 2 access tech).
        f = _decode_file_data('6f60', bytes.fromhex('52f020400052f0208000'))
        self.assertEqual(f['plmns'][0]['mcc'], '250')
        self.assertEqual(f['plmns'][0]['mnc'], '02')
        self.assertEqual(f['plmns'][0]['access_tech'], 'E-UTRAN NB-S1, E-UTRAN WB-S1')
        self.assertEqual(f['plmns'][1]['access_tech'], 'UTRAN')

    def test_sms_record(self):
        from simtrace_analyser.decode import _decode_file_data
        # status 0x07 (MO, to be sent) + empty SMSC (len 0) + SMS-SUBMIT TPDU
        rec = bytes.fromhex('0700') + bytes.fromhex('01ff038199f90004024869')
        f = _decode_file_data('6f3c', rec)
        self.assertEqual(f['direction'], 'MO')
        self.assertEqual(f['status'], 'message to be sent')
        self.assertEqual(f['tpdu']['mti'], 'SMS-SUBMIT')
        self.assertEqual(f['tpdu']['da'], '999')
        self.assertEqual(f['tpdu']['text'], 'Hi')

    def test_sms_record_direction_drives_mti2(self):
        from simtrace_analyser.decode import _decode_file_data
        # Status 0x01 (MT, message read) + SMS-STATUS-REPORT (MTI 2).
        status_tpdu = bytes.fromhex('02070000') + b'\x00' * 7 + b'\x00' * 7 + b'\x00'
        f = _decode_file_data('6f3c', bytes([0x01, 0x00]) + status_tpdu)
        self.assertEqual(f['direction'], 'MT')
        self.assertEqual(f['tpdu']['mti'], 'SMS-STATUS-REPORT')
        # Status 0x07 (MO, message to be sent) + SMS-COMMAND (MTI 2).
        cmd_tpdu = bytes([0x02, 0x01, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00])
        f = _decode_file_data('6f3c', bytes([0x07, 0x00]) + cmd_tpdu)
        self.assertEqual(f['direction'], 'MO')
        self.assertEqual(f['tpdu']['mti'], 'SMS-COMMAND')
        self.assertEqual(f['tpdu']['ct'], 1)

    def test_loci(self):
        from simtrace_analyser.decode import _decode_file_data
        # EF_LOCI (11 bytes): TMSI 4 + LAI 5 + TMSI_TIME 1 + status 1.
        f = _decode_file_data('6f7e', bytes.fromhex('1e731e5752f09969c50000'))
        self.assertEqual(f['tmsi'], '1E731E57')
        self.assertEqual(f['mcc'], '250')
        self.assertEqual(f['mnc'], '99')
        self.assertEqual(f['lac'], '0x69C5')
        self.assertEqual(f['location_update_status'], '0x00')

    def test_epsloci(self):
        from simtrace_analyser.decode import _decode_file_data
        # EF_EPSLOCI (18 bytes): GUTI 12 + TAI 5 + status 1.
        f = _decode_file_data('6fe3', bytes.fromhex('0bf652f0998001b0fb91192652f0991d9900'))
        self.assertEqual(f['guti'], '0BF652F0998001B0FB911926')
        self.assertEqual(f['eps_update_status'], '0x00')

    def test_psloci(self):
        from simtrace_analyser.decode import _decode_file_data
        # EF_PSLOCI (14 bytes): P-TMSI 4 + sig 3 + RAI 6 + status 1.
        f = _decode_file_data('6f73', bytes.fromhex('1111111122222252f0991d990001'))
        self.assertEqual(f['p_tmsi'], '11111111')
        self.assertEqual(f['p_tmsi_signature'], '222222')
        self.assertEqual(f['mcc'], '250')
        self.assertEqual(f['mnc'], '99')
        self.assertEqual(f['lac'], '0x1D99')
        self.assertEqual(f['rac'], '0x00')
        self.assertEqual(f['update_status'], '0x01')

    def test_epsnsc(self):
        from simtrace_analyser.decode import _decode_file_data
        # EF_EPSNSC record: A0 { 80 KSI_ASME, 81 K_ASME, 82/83 NAS counts, 84 algos }.
        f = _decode_file_data('6fe4', bytes.fromhex(
            'a0188001018104aabbccdd820400000003830400000004840102'))
        self.assertEqual(f['ksi_asme'], '01')
        self.assertEqual(f['k_asme'], 'AABBCCDD')
        self.assertEqual(f['uplink_nas_count'], 3)
        self.assertEqual(f['downlink_nas_count'], 4)
        self.assertEqual(f['nas_algorithms'], '02')

    def test_read_binary_direct(self):
        # SELECT EF_IMSI then READ BINARY → file decoded in body.
        r = decode_message(bytes.fromhex('00b0000009') +
                           bytes.fromhex('082905102143658709') + bytes.fromhex('9000'),
                           prev={'sel': {'fid': '6f07', 'name': 'EF_IMSI'}})
        self.assertEqual(r['file']['imsi'], '250011234567890')
        self.assertIn('IMSI 250011234567890', r['summary'])

    def test_read_binary_offset_skip(self):
        # Non-zero offset: content decode is skipped (data starts mid-file)
        # but the operation is still attributed to the selected file.
        r = decode_message(bytes.fromhex('00b00100') +
                           bytes.fromhex('082905102143658709') + bytes.fromhex('9000'),
                           prev={'sel': {'fid': '6f07'}})
        self.assertEqual(r['file'], {'fid': '6f07', 'ef': 'EF_IMSI'})
        self.assertNotIn('imsi', r['file'])

    def test_read_binary_offset_form(self):
        # b8 of P1 = 0 → offset = b7..b1 << 8 | P2.
        r = decode_message(bytes.fromhex('00b0010000'), prev=None)
        self.assertEqual(r['p1p2'], {'value': 0x0100, 'offset': 256})
        self.assertIn('Offset: 0x0100', r['summary'])

    def test_read_binary_sfi_form(self):
        # b8 of P1 = 1 → SFI referencing: SFI = b5..b1, P2 = offset.
        r = decode_message(bytes.fromhex('00d68b000b') +
                           bytes.fromhex('0000000000000000000000') + bytes.fromhex('9000'),
                           prev=None)
        self.assertEqual(r['p1p2'], {'value': 0x8B00, 'sfi': 11, 'offset': 0})
        self.assertIn('SFI 11', r['summary'])
        self.assertNotIn('offset 0', r['summary'])

    def test_read_binary_sfi_offset(self):
        # SFI referencing with a non-zero offset (P2 = 5).
        r = decode_message(bytes.fromhex('00b08b0500'), prev=None)
        self.assertEqual(r['p1p2'], {'value': 0x8B05, 'sfi': 11, 'offset': 5})
        self.assertIn('SFI 11, offset 5', r['summary'])

    def test_read_via_get_response(self):
        iccid = bytes.fromhex('98891020000000460012')
        gr = bytes.fromhex('00c00000') + bytes([len(iccid)]) + iccid + bytes.fromhex('9000')
        r = decode_message(gr, prev={'ins': 0xB0, 'ins_name': 'READ BINARY', 'sw1': '61',
                                     'sel': {'fid': '2fe2'}, 'file_ok': True})
        self.assertEqual(r['file']['iccid'], '89980102000000640021')

    def test_get_response_file_ok_false(self):
        iccid = bytes.fromhex('98891020000000460012')
        gr = bytes.fromhex('00c00000') + bytes([len(iccid)]) + iccid + bytes.fromhex('9000')
        r = decode_message(gr, prev={'ins': 0xB0, 'ins_name': 'READ BINARY', 'sw1': '61',
                                     'sel': {'fid': '2fe2'}, 'file_ok': False})
        self.assertNotIn('file', r)

    def test_search_record_numbers(self):
        # SEARCH RECORD returns 61xx; GET RESPONSE carries the record numbers.
        numbers = bytes(range(3, 21))  # 3..20
        gr = bytes.fromhex('00c00000') + bytes([len(numbers)]) + numbers + bytes.fromhex('9000')
        r = decode_message(gr, prev={'ins': 0xA2, 'ins_name': 'SEARCH RECORD', 'sw1': '61',
                                     'sel': {'fid': '6f3a'}, 'file_ok': True})
        self.assertEqual(r['file']['record_numbers'], list(range(3, 21)))
        self.assertIn('18 record(s)', r['summary'])

    def test_select_target_fid(self):
        from simtrace_analyser.decode import select_target_fid
        self.assertEqual(select_target_fid({'p1': {'raw': '00'}, 'body': {'hex': '6f07'}}), '6f07')
        self.assertEqual(select_target_fid({'p1': {'raw': '08'}, 'body': {'hex': '7fff6f05'}}), '6f05')
        self.assertIsNone(select_target_fid({'p1': {'raw': '04'}, 'body': {'hex': 'a0000000871002'}}))
        self.assertIsNone(select_target_fid({'p1': {'raw': '08'}, 'body': {'hex': '7fff'}}))


class TestSelectionTracking(unittest.TestCase):
    def test_bad_fcs_roundtrip(self):
        # GSMTAP BAD_FCS flag stored via insert_message must surface as a
        # decode error in the DB → frontend path (not just the direct call).
        import tempfile
        from simtrace_analyser.database import Database
        from simtrace2_pysniff.gsmtap import GSMTAP_FLAG_BAD_FCS
        with tempfile.NamedTemporaryFile(suffix='.db') as tmp:
            db = Database(tmp.name)
            sid = db.create_session('capture')
            db.insert_message(sid, 0.1, 'tpdu', bytes.fromhex('80f2000000'),
                              GSMTAP_FLAG_BAD_FCS)
            msgs = db.get_messages(sid)
            self.assertIn('bad FCS (desynced)', msgs[0]['decoded']['errors'])

    def test_select_then_read(self):
        import tempfile
        from simtrace_analyser.database import Database
        with tempfile.NamedTemporaryFile(suffix='.db') as tmp:
            db = Database(tmp.name)
            sid = db.create_session('capture')
            db.insert_message(sid, 0.0, 'atr', b'\x3b\x00')
            db.insert_message(sid, 0.1, 'tpdu', bytes.fromhex('a0a40804047fff6f079000'))
            db.insert_message(sid, 0.2, 'tpdu',
                              bytes.fromhex('00b0000009') + bytes.fromhex('082905102143658709') + bytes.fromhex('9000'))
            msgs = db.get_messages(sid)
            read = msgs[2]
            self.assertEqual(read['decoded']['file']['imsi'], '250011234567890')

    def test_atr_resets_selection(self):
        import tempfile
        from simtrace_analyser.database import Database
        with tempfile.NamedTemporaryFile(suffix='.db') as tmp:
            db = Database(tmp.name)
            sid = db.create_session('capture')
            db.insert_message(sid, 0.0, 'tpdu', bytes.fromhex('a0a40804047fff6f079000'))
            db.insert_message(sid, 0.1, 'atr', b'\x3b\x00')
            db.insert_message(sid, 0.2, 'tpdu',
                              bytes.fromhex('00b0000009') + bytes.fromhex('082905102143658709') + bytes.fromhex('9000'))
            msgs = db.get_messages(sid)
            self.assertNotIn('file', msgs[2]['decoded'])

    def test_timeout_wt_keeps_selection(self):
        # A waiting-time timeout interrupts one TPDU but the card stays
        # selected, so the selection must not be reset.
        import tempfile
        from simtrace_analyser.database import Database
        with tempfile.NamedTemporaryFile(suffix='.db') as tmp:
            db = Database(tmp.name)
            sid = db.create_session('capture')
            db.insert_message(sid, 0.0, 'tpdu', bytes.fromhex('a0a40804047fff6f079000'))
            db.insert_message(sid, 0.1, 'change', b'', 1 << 4)  # TIMEOUT_WT
            db.insert_message(sid, 0.2, 'tpdu',
                              bytes.fromhex('00b0000009') + bytes.fromhex('082905102143658709') + bytes.fromhex('9000'))
            msgs = db.get_messages(sid)
            self.assertEqual(msgs[2]['decoded']['file']['imsi'], '250011234567890')

    def test_reset_assert_resets_selection(self):
        import tempfile
        from simtrace_analyser.database import Database
        with tempfile.NamedTemporaryFile(suffix='.db') as tmp:
            db = Database(tmp.name)
            sid = db.create_session('capture')
            db.insert_message(sid, 0.0, 'tpdu', bytes.fromhex('a0a40804047fff6f079000'))
            db.insert_message(sid, 0.1, 'change', b'', 1 << 2)  # RESET_ASSERT
            db.insert_message(sid, 0.2, 'tpdu',
                              bytes.fromhex('00b0000009') + bytes.fromhex('082905102143658709') + bytes.fromhex('9000'))
            msgs = db.get_messages(sid)
            self.assertNotIn('file', msgs[2]['decoded'])

    def test_gap_resets_selection(self):
        # A capture gap (device disconnected/reconnected) means messages may
        # have been missed, so the selection must be reset.
        import tempfile
        from simtrace_analyser.database import Database
        with tempfile.NamedTemporaryFile(suffix='.db') as tmp:
            db = Database(tmp.name)
            sid = db.create_session('capture')
            db.insert_message(sid, 0.0, 'tpdu', bytes.fromhex('a0a40804047fff6f079000'))
            db.insert_message(sid, 0.1, 'gap', b'', 0)
            db.insert_message(sid, 0.2, 'tpdu',
                              bytes.fromhex('00b0000009') + bytes.fromhex('082905102143658709') + bytes.fromhex('9000'))
            msgs = db.get_messages(sid)
            self.assertNotIn('file', msgs[2]['decoded'])

    def test_failed_select_keeps_selection(self):
        # A SELECT that fails (6A82) must not change the current file.
        import tempfile
        from simtrace_analyser.database import Database
        with tempfile.NamedTemporaryFile(suffix='.db') as tmp:
            db = Database(tmp.name)
            sid = db.create_session('capture')
            db.insert_message(sid, 0.0, 'tpdu', bytes.fromhex('a0a40804047fff6f079000'))
            db.insert_message(sid, 0.1, 'tpdu', bytes.fromhex('a0a40804047fff6f136a82'))
            db.insert_message(sid, 0.2, 'tpdu',
                              bytes.fromhex('00b0000009') + bytes.fromhex('082905102143658709') + bytes.fromhex('9000'))
            msgs = db.get_messages(sid)
            read = msgs[2]
            self.assertEqual(read['decoded']['file']['imsi'], '250011234567890')

    def test_record_op_on_transparent_is_stale(self):
        # SELECT a transparent EF, then READ RECORD → selection is stale, so
        # we must not decode garbage.
        import tempfile
        from simtrace_analyser.database import Database
        with tempfile.NamedTemporaryFile(suffix='.db') as tmp:
            db = Database(tmp.name)
            sid = db.create_session('capture')
            db.insert_message(sid, 0.0, 'tpdu', bytes.fromhex('a0a40804047fff6f056123'))
            db.insert_message(sid, 0.1, 'tpdu',
                              bytes.fromhex('00c000000a') + bytes.fromhex('62088202012183026f05') + bytes.fromhex('9000'))
            db.insert_message(sid, 0.2, 'tpdu',
                              bytes.fromhex('00b2010408') + bytes.fromhex('800101a010a4068301019501') + bytes.fromhex('9000'))
            msgs = db.get_messages(sid)
            read = msgs[2]
            self.assertTrue(read['decoded']['file']['stale'])

    def test_sfi_update_resolves_eps_loci(self):
        # SFI referencing must resolve the target EF (EF_EPSLOCI), not the
        # last-selected file.
        import tempfile
        from simtrace_analyser.database import Database
        with tempfile.NamedTemporaryFile(suffix='.db') as tmp:
            db = Database(tmp.name)
            sid = db.create_session('capture')
            db.insert_message(sid, 0.0, 'atr', b'\x3b\x00')
            db.insert_message(sid, 0.1, 'tpdu', bytes.fromhex('00a40804027fff612a'))
            db.insert_message(sid, 0.2, 'tpdu',
                              bytes.fromhex('00d69e0012') +
                              bytes.fromhex('0bf652f0998001b0fb91192652f0991d9900') +
                              bytes.fromhex('9000'))
            msgs = db.get_messages(sid)
            up = msgs[2]
            self.assertEqual(up['decoded']['file']['ef'], 'EF_EPSLOCI')
            self.assertEqual(up['decoded']['file']['guti'], '0BF652F0998001B0FB911926')

    def test_sfi_unknown_not_misattributed(self):
        # An SFI not in the map must not fall back to the selected file.
        import tempfile
        from simtrace_analyser.database import Database
        with tempfile.NamedTemporaryFile(suffix='.db') as tmp:
            db = Database(tmp.name)
            sid = db.create_session('capture')
            db.insert_message(sid, 0.0, 'tpdu', bytes.fromhex('00a40804022fe2611e'))
            db.insert_message(sid, 0.1, 'tpdu', bytes.fromhex('00d6890001079000'))
            msgs = db.get_messages(sid)
            up = msgs[1]
            self.assertTrue(up['decoded']['file']['unknown'])
            self.assertEqual(up['decoded']['file']['sfi'], 9)

    def test_record_sfi_sets_current_ef(self):
        # A record command with a valid SFI sets that file as the current EF,
        # so a subsequent non-SFI record op targets it (TS 102 221 §11.1.2).
        import tempfile
        from simtrace_analyser.database import Database
        with tempfile.NamedTemporaryFile(suffix='.db') as tmp:
            db = Database(tmp.name)
            sid = db.create_session('capture')
            db.insert_message(sid, 0.0, 'atr', b'\x3b\x00')
            db.insert_message(sid, 0.1, 'tpdu', bytes.fromhex('00a40804047fff6f7e611e'))
            db.insert_message(sid, 0.2, 'tpdu', bytes.fromhex('00dc01c436') +
                              bytes.fromhex('a0348001018104aabbccdd820400000003830400000004840102') +
                              bytes.fromhex('9000'))
            db.insert_message(sid, 0.3, 'tpdu', bytes.fromhex('00dc010436') +
                              bytes.fromhex('a0348001078104aabbccdd820400000004830400000003840102') +
                              bytes.fromhex('9000'))
            msgs = db.get_messages(sid)
            self.assertEqual(msgs[2]['decoded']['file']['ef'], 'EF_EPSNSC')
            # 0.3 has P2=04 (no SFI) → must still target EF_EPSNSC.
            self.assertEqual(msgs[3]['decoded']['file']['ef'], 'EF_EPSNSC')

    def test_channel_selection_not_clobbered(self):
        # A SELECT on channel 1 (CLA 01) must not change channel 0's selection.
        import tempfile
        from simtrace_analyser.database import Database
        with tempfile.NamedTemporaryFile(suffix='.db') as tmp:
            db = Database(tmp.name)
            sid = db.create_session('capture')
            db.insert_message(sid, 0.0, 'tpdu', bytes.fromhex('00a40804047fff6f409000'))
            db.insert_message(sid, 0.1, 'tpdu', bytes.fromhex('01a40804047fff6f02611e'))
            db.insert_message(sid, 0.2, 'tpdu',
                              bytes.fromhex('00b2010427') +
                              bytes.fromhex('8109089cbeb920bdbebcb5c0ffffffffffffffffffffffffff07919752738981f7ffffffffffff') +
                              bytes.fromhex('9000'))
            msgs = db.get_messages(sid)
            up = msgs[2]
            # channel 0 still selects EF_MSISDN, not channel 1's EF_IMPI.
            self.assertEqual(up['decoded']['file']['ef'], 'EF_MSISDN')

    def test_extended_channel_selection_isolated(self):
        # CLA 0x44 = further-interindustry coding, extended channel 8
        # (TS 102 221 §10.3: b4-b1 + 4); 0x48 = channel 12.  Each channel
        # keeps its own selection — before the channel fix the state was
        # keyed by CLA & 0x03, so these all clobbered channel 0.
        import tempfile
        from simtrace_analyser.database import Database
        with tempfile.NamedTemporaryFile(suffix='.db') as tmp:
            db = Database(tmp.name)
            sid = db.create_session('capture')
            db.insert_message(sid, 0.0, 'tpdu',
                              bytes.fromhex('00a40804047fff6f409000'))   # ch0: MSISDN
            db.insert_message(sid, 0.1, 'tpdu',
                              bytes.fromhex('44a40804047fff6f029000'))   # ch8: OCST
            db.insert_message(sid, 0.2, 'tpdu',
                              bytes.fromhex('48a40804047fff6fb79000'))   # ch12: ECC
            read = (bytes.fromhex('b2010427') +
                    bytes.fromhex('8109089cbeb920bdbebcb5c0ffffffffffffffffffffffffff07919752738981f7ffffffffffff') +
                    bytes.fromhex('9000'))
            db.insert_message(sid, 0.3, 'tpdu', bytes([0x44]) + read)
            db.insert_message(sid, 0.4, 'tpdu', bytes([0x00]) + read)
            db.insert_message(sid, 0.5, 'tpdu', bytes([0x48]) + read)
            msgs = db.get_messages(sid)
            self.assertEqual(msgs[3]['decoded']['file']['ef'], 'EF_OCST')
            self.assertEqual(msgs[4]['decoded']['file']['ef'], 'EF_MSISDN')
            self.assertEqual(msgs[5]['decoded']['file']['ef'], 'EF_ECC')
            self.assertEqual(msgs[3]['decoded']['cla']['channel'], 8)
            self.assertEqual(msgs[5]['decoded']['cla']['channel'], 12)

    def test_pbr_sfi_resolves_after_the_pbr_read(self):
        # The card declares the phonebook SFIs in EF_PBR (TS 31.102 §4.4.2.1:
        # FID + SFI per primitive tag).  A SEARCH RECORD addressed by SFI 2
        # after the PBR read must resolve to the declared file (EF_ADN 4F3A)
        # even though nothing selected it and no FCP carried its '88' DO.
        import tempfile
        from simtrace_analyser.database import Database
        with tempfile.NamedTemporaryFile(suffix='.db') as tmp:
            db = Database(tmp.name)
            sid = db.create_session('capture')
            db.insert_message(sid, 0.0, 'tpdu',
                              bytes.fromhex('00a40804047f105f3a6102'))
            db.insert_message(sid, 0.1, 'tpdu',
                              bytes.fromhex('00c0000008' +
                                            '62088202412183025f3a' + '9000'))
            db.insert_message(sid, 0.2, 'tpdu',
                              bytes.fromhex('00a40000024f306102'))
            db.insert_message(sid, 0.3, 'tpdu',
                              bytes.fromhex('00c000000b' +
                                            '620b8205422100180183024f30' +
                                            '9000'))
            db.insert_message(sid, 0.4, 'tpdu',
                              bytes.fromhex('00b2010418' +
                                            'a80ac0034f3a02c5034fa104'
                                            'aa0ac2034f4a06cb034f4f07' +
                                            '9000'))
            # Leave DF_PHONEBOOK and come back (the live trace does this):
            # the learned SFI relations must survive the excursion.
            db.insert_message(sid, 0.5, 'tpdu',
                              bytes.fromhex('00a40804047f106f066102'))
            db.insert_message(sid, 0.6, 'tpdu',
                              bytes.fromhex('00c000000b' +
                                            '620b82054221004b0183026f06' +
                                            '9000'))
            db.insert_message(sid, 0.7, 'tpdu',
                              bytes.fromhex('00a40804047f105f3a6120'))
            db.insert_message(sid, 0.8, 'tpdu',
                              bytes.fromhex('00c0000008' +
                                            '620882013883025f3a' +
                                            '9000'))
            db.insert_message(sid, 0.9, 'tpdu',
                              bytes.fromhex('00a2011427' + 'ff' * 39 +
                                            '9000'))
            search = db.get_messages(sid)[9]['decoded']
            self.assertEqual(search['p2']['sfi'], 2)
            self.assertEqual(search['file'], {'fid': '4f3a', 'ef': '4F3A'})

    def test_manage_channel_opens_use_their_channel(self):
        # The MANAGE CHANNEL open/close exchanges themselves run on the
        # basic channel; a later extended-channel command must not disturb it.
        import tempfile
        from simtrace_analyser.database import Database
        with tempfile.NamedTemporaryFile(suffix='.db') as tmp:
            db = Database(tmp.name)
            sid = db.create_session('capture')
            db.insert_message(sid, 0.0, 'tpdu', bytes.fromhex('0070000001059000'))
            db.insert_message(sid, 0.1, 'tpdu', bytes.fromhex('44a40804047fff6f079000'))
            msgs = db.get_messages(sid)
            self.assertEqual(msgs[0]['decoded']['response'], {'channel': 5})
            self.assertEqual(msgs[1]['decoded']['cla']['channel'], 8)


class TestSfiResolution(unittest.TestCase):
    def test_sfi_resolved(self):
        r = decode_message(
            bytes.fromhex('00d69e00120bf652f0998001b0fb91192652f0991d99009000'),
            prev={'sfi_map': {30: '6fe3'}})
        self.assertEqual(r['file']['ef'], 'EF_EPSLOCI')
        self.assertEqual(r['file']['guti'], '0BF652F0998001B0FB911926')

    def test_sfi_unknown(self):
        r = decode_message(bytes.fromhex('00d6880001079000'), prev={'sfi_map': {}})
        self.assertTrue(r['file']['unknown'])
        self.assertEqual(r['file']['sfi'], 8)

    def test_sfi_read_resolves(self):
        # READ BINARY via SFI needs no prev['sel']; only the SFI map.
        r = decode_message(bytes.fromhex('00b08b000b') +
                           bytes.fromhex('1e731e5752f09969c50000') + bytes.fromhex('9000'),
                           prev={'sfi_map': {11: '6f7e'}})
        self.assertEqual(r['file']['ef'], 'EF_LOCI')
        self.assertEqual(r['file']['tmsi'], '1E731E57')

    def test_selected_df_state(self):
        from simtrace_analyser.decode import selected_df_state

        def sel(p1, body):
            return {'ins_hex': 'a4', 'p1': {'raw': p1}, 'body': {'hex': body}}

        # A path selection spells out the DF chain: 7F10/5F3A/4FA1.
        self.assertEqual(selected_df_state(sel('08', '7f105f3a4fa1')),
                         ('5f3a', ['7f10', '5f3a']))
        # A child DF selected by FID appends to the current chain.
        self.assertEqual(selected_df_state(sel('00', '5f3a'), '7f10', ['7f10']),
                         ('5f3a', ['7f10', '5f3a']))
        # MF and the ADF start a fresh chain; an AID is the root.
        self.assertEqual(selected_df_state(sel('00', '3f00'), '7f10',
                                           ['7f10', '5f3a']),
                         ('3f00', ['3f00']))
        self.assertEqual(selected_df_state(sel('08', '7fff6f07'), '3f00',
                                           ['3f00']), ('7fff', ['7fff']))
        aid = 'aid:a00000015141434c00'
        self.assertEqual(selected_df_state(sel('04', 'A00000015141434C00'),
                                           '3f00', ['3f00']), (aid, [aid]))
        # An EF selection leaves the chain in place; non-SELECTs never move it.
        self.assertEqual(selected_df_state(sel('09', '4fa1'), '5f3a',
                                           ['7f10', '5f3a']),
                         ('5f3a', ['7f10', '5f3a']))
        self.assertEqual(selected_df_state({'ins_hex': 'b0'}), (None, None))

    def test_selected_df_fid(self):
        from simtrace_analyser.decode import selected_df_fid, sfi_table
        self.assertEqual(selected_df_fid({'ins_hex': 'a4', 'p1': {'raw': '08'},
                                          'body': {'hex': '3f007fff'}}), '7fff')
        self.assertEqual(selected_df_fid({'ins_hex': 'a4', 'p1': {'raw': '00'},
                                          'body': {'hex': '7f20'}}), '7f20')
        self.assertIsNone(selected_df_fid({'ins_hex': 'a4', 'p1': {'raw': '00'},
                                           'body': {'hex': '6f7e'}}))
        self.assertIsNone(selected_df_fid({'ins_hex': 'b0'}))
        # SELECT by AID: the USIM maps to its virtual FID, any other
        # application keeps its AID as the DF identity.
        self.assertEqual(selected_df_fid({'ins_hex': 'a4', 'p1': {'raw': '04'},
                                          'body': {'hex': 'a0000000871002ff'}}), '7fff')
        self.assertEqual(selected_df_fid({'ins_hex': 'a4', 'p1': {'raw': '04'},
                                          'body': {'hex': 'A00000015141434C00'}}),
                         'aid:a00000015141434c00')
        self.assertIsNone(selected_df_fid({'ins_hex': 'a4', 'p1': {'raw': '04'},
                                           'body': {'hex': ''}}))
        # An unknown AID has no SFI table; the ISIM AID is keyed by its AID
        # (TS 31.103 has no SFI annex, so its table comes from the file rows).
        self.assertEqual(sfi_table('aid:a00000015141434c00'), {})
        self.assertEqual(sfi_table('aid:a0000000871004')[0x07], '6f07')  # EF_IST
        self.assertEqual(sfi_table('7fff')[0x1e], '6fe3')
        self.assertEqual(sfi_table('3f00')[0x1e], '2f00')
        self.assertEqual(sfi_table('7fff')[0x17], '6f06')
        self.assertEqual(sfi_table('7fff')[0x1a], '6fc6')
        self.assertEqual(sfi_table('5f40')[0x07], '4f47')  # EF_HWSIDL (H.3)
        self.assertEqual(sfi_table('5fc0')[0x10], '4f10')  # EF_5GSEDRX (H.9)
        self.assertEqual(sfi_table('6f7e'), {})
        # TS 102 221 §8.4.1: selecting an EF leaves its parent DF current.
        # 'path from MF', single component → directly under MF (Table 8.2).
        self.assertEqual(selected_df_fid({'ins_hex': 'a4', 'p1': {'raw': '08'},
                                          'body': {'hex': '2fe2'}}, '7fff'), '3f00')
        # 'path from MF' via the ADF: the EF's parent is 7FFF.
        self.assertEqual(selected_df_fid({'ins_hex': 'a4', 'p1': {'raw': '08'},
                                          'body': {'hex': '7fff6f07'}}, '3f00'), '7fff')
        # 'path from current DF': a single EF stays in the current DF.
        self.assertEqual(selected_df_fid({'ins_hex': 'a4', 'p1': {'raw': '09'},
                                          'body': {'hex': '6f7e'}}, '7fff'), '7fff')
        # …and an unknown application keeps its AID identity for '7fff'.
        self.assertEqual(selected_df_fid({'ins_hex': 'a4', 'p1': {'raw': '08'},
                                          'body': {'hex': '7fff4f09'}},
                                         'aid:a00000015141434c00'),
                         'aid:a00000015141434c00')

    def test_record_p2_sfi(self):
        # READ RECORD P2 = 0xBC → SFI = 0xBC>>3 = 23, mode = 0x04.
        r = decode_message(bytes.fromhex('00b204bc00'), prev={})
        self.assertEqual(r['p2']['sfi'], 23)
        self.assertIn('absolute mode', r['p2']['bits'][0])

    def test_update_record_sfi_resolves(self):
        # UPDATE RECORD P2 = 0xC4 → SFI 24 = EF_EPSNSC (record 54 B).
        raw = bytes.fromhex('00dc01c436') + bytes.fromhex(
            'a0348001078120ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff'
            '8204ffffffff8304ffffffff840100') + bytes.fromhex('9000')
        r = decode_message(raw, prev={'sfi_map': {24: '6fe4'}})
        self.assertEqual(r['file']['ef'], 'EF_EPSNSC')
        self.assertEqual(r['file']['ksi_asme'], '07')


class TestP1P2(unittest.TestCase):
    def test_search_record_p2_modes(self):
        r = decode_message(bytes.fromhex('00a2010508ffffffffffffffff9000'))
        self.assertEqual(r['p2']['bits'], ['Simple search (backward)'])
        r = decode_message(bytes.fromhex('00a2010708ffffffffffffffff9000'))
        self.assertEqual(r['p2']['bits'], ['Proprietary search'])

    def test_pin_p2_reference(self):
        r = decode_message(bytes.fromhex('0020000108' + '12' * 8))
        self.assertEqual(r['p1']['name'], 'No indication')
        self.assertEqual(r['p2']['name'], 'PIN Appl 1')
        r = decode_message(bytes.fromhex('0020008108' + '12' * 8))
        self.assertEqual(r['p2']['name'], 'Second PIN Appl 1')

    def test_p3_kind_lc_le(self):
        # P3 is the command-data length (Lc) when the command carries data and
        # the expected response length (Le) for a case-2 command.
        from simtrace_analyser.decode import decode_message
        self.assertEqual(decode_message(bytes.fromhex('00b000000a'))['p3_kind'],
                         'le')                       # READ BINARY: Le
        self.assertEqual(decode_message(
            bytes.fromhex('00a40000023f00'))['p3_kind'], 'lc')   # SELECT: Lc
        self.assertEqual(decode_message(
            bytes.fromhex('00a201040200006164'))['p3_kind'], 'lc')  # pattern
        # A zero-length SELECT carries neither (no data, no Le).
        self.assertNotIn('p3_kind',
                         decode_message(bytes.fromhex('00a4000000')))

    def test_search_record_target_file(self):
        # A SEARCH RECORD without an SFI searches the current EF
        # (TS 102 221 §11.1.7.1) — show the target like READ RECORD does.
        from simtrace_analyser.decode import decode_message
        prev = {'sel': {'fid': '4fa1', 'structure': 'linear fixed'},
                'df': '5f3a'}
        r = decode_message(bytes.fromhex('00a201040200006164'), prev=prev)
        self.assertEqual(r['file'], {'fid': '4fa1', 'ef': '4FA1'})
        # An SFI-addressed search resolves through the SFI map…
        prev['sfi_map'] = {2: '4f3a'}
        r = decode_message(bytes.fromhex('00a201142c' + 'ff' * 44), prev=prev)
        self.assertEqual(r['file'], {'fid': '4f3a', 'ef': '4F3A'})
        # …and an unknown SFI stays marked as such.
        prev['sfi_map'] = {}
        r = decode_message(bytes.fromhex('00a201142c' + 'ff' * 44), prev=prev)
        self.assertTrue(r['file']['unknown'])
        self.assertEqual(r['file']['sfi'], 2)
        # A record search on a transparent selection is a stale-selection note.
        prev2 = {'sel': {'fid': '2fe2', 'structure': 'transparent'}, 'df': '3f00'}
        r = decode_message(bytes.fromhex('00a201040200006164'), prev=prev2)
        self.assertTrue(r['file'].get('stale'))

    def test_manage_channel_p2(self):
        r = decode_message(bytes.fromhex('0070000300'))
        self.assertEqual(r['p1']['name'], 'Open channel')
        self.assertEqual(r['p2']['name'], 'Channel 3')

    def test_retrieve_data_p2(self):
        r = decode_message(bytes.fromhex('80cb008004' + '4f' * 4))
        self.assertEqual(r['p2']['bits'], ['First block'])

    def test_get_data_tag(self):
        r = decode_message(bytes.fromhex('80ca005000'))
        self.assertEqual(r['p1p2'], {'label': 'Tag', 'value': 0x50})

    def test_commands_always_have_p1p2(self):
        # FETCH and GET RESPONSE have unused P1/P2 (always '00') — RFU.
        r = decode_message(bytes.fromhex('801200000fd00d8103010300820281820402011e9000'))
        self.assertEqual(r['p1p2'], {'unused': True, 'value': 0})
        r = decode_message(bytes.fromhex('00c0000000'), prev={'ins': 0xA4, 'ins_name': 'SELECT', 'sw1': '61'})
        self.assertEqual(r['p1p2'], {'unused': True, 'value': 0})

    def test_increase_p1p2_unused(self):
        r = decode_message(bytes.fromhex('80320000030100000000'))
        self.assertEqual(r['p1p2'], {'unused': True, 'value': 0})

    def test_deactivate_activate_file_p1(self):
        r = decode_message(bytes.fromhex('00040000126f0a'))
        self.assertEqual(r['p1']['name'], 'EF by file ID')
        self.assertEqual(r['p2']['name'], 'No indication')
        r = decode_message(bytes.fromhex('00040800123f002f00'))
        self.assertEqual(r['p1']['name'], 'Path from MF')
        r = decode_message(bytes.fromhex('00040900122f00'))
        self.assertEqual(r['p1']['name'], 'Path from current DF')


class TestSwWrongLength(unittest.TestCase):
    def test_6c(self):
        from simtrace_analyser.decode import decode_sw
        self.assertEqual(decode_sw(bytes.fromhex('6c38'))['name'],
                         'Wrong length (Le): correct length is 0x38 (56 bytes)')

    def test_62_unknown_is_unnamed(self):
        from simtrace_analyser.decode import decode_sw
        self.assertIsNone(decode_sw(bytes.fromhex('6205'))['name'])

    def test_62_86_sensor_warning(self):
        from simtrace_analyser.decode import decode_sw
        self.assertEqual(decode_sw(bytes.fromhex('6286'))['name'],
                         'No input data available from a sensor on the card')

    def test_63_81_file_filled_warning(self):
        from simtrace_analyser.decode import decode_sw
        self.assertEqual(decode_sw(bytes.fromhex('6381'))['name'],
                         'File filled up by the last write')

    def test_66_class_not_fabricated(self):
        # No '66xx' row exists in ISO 7816-4:2005 Table 6 or TS 102 221
        # tables 10.9/10.10 — the decoder must not invent a name.
        from simtrace_analyser.decode import decode_sw
        self.assertIsNone(decode_sw(bytes.fromhex('6600'))['name'])
        self.assertIsNone(decode_sw(bytes.fromhex('6681'))['name'])


class TestStatusFcp(unittest.TestCase):
    def test_status_body_is_fcp(self):
        raw = bytes.fromhex(
            '80f2000038'
            '62368202782183027ff08410a0000000871002ff45ff0189020111008a01058b032f0608c60c90016083010183018183010a81040000039f'
            '9000')
        r = decode_message(raw)
        self.assertEqual(r['ins_name'], 'STATUS')
        self.assertEqual(r['sw']['sw1'], '90')
        resp = r['response']
        self.assertEqual(resp['template'], 'FCP')
        self.assertEqual(resp['file_id'], '7FF0')
        self.assertEqual(resp['df_name'], 'A0000000871002FF45FF018902011100')
        self.assertEqual(resp['file_descriptor']['file_type'], 'DF or ADF')
        self.assertEqual(resp['life_cycle'], 'operational state (activated)')
        self.assertEqual(r['summary'], 'Data: 56 bytes \u2014 FCP of 7FF0 (DF or ADF)')

    def test_status_no_data_has_no_summary(self):
        # 80 F2 00 00 00 6C 25 — P3=0, card answers "wrong length"; no data.
        r = decode_message(bytes.fromhex('80f20000006c25'))
        self.assertEqual(r['ins_name'], 'STATUS')
        self.assertNotIn('body', r)
        self.assertNotIn('response', r)
        self.assertIsNone(r['summary'])

    def test_status_mf_summary(self):
        raw = bytes.fromhex(
            '80f200000d'
            '620b8202782183023f008a0105'
            '9000')
        r = decode_message(raw)
        self.assertEqual(r['response']['file_id'], '3F00')
        self.assertEqual(r['response']['file_id_name'], 'MF')
        self.assertEqual(r['summary'], 'Data: 13 bytes \u2014 FCP of MF (DF or ADF)')

    def test_status_ef_summary(self):
        raw = bytes.fromhex(
            '80f2000024'
            '62228202412183026f73a509c0018091047f206f538a01058b036f06098002000e880160'
            '9000')
        r = decode_message(raw)
        self.assertEqual(r['response']['file_id_name'], 'EF_PSLOCI')
        self.assertEqual(
            r['summary'],
            'Data: 36 bytes \u2014 FCP of EF_PSLOCI (Working EF, transparent, 14 B)')

    def test_status_single_byte_pluralization(self):
        r = decode_message(bytes.fromhex('80f2000001009000'))
        self.assertEqual(r['summary'], 'Data: 1 byte')


class TestLengthMismatch(unittest.TestCase):
    def test_lc_truncated(self):
        # ENVELOPE with Lc=21, body missing (only SW captured).
        r = decode_message(bytes.fromhex('80c20000159000'))
        self.assertEqual(r['sw']['sw1'], '90')
        self.assertEqual(r['sw']['sw2'], '00')
        self.assertNotIn('body', r)
        self.assertEqual(r['length_mismatch'],
                         {'kind': 'truncated', 'expected': 21, 'actual': 0})

    def test_lc_excessive(self):
        # UPDATE BINARY (case 3, no response data) with Lc=3 but 4 bytes of
        # body + SW stays an excessive command body.  (ENVELOPE is case 4
        # and may legitimately carry response data after the Lc bytes.)
        r = decode_message(bytes.fromhex('00d6000003aabbccdd9000'))
        self.assertEqual(r['length_mismatch'],
                         {'kind': 'excessive', 'expected': 3, 'actual': 4})

    def test_select_well_formed(self):
        r = decode_message(bytes.fromhex('a0a40000023f009000'))
        self.assertNotIn('length_mismatch', r)

    def test_le_short_response_not_flagged(self):
        # READ BINARY (Le) returning an error SW with no data is not "truncated".
        r = decode_message(bytes.fromhex('00b08f00066a82'))
        self.assertEqual(r['sw']['sw1'], '6a')
        self.assertNotIn('length_mismatch', r)


class TestRefresh(unittest.TestCase):
    def test_uicc_reset(self):
        r = decode_message(bytes.fromhex('801200000bd0098103010104820281829000'))
        self.assertEqual(r['cat_command'], 'REFRESH')
        self.assertEqual(r['cmd']['qualifier'], '0x04 UICC Reset')
        self.assertNotIn('file_list', r['cmd'])
        self.assertNotIn('aid', r['cmd'])

    def test_file_change_notification(self):
        r = decode_message(bytes.fromhex('8012000011d00f81030101018202818292046f076f209000'))
        self.assertEqual(r['cmd']['qualifier'], '0x01 File Change Notification')
        self.assertEqual(r['cmd']['file_list'], ['6F07', '6F20'])

    def test_steering_of_roaming(self):
        # ETSI "Reserved for GSM/3G" — TS 31.111 §8.6 defines the mode.
        r = decode_message(bytes.fromhex('801200000bd0098103010107820281829000'))
        self.assertEqual(r['cmd']['qualifier'], '0x07 Steering of Roaming')

    def test_steering_of_roaming_iwlan(self):
        r = decode_message(bytes.fromhex('801200000bd0098103010108820281829000'))
        self.assertEqual(r['cmd']['qualifier'],
                         '0x08 Steering of Roaming for I-WLAN')


class TestItemsNextActionIndicator(unittest.TestCase):
    """Items Next Action Indicator (TS 102 223 §8.24, tag '18') — real
    SET UP MENU samples from the local trace sessions (47/53/57)."""

    def test_second_item_display_text(self):
        # session 53: 2 items, item 2 → DISPLAY TEXT ('21'); '00' = no action.
        r = decode_message(bytes.fromhex(
            '8012000040D03E810301250082028182850B416C6661204D6F62696C'
            '658F16808112089DB0C1C2C0BEB9BAB82F53657474696E67738F0A81'
            '416C66612D494D4549180200219000'))
        items = r['cmd']['items']
        self.assertNotIn('next_action', items[0])
        self.assertEqual(items[1]['next_action'], 'DISPLAY TEXT')
        # Detail-only: the APDU-list summary stays unchanged.
        self.assertEqual(r['summary'], 'Alfa Mobile, 2 items')

    def test_second_item_select_item(self):
        # session 57: 2 items, item 2 → SELECT ITEM ('24').
        r = decode_message(bytes.fromhex(
            '8012000044D042810301250082028182050B416C6661204D6F62696C'
            '658F16808112089DB0C1C2C0BEB9BAB82F53657474696E67738F0E81'
            '416C66612053494D2074657374180200249000'))
        self.assertEqual(r['cmd']['items'][1]['next_action'], 'SELECT ITEM')

    def test_last_item_of_nine(self):
        # session 47: 9 items, only the last has SELECT ITEM ('24').
        r = decode_message(bytes.fromhex(
            '80120000E6D081E3810301250082028182051580004D0065006700610046006F006E00500052004F8F100180041C0435043304300424043E043D8F1802800420043004370432043B043504470435043D0438044F8F0C03800421043F043E044004428F100480041D043E0432043E0441044204388F10058004240438043D0430043D0441044B8F1006800421043F044004300432043A04308F100780041E043104490435043D043804358F188080041A0430043B043504390434043E0441043A043E043F8F1A8180041C043E04310438043B044C043D044B043900200049004418090000000000000000249000'))
        items = r['cmd']['items']
        self.assertEqual(len(items), 9)
        self.assertNotIn('next_action', items[0])
        self.assertEqual(items[-1]['next_action'], 'SELECT ITEM')

    def test_length_mismatch_kept_raw(self):
        # §8.24 requires X = number of items; a mismatched list stays raw.
        r = decode_message(bytes.fromhex(
            '8012000014D0128103012500820281828F03014142180224249000'))
        items = r['cmd']['items']
        self.assertEqual(len(items), 1)
        self.assertNotIn('next_action', items[0])
        self.assertEqual(r['cmd']['raw_tlv'], [{'tag': '18', 'value': '2424'}])


class TestNoReservedLabels(unittest.TestCase):
    # ETSI 'Reserved for GSM/3GPP' values must be resolved via the sibling
    # spec or left unnamed — never surfaced as a 'Reserved ...' label.

    def test_no_reserved_labels(self):
        from simtrace_analyser import decode as d
        for name in ('SW_NAMES', 'REFRESH_MODES', 'ENVELOPE_TYPES',
                     'TR_RESULTS', 'PLI_QUALIFIERS', 'CAT_COMMAND_TYPES',
                     'EVENT_TYPES'):
            table = getattr(d, name)
            for value in table.values():
                if isinstance(value, str):
                    self.assertFalse(value.startswith('Reserved'),
                                     f'{name}: {value}')


class TestIdleModeText(unittest.TestCase):
    """SET UP IDLE MODE TEXT (TS 102 223 §6.6.13) proactive command."""

    def _fetch(self, inner_hex):
        # FETCH response body: D0 BER-TLV wrapping the proactive command
        inner = bytes.fromhex(inner_hex)
        body = b'\xd0' + bytes([len(inner)]) + inner
        return decode_message(
            bytes.fromhex('80120000%02x' % len(body)) + body + b'\x90\x00')

    def test_8bit_text_icon_qualifier(self):
        # "Hello" 8-bit + icon record 5 + qualifier 0x01 (RFU byte — no
        # icon bit exists per TS 102 223 V18.3.0 §8.6)
        r = self._fetch(
            '810301280182028182'      # cmd details (qual 0x01) + device ids
            '8d060448656c6c6f'        # Text String: DCS 0x04 (8-bit), "Hello"
            '1e0105')                 # Icon Identifier: record 5
        self.assertEqual(r['cat_command'], 'SET UP IDLE MODE TEXT')
        self.assertEqual(r['cmd']['text'], 'Hello')
        # Qualifier byte is RFU per V18.3.0 §8.6 — non-zero shows raw
        self.assertEqual(r['cmd']['qualifier'], '0x01')
        self.assertEqual(r['cmd']['icon_id'], 5)

    def test_ucs2_text(self):
        # "Привет" UCS-2 (DCS 0x08)
        r = self._fetch(
            '810301280082028182'
            '8d0d08041f04400438043204350442')
        self.assertEqual(r['cat_command'], 'SET UP IDLE MODE TEXT')
        self.assertEqual(r['cmd']['text'], 'Привет')

    def test_qualifier_zero_hidden(self):
        r = self._fetch('8103012800820281828d060448656c6c6f')
        self.assertNotIn('qualifier', r['cmd'])

    def test_qualifier_rfu_bits_raw(self):
        r = self._fetch('8103012802820281828d060448656c6c6f')
        self.assertEqual(r['cmd']['qualifier'], '0x02')

    def test_empty_text_removes_idle_text(self):
        # Zero-length Text String instructs the ME to remove the idle text
        r = self._fetch('8103012800820281828d00')
        self.assertEqual(r['cmd']['text'], '')

    def test_no_icon_tlv(self):
        r = self._fetch('8103012800820281828d060448656c6c6f')
        self.assertNotIn('icon_id', r['cmd'])


class TestSatLegacyQuirks(unittest.TestCase):
    """Real-card SAT quirks and unknown-TLV transparency.

    Tag assignments verified against GSM 11.14 v5.1.0/v5.9.0 §12.3 and
    TS 102 223 V18.3.0: Text String = '0D'/'8D' in all generations;
    '10'/'90' = Item identifier.
    """

    def _fetch(self, inner_hex):
        inner = bytes.fromhex(inner_hex)
        body = b'\xd0' + bytes([len(inner)]) + inner
        return decode_message(
            bytes.fromhex('80120000%02x' % len(body)) + body + b'\x90\x00')

    def test_idle_mode_text_nonstandard_tag(self):
        # Real-card capture: SET UP IDLE MODE TEXT whose Text String ("037",
        # 8-bit data) is tagged '10' instead of '8D'.
        r = decode_message(bytes.fromhex(
            '8012000011d00f8103012800820281821004043033379000'))
        self.assertEqual(r['cat_command'], 'SET UP IDLE MODE TEXT')
        self.assertEqual(r['cmd']['text'], '037')
        self.assertIn('non-standard', r['cmd']['text_note'])
        self.assertNotIn('raw_tlv', r['cmd'])

    def test_item_identifier_single_byte(self):
        # Genuine 1-byte Item identifier (SELECT ITEM flow) must not be
        # mistaken for the quirk text fallback.
        r = self._fetch('810301240082028182900102')
        self.assertEqual(r['cat_command'], 'SELECT ITEM')
        self.assertEqual(r['cmd']['item_id'], 2)
        self.assertNotIn('text', r['cmd'])

    def test_unknown_tlv_preserved(self):
        r = self._fetch('8103012800820281827102aabb')
        self.assertEqual(r['cmd']['raw_tlv'],
                         [{'tag': '71', 'value': 'AABB'}])

    def test_device_ids_not_in_raw_tlv(self):
        # Structural Device Identities TLV must not surface as unknown.
        r = self._fetch('810301280082028182')
        self.assertNotIn('raw_tlv', r['cmd'])

    def test_compliant_text_still_wins_over_quirk(self):
        # If both a compliant 8D text and a '10'-tagged object exist,
        # the compliant one is used and the other lands in raw_tlv.
        r = self._fetch('8103012100820281828d0204411003010102')
        self.assertEqual(r['cmd']['text'], 'A')
        self.assertIn({'tag': '10', 'value': '010102'}, r['cmd']['raw_tlv'])

    def test_compliant_text_clears_quirk_note(self):
        # Quirk '10' text first, then a compliant 8D Text String:
        # the compliant value wins and the stale note must disappear.
        r = self._fetch('810301280082028182'
                        '1003043337'          # non-standard '10': DCS+"37"
                        '8d060448656c6c6f')   # compliant "Hello"
        self.assertEqual(r['cmd']['text'], 'Hello')
        self.assertNotIn('text_note', r['cmd'])


class TestSpecRegistry(unittest.TestCase):
    """Registries verified against TS 102 223 V18.3.0 / TS 31.111 V18.12.0."""

    def _fetch(self, inner_hex):
        inner = bytes.fromhex(inner_hex)
        body = b'\xd0' + bytes([len(inner)]) + inner
        return decode_message(
            bytes.fromhex('80120000%02x' % len(body)) + body + b'\x90\x00')

    def test_event_names_multi_rat_and_profile_container(self):
        # SET UP EVENT LIST with events '14', '19', '1E'
        from simtrace_analyser.decode import EVENT_TYPES
        self.assertEqual(EVENT_TYPES[0x14],
                         'Access Technology Change (multiple)')
        self.assertEqual(EVENT_TYPES[0x19], 'Profile Container')
        self.assertEqual(EVENT_TYPES[0x1E], 'CAG cell selection')
        self.assertEqual(EVENT_TYPES[0x1F], 'Slices Status Change')

    def test_event_list_fetch_decodes_new_events(self):
        # SET UP EVENT LIST with events '14', '19', '1E'
        r = self._fetch('810301050002028281190314191e')
        self.assertEqual(r['cat_command'], 'SET UP EVENT LIST')
        self.assertEqual(r['cmd']['events'],
                         ['Access Technology Change (multiple)',
                          'Profile Container', 'CAG cell selection'])

    def test_tr_result_me_unable_vs_network(self):
        from simtrace_analyser.decode import TR_RESULTS
        self.assertIn('ME currently unable', TR_RESULTS[0x20])
        self.assertIn('Network currently unable', TR_RESULTS[0x21])

    def test_tr_result_user_session_codes(self):
        from simtrace_analyser.decode import TR_RESULTS
        self.assertEqual(TR_RESULTS[0x14],
                         'USSD or SS transaction terminated by the user')
        self.assertNotIn(0x0A, TR_RESULTS)
        self.assertNotIn(0x0E, TR_RESULTS)

    def test_tr_result_permanent_problems(self):
        from simtrace_analyser.decode import TR_RESULTS
        self.assertEqual(TR_RESULTS[0x3A],
                         'Bearer Independent Protocol error')
        self.assertEqual(TR_RESULTS[0x3B],
                         'Access Technology unable to process command')
        self.assertEqual(TR_RESULTS[0x3C], 'Frames error')
        self.assertEqual(TR_RESULTS[0x3D], 'MMS error')

    def test_tr_result_bip_temporary(self):
        # '28' per TS 102 223 §8.12 (timer in Additional information).
        from simtrace_analyser.decode import TR_RESULTS
        self.assertEqual(TR_RESULTS[0x28],
                         'Bearer Independent Protocol temporary error')
        self.assertNotIn(0x29, TR_RESULTS)

    def test_envelope_types_extended(self):
        from simtrace_analyser.decode import ENVELOPE_TYPES
        self.assertEqual(ENVELOPE_TYPES[0xD9], 'USSD DOWNLOAD')
        self.assertEqual(ENVELOPE_TYPES[0xDD],
                         'GEOGRAPHICAL LOCATION REPORTING')
        self.assertEqual(ENVELOPE_TYPES[0xDE], 'ENVELOPE CONTAINER')
        self.assertEqual(ENVELOPE_TYPES[0xE0], '5G PROSE REPORT')

    def test_lsi_command_type(self):
        from simtrace_analyser.decode import CAT_COMMAND_TYPES
        self.assertEqual(CAT_COMMAND_TYPES[0x79], 'LSI COMMAND')

    def test_proprietary_type_fallback(self):
        r = self._fetch('810301f20082028182')
        self.assertEqual(r['cat_command'], 'Proprietary (0xF2)')
        self.assertEqual(r['cmd']['type'], 'Proprietary (0xF2)')

    def test_pli_qualifiers_esn_and_supported_rat(self):
        from simtrace_analyser.decode import PLI_QUALIFIERS
        self.assertEqual(PLI_QUALIFIERS[0x07], 'ESN of the terminal')
        self.assertEqual(PLI_QUALIFIERS[0x1A],
                         'Supported Radio Access Technologies')


class TestEnvelopeDecoders(unittest.TestCase):
    """Phase 2: inner TLV decoding for the remaining ENVELOPE types."""

    def _envelope(self, hexstr):
        apdu = '80C20000%02x' % (len(hexstr) // 2) + hexstr + '9000'
        return decode_message(bytes.fromhex(apdu))

    def test_menu_selection_item_and_help(self):
        # D3 | device ids (UICC→Terminal) | item identifier 02 | help request
        r = self._envelope('D309820281821001029500')
        cmd = r['cmd']
        self.assertEqual(cmd['type'], 'MENU SELECTION')
        self.assertEqual(cmd['item_id'], 2)
        self.assertTrue(cmd['help'])
        self.assertEqual(cmd['device_ids'], {'src': 'UICC', 'dst': 'Terminal'})

    def test_timer_expiration(self):
        # D7 | device ids | timer id 01 | timer value semi-octet h/m/s
        r = self._envelope('D70C820282812401012503102030')
        cmd = r['cmd']
        self.assertEqual(cmd['type'], 'TIMER EXPIRATION')
        self.assertEqual(cmd['timer_id'], 1)
        self.assertEqual(cmd['timer_value'], '01:02:03')

    def test_ussd_download(self):
        # D9 | device ids | USSD string, DCS 0x04 (8-bit) "*100#"
        r = self._envelope('D90C820283810A06042A31303023')
        cmd = r['cmd']
        self.assertEqual(cmd['type'], 'USSD DOWNLOAD')
        self.assertEqual(cmd['ussd'], '*100#')
        self.assertEqual(cmd['device_ids'], {'src': 'Network', 'dst': 'UICC'})

    def test_call_control_address_and_ccp(self):
        # D4 | device ids | address (intl '+79') | CCP 0xAA
        r = self._envelope('D40C8202838106039179F10701AA')
        cmd = r['cmd']
        self.assertEqual(cmd['type'], 'CALL CONTROL')
        self.assertIn('+', cmd['address'])
        self.assertEqual(cmd['ccp'], 'AA')

    def test_envelope_container_recurses(self):
        # DE wrapping a complete MENU SELECTION envelope
        inner = bytes.fromhex('D309820281821001029500')
        body = b'\xDE' + bytes([len(inner)]) + inner
        lc = len(body)
        r = decode_message(
            bytes.fromhex('80C20000%02x' % lc) + body + b'\x90\x00')
        cmd = r['cmd']
        self.assertEqual(cmd['type'], 'ENVELOPE CONTAINER')
        self.assertEqual(cmd['encapsulated']['type'], 'MENU SELECTION')
        self.assertEqual(cmd['encapsulated']['item_id'], 2)

    def test_prose_report_keeps_raw_objects(self):
        # E0 | device ids | unknown data object → preserved in raw_tlv
        r = self._envelope('E008820282819902AABB')
        cmd = r['cmd']
        self.assertEqual(cmd['type'], '5G PROSE REPORT')
        self.assertEqual(cmd['raw_tlv'], [{'tag': '19', 'value': 'AABB'}])

    def test_proactive_device_ids_decoded(self):
        r = decode_message(bytes.fromhex(
            '801200000dd00b8103012800820283818d00'))
        self.assertEqual(r['cmd']['device_ids'],
                         {'src': 'Network', 'dst': 'UICC'})

    def test_timer_value_semi_octet_order(self):
        # TS 23.040 semi-octets: first digit in the LOW nibble.
        # 90 52 30 → "09:25:03" (pre-fix code read high-nibble first).
        from simtrace_analyser.decode import _decode_timer_value
        self.assertEqual(_decode_timer_value(bytes.fromhex('905230')),
                         '09:25:03')
        # 01 02 03 means "10:20:30", not "01:02:03".
        self.assertEqual(_decode_timer_value(bytes.fromhex('010203')),
                         '10:20:30')



class TestBipCommandDecoding(unittest.TestCase):
    """BIP command-object decoding (TS 102 223 V18.3.0 §6.6.27-6.6.31
    pp. 90-95; tags TS 101 220 V18.3.0 Table 7.23 pp. 19-22; §8.7 p. 156,
    §8.52 p. 178, §8.53-8.55 p. 179, §8.56 pp. 179-180, §8.58 p. 181,
    §8.59 pp. 181-182, §8.70 p. 189; TS 31.111 V18.12.0 §8.61 p. 116)."""

    OPEN_CHANNEL = (
        'd02b8103014001820281828500b50103b9020200'
        'c70b076d656761666f6e2e7275bc03021f90be05217f000001')
    OPEN_CHANNEL_PLAIN = (
        'd02b010301400102028182050035010339020200'
        '470b076d656761666f6e2e72753c03021f903e05217f000001')

    def _cmd(self, body_hex):
        body = bytes.fromhex(body_hex)
        r = decode_message(
            bytes.fromhex('80120000%02x' % len(body)) + body + b'\x90\x00')
        return r['cmd']

    def _cmd_from_inner(self, inner_hex):
        inner = bytes.fromhex(inner_hex)
        return self._cmd((b'\xd0' + bytes([len(inner)]) + inner).hex())

    def test_open_channel_objects(self):
        cmd = self._cmd(self.OPEN_CHANNEL)
        self.assertEqual(cmd['type'], 'OPEN CHANNEL')
        self.assertEqual(cmd['qualifier'],
                         'immediate link establishment (bearer-dependent)')
        self.assertEqual(cmd['device_ids'],
                         {'src': 'UICC', 'dst': 'Terminal'})
        self.assertEqual(cmd['bip'], {
            'bearer': '0x03',
            'buffer_size': 512,
            'apn': 'megafon.ru',
            'transport': {'protocol': 2, 'name': 'TCP client, remote',
                          'port': 8080},
            'other_address': '127.0.0.1',
        })
        self.assertNotIn('channel', cmd['bip'])

    def test_open_channel_cr_and_plain_tags_agree(self):
        self.assertEqual(self._cmd(self.OPEN_CHANNEL_PLAIN)['bip'],
                         self._cmd(self.OPEN_CHANNEL)['bip'])

    def test_bearer_raw_when_parameters_present(self):
        cmd = self._cmd_from_inner('8103014001820281823503030102')
        self.assertEqual(cmd['bip']['bearer'], '0x03')
        self.assertEqual(cmd['bip']['bearer_raw'], '030102')

    def test_send_data_channel_data(self):
        cmd = self._cmd('d00e8103014301820281213701013603aabbcc')
        self.assertEqual(cmd['type'], 'SEND DATA')
        # TS 102 223 §8.7 p. 156: destination 0x21 is Channel 1, not 0.
        self.assertEqual(cmd['device_ids'], {'src': 'UICC', 'dst': 'Channel 1'})
        self.assertEqual(cmd['bip'], {
            'channel': 1,
            'channel_data_length': 1,
            'channel_data': 'AABBCC',
        })

    def test_receive_data_length(self):
        cmd = self._cmd('d00e810301420182028121370101')
        self.assertEqual(cmd['type'], 'RECEIVE DATA')
        self.assertEqual(cmd['bip'], {
            'channel': 1,
            'channel_data_length': 1,
        })

    def test_channel_range_and_other_bip_commands(self):
        # TS 102 223 §8.7: destination 0x21..0x27 = channel 1..7.
        cmd = self._cmd_from_inner('810301430182028127370101')
        self.assertEqual(cmd['bip']['channel'], 7)
        cmd = self._cmd_from_inner('810301440182028121')
        self.assertEqual(cmd['type'], 'GET CHANNEL STATUS')
        self.assertEqual(cmd['bip'], {'channel': 1})

    def test_ipv6_other_address(self):
        cmd = self._cmd_from_inner(
            '810301400182028182be1157'
            '20010DB8000000000000000000000001')
        self.assertEqual(cmd['bip']['other_address'],
                         '2001:db8:0:0:0:0:0:1')

    def test_unknown_f0_other_address_stays_raw(self):
        # TS 102 223 §8.58 p. 181 defines only 0x21/0x57; F0 is not a
        # pinned Other Address type and must not be decoded.
        cmd = self._cmd_from_inner('810301400182028182be05f061626364')
        self.assertNotIn('other_address', cmd['bip'])
        self.assertIn({'tag': '3E', 'value': 'F061626364'}, cmd['raw_tlv'])

    def test_truncated_other_address_stays_raw(self):
        cmd = self._cmd_from_inner('810301400182028182be03217f00')
        self.assertNotIn('other_address', cmd['bip'])
        self.assertIn({'tag': '3E', 'value': '217F00'}, cmd['raw_tlv'])

    def test_apn_fallback_plain_ascii_and_binary(self):
        # All-printable APN accepted.
        cmd = self._cmd_from_inner('810301400182028182470b6578616d706c652e636f6d')
        self.assertEqual(cmd['bip']['apn'], 'example.com')
        # Binary value cannot be decoded -> omitted, tag 0x47 kept raw.
        cmd = self._cmd_from_inner('81030140018202818247030102ff')
        self.assertNotIn('apn', cmd['bip'])
        self.assertIn({'tag': '47', 'value': '0102FF'}, cmd['raw_tlv'])

    def test_transport_protocols_1_to_6(self):
        names = {
            1: 'UDP client, remote',
            2: 'TCP client, remote',
            3: 'TCP server',
            4: 'UDP client, local',
            5: 'TCP client, local',
            6: 'direct communication channel',
        }
        for proto, name in names.items():
            cmd = self._cmd_from_inner(
                '8103014001820281823c03%02x0050' % proto)
            self.assertEqual(cmd['bip']['transport'],
                             {'protocol': proto, 'name': name, 'port': 80})
        cmd = self._cmd_from_inner('8103014001820281823c03070050')
        self.assertEqual(cmd['bip']['transport']['name'], 'protocol 0x07')
        cmd = self._cmd_from_inner('8103014001820281823c02021f')
        self.assertNotIn('transport', cmd['bip'])
        self.assertIn({'tag': '3C', 'value': '021F'}, cmd['raw_tlv'])


class TestGetInkeyInputDecoding(unittest.TestCase):
    """GET INKEY / GET INPUT object decoding (TS 102 223 V18.3.0 §6.6.2
    p. 81, §6.6.3 pp. 82-83, §8.6 pp. 151-152, §8.11 p. 158, §8.23 p. 167,
    §8.15 pp. 163-164; tags TS 101 220 V18.3.0 Table 7.23 pp. 19-20)."""

    def _cmd(self, body_hex):
        body = bytes.fromhex(body_hex)
        r = decode_message(
            bytes.fromhex('80120000%02x' % len(body)) + body + b'\x90\x00')
        return r['cmd']

    def _cmd_from_inner(self, inner_hex):
        inner = bytes.fromhex(inner_hex)
        return self._cmd((b'\xd0' + bytes([len(inner)]) + inner).hex())

    def test_get_inkey_yes_no(self):
        cmd = self._cmd('d00e8103012204820281828d03080041')
        self.assertEqual(cmd['type'], 'GET INKEY')
        self.assertEqual(cmd['text'], 'A')
        self.assertEqual(cmd['input'], {
            'kind': 'get_inkey',
            'alphabet': False,
            'digits_only': False,
            'ucs2': False,
            'yes_no': True,
            'immediate': False,
            'help': False,
        })

    def test_get_input_live_fixture(self):
        cmd = self._cmd(
            'd03c8103012304820281828d2d080412043204350434043804420435'
            '0020004d006f00620069006c0065002d00490044002000500049004e'
            '003191020410')
        self.assertEqual(cmd['type'], 'GET INPUT')
        # The live prompt text is Russian "Введите " + "Mobile-ID PIN1".
        self.assertEqual(cmd['text'], 'Введите Mobile-ID PIN1')
        self.assertEqual(cmd['response_length'], {'min': 4, 'max': 16})
        self.assertEqual(cmd['input'], {
            'kind': 'get_input',
            'alphabet': False,
            'digits_only': True,
            'ucs2': False,
            'hidden': True,
            'packed': False,
            'help': False,
        })

    def test_default_text_tag_97(self):
        cmd = self._cmd_from_inner(
            '810301230482028182'          # command details + device ids
            '8d020041'                    # text string: DCS 00 + 'A'
            '91020110'                    # response length 1..16
            '9703004142')                 # default text: DCS 00 + 'AB'
        self.assertEqual(cmd['default_text'], 'AB')
        self.assertEqual(cmd['text'], 'A')
        self.assertEqual(cmd['input']['kind'], 'get_input')
        self.assertTrue(cmd['input']['hidden'])

    def test_tag_9d_is_not_default_text(self):
        # Table 7.23 assigns Default Text 17/97; 1D/9D is a different
        # reserved-for-3GPP object and must stay in raw_tlv.
        cmd = self._cmd_from_inner(
            '8103012304820281828d02004191020110'
            '9d03004142')
        self.assertNotIn('default_text', cmd)
        self.assertIn({'tag': '1D', 'value': '004142'}, cmd['raw_tlv'])

    def test_get_inkey_qualifier_combinations(self):
        def inp(q):
            return self._cmd_from_inner('81030122%02x82028182' % q)['input']

        r = inp(0x05)  # Yes/No disables the b1/b2 character sets even if b1 set
        self.assertEqual((r['alphabet'], r['digits_only'], r['ucs2'],
                          r['yes_no']), (False, False, False, True))
        r = inp(0x08)  # immediate digit response
        self.assertEqual((r['alphabet'], r['digits_only'], r['ucs2'],
                          r['yes_no'], r['immediate'], r['help']),
                         (False, True, False, False, True, False))
        r = inp(0x80)  # help
        self.assertEqual((r['alphabet'], r['digits_only'], r['ucs2'],
                          r['yes_no'], r['immediate'], r['help']),
                         (False, True, False, False, False, True))
        r = inp(0x0B)  # alphabet + UCS2 + immediate
        self.assertEqual((r['alphabet'], r['digits_only'], r['ucs2'],
                          r['yes_no'], r['immediate'], r['help']),
                         (True, False, True, False, True, False))
        r = inp(0x00)
        self.assertEqual((r['alphabet'], r['digits_only'], r['ucs2'],
                          r['yes_no'], r['immediate'], r['help']),
                         (False, True, False, False, False, False))

    def test_get_input_qualifier_combinations(self):
        def inp(q):
            return self._cmd_from_inner('81030123%02x82028182' % q)['input']

        r = inp(0x01)
        self.assertEqual((r['alphabet'], r['digits_only'], r['ucs2'],
                          r['hidden'], r['packed'], r['help']),
                         (True, False, False, False, False, False))
        r = inp(0x02)
        self.assertEqual((r['alphabet'], r['digits_only'], r['ucs2'],
                          r['hidden'], r['packed'], r['help']),
                         (False, True, True, False, False, False))
        r = inp(0x08)
        self.assertEqual((r['alphabet'], r['digits_only'], r['ucs2'],
                          r['hidden'], r['packed'], r['help']),
                         (False, True, False, False, True, False))
        r = inp(0x80)
        self.assertEqual((r['alphabet'], r['digits_only'], r['ucs2'],
                          r['hidden'], r['packed'], r['help']),
                         (False, True, False, False, False, True))
        r = inp(0x8F)
        self.assertEqual((r['alphabet'], r['digits_only'], r['ucs2'],
                          r['hidden'], r['packed'], r['help']),
                         (True, False, True, True, True, True))

    def test_input_omitted_without_qualifier(self):
        cmd = self._cmd_from_inner('8102012382028182')
        self.assertEqual(cmd['type'], 'GET INPUT')
        self.assertNotIn('input', cmd)


class TestPollNegotiation(unittest.TestCase):
    """Poll Interval Negotiation (TS 102 223 V18.3.0 §8.25 pp. 168-169
    event 0x1C, §7.5.22.1 p. 140 / §7.5.22.2 p. 141, §8.97 p. 200,
    §8.8 p. 157; tags TS 101 220 V18.3.0 Table 7.23 p. 19)."""

    ACCEPTED = {'result': 0, 'result_name': 'accepted',
                'unit': None, 'interval': None, 'seconds': None}

    def _neg(self, hexstr):
        from simtrace_analyser.decode import _decode_poll_negotiation
        return _decode_poll_negotiation(
            bytes.fromhex(hexstr) if hexstr is not None else None)

    def test_empty_response_means_accepted(self):
        from simtrace_analyser.decode import _decode_poll_negotiation
        self.assertEqual(_decode_poll_negotiation(None), self.ACCEPTED)
        self.assertEqual(_decode_poll_negotiation(b''), self.ACCEPTED)
        self.assertEqual(self._neg('110100'), self.ACCEPTED)

    def test_modified_with_duration(self):
        self.assertEqual(self._neg('1101020402011E'), {
            'result': 2, 'result_name': 'modified',
            'unit': 1, 'interval': 30, 'seconds': 30,
            'unit_name': 'seconds',
        })

    def test_rejected(self):
        self.assertEqual(self._neg('11010104020102'), {
            'result': 1, 'result_name': 'rejected',
            'unit': 1, 'interval': 2, 'seconds': 2,
            'unit_name': 'seconds',
        })

    def test_cr_set_tags_and_tenths(self):
        self.assertEqual(self._neg('9101028402020F'), {
            'result': 2, 'result_name': 'modified',
            'unit': 2, 'interval': 15, 'seconds': 1.5,
            'unit_name': 'tenths of seconds',
        })

    def test_malformed_returns_none(self):
        from simtrace_analyser.decode import _decode_poll_negotiation
        self.assertIsNone(self._neg('1102'))
        self.assertIsNone(_decode_poll_negotiation(b'zz'))
        self.assertIsNone(_decode_poll_negotiation('zz'))
        self.assertIsNone(self._neg('0402011E'))  # duration with no result

    def test_envelope_event_codes_and_duration(self):
        r = decode_message(bytes.fromhex(
            '80C200000DD60B19011C820282810402011E9000'))
        cmd = r['cmd']
        self.assertEqual(cmd['type'], 'EVENT DOWNLOAD')
        self.assertEqual(cmd['events'], ['Poll Interval Negotiation'])
        self.assertEqual(cmd['event_codes'], [0x1C])
        self.assertEqual(cmd['duration'], {'value': 30, 'unit': 'seconds'})
        # Empty response data with SW 9000 means accepted.
        self.assertEqual(r['response']['poll_negotiation'], self.ACCEPTED)

    def test_envelope_inline_response_data(self):
        # TS 102 221 V18.4.0 §7.4.2.2 p. 57: ENVELOPE is case 4 and may
        # return response data || SW.  A trace TPDU carries command data
        # then response data then SW.
        r = decode_message(bytes.fromhex(
            '80C200000DD60B19011C820282810402011E'
            '1101020402011E9000'))
        self.assertNotIn('length_mismatch', r)
        self.assertEqual(r['body']['size'], 0x0D)
        self.assertEqual(r['response'], {'poll_negotiation': {
            'result': 2, 'result_name': 'modified',
            'unit': 1, 'interval': 30, 'seconds': 30,
            'unit_name': 'seconds',
        }})

    def test_get_response_poll_negotiation(self):
        data = bytes.fromhex('1101020402011E')
        raw = (bytes.fromhex('00C00000%02x' % len(data)) + data
               + b'\x90\x00')
        r = decode_message(raw, prev={'ins': 0xC2, 'ins_name': 'ENVELOPE',
                                      'sw1': '61',
                                      'envelope_event': 0x1C})
        self.assertEqual(r['response_for'], 'ENVELOPE')
        self.assertEqual(r['response'], {'poll_negotiation': {
            'result': 2, 'result_name': 'modified',
            'unit': 1, 'interval': 30, 'seconds': 30,
            'unit_name': 'seconds',
        }})
        r = decode_message(raw, prev={'ins': 0xC2, 'ins_name': 'ENVELOPE',
                                      'sw1': '61',
                                      'envelope_events': [0x1C]})
        self.assertEqual(r['response'], {'poll_negotiation': {
            'result': 2, 'result_name': 'modified',
            'unit': 1, 'interval': 30, 'seconds': 30,
            'unit_name': 'seconds',
        }})

    def test_get_response_other_event_not_negotiation(self):
        data = bytes.fromhex('1101020402011E')
        raw = (bytes.fromhex('00C00000%02x' % len(data)) + data
               + b'\x90\x00')
        r = decode_message(raw, prev={'ins': 0xC2, 'ins_name': 'ENVELOPE',
                                      'sw1': '61',
                                      'envelope_event': 0x03})
        self.assertNotIn('response', r)

    def test_context_from_decoded_maps_envelope_event(self):
        from simtrace_analyser.database import Database
        db = Database.__new__(Database)
        env = decode_message(bytes.fromhex(
            '80C200000DD60B19011C820282810402011E9000'))
        ctx = db._context_from_decoded(env)
        self.assertEqual(ctx['envelope_event'], 0x1C)
        self.assertEqual(ctx['envelope_events'], [0x1C])
        other = decode_message(bytes.fromhex(
            '80C200000CD60A190103020282811B01029000'))
        self.assertEqual(db._context_from_decoded(other)['envelope_event'], 0x03)
        # An ENVELOPE without an Event list has no event code.
        sms = decode_message(bytes.fromhex(
            '80C2000008D1068202818301009000'))
        self.assertIsNone(db._context_from_decoded(sms)['envelope_event'])
        sel = decode_message(bytes.fromhex('80A40000023F009000'))
        self.assertIsNone(db._context_from_decoded(sel)['envelope_event'])


class TestTrAdditionalInfoAndTimers(unittest.TestCase):
    """TERMINAL RESPONSE additional info and timer objects (TS 102 223
    V18.3.0 §8.12.0 pp. 158-160, §8.12.2 p. 160, §8.12.3 pp. 160-161;
    TS 31.111 V18.12.0 §8.12 pp. 96-97 / §8.12.2 p. 97; TS 102 223
    §6.8.0 pp. 101-102, §8.37/§8.38 pp. 173-174, §6.8.4 p. 102)."""

    def _tr(self, hexstr):
        from simtrace_analyser.decode import _decode_tr_response
        return _decode_tr_response(bytes.fromhex(hexstr))

    def test_me_unable_additional_info(self):
        r = self._tr('83022001')
        self.assertEqual(r['code'], '0x20')
        self.assertEqual(r['name'], 'ME currently unable to process command')
        self.assertEqual(r['additional_info'], '0x01')
        self.assertEqual(r['additional_info_name'], 'Screen is busy')

    def test_ms_3gpp_additions(self):
        # TS 31.111 V18.12.0 §8.12.2 p. 97 adds 03 (SS) and 08 (USSD).
        self.assertEqual(self._tr('83022003')['additional_info_name'],
                         'Terminal currently busy on SS transaction')
        self.assertEqual(self._tr('83022008')['additional_info_name'],
                         'Terminal currently busy on USSD transaction')
        self.assertEqual(self._tr('8302200A')['additional_info_name'],
                         'No NAA active')

    def test_network_unable_only_zero_named(self):
        r = self._tr('83022100')
        self.assertEqual(r['code'], '0x21')
        self.assertEqual(r['additional_info'], '0x00')
        self.assertEqual(r['additional_info_name'],
                         'No specific cause can be given')
        r = self._tr('83022101')
        self.assertEqual(r['additional_info'], '0x01')
        self.assertNotIn('additional_info_name', r)

    def test_unknown_additional_info_kept_as_hex(self):
        r = self._tr('8302200B')
        self.assertEqual(r['additional_info'], '0x0B')
        self.assertNotIn('additional_info_name', r)

    def test_basic_result_unchanged(self):
        r = self._tr('830100')
        self.assertEqual(r['code'], '0x00')
        self.assertEqual(r['name'], 'Command performed successfully')
        self.assertNotIn('additional_info', r)
        self.assertNotIn('additional_info_name', r)

    def test_timer_objects(self):
        r = self._tr('2401032503010203')
        self.assertEqual(r['timer_id'], 3)
        self.assertEqual(r['timer_value'], '10:20:30')
        self.assertEqual(r, {'timer_id': 3, 'timer_value': '10:20:30'})

    def test_timer_cr_tags_and_combined_result(self):
        r = self._tr('830100A40103A503010203')
        self.assertEqual(r['code'], '0x00')
        self.assertEqual(r['name'], 'Command performed successfully')
        self.assertEqual(r['timer_id'], 3)
        self.assertEqual(r['timer_value'], '10:20:30')


class TestQualifiers(unittest.TestCase):
    """Phase 3: §8.6 qualifier decoding for the remaining commands."""

    def _fetch_qual(self, cmd_type, qual):
        inner_hex = '810301%02x%02x820281828d00' % (cmd_type, qual)
        inner = bytes.fromhex(inner_hex)
        body = b'\xd0' + bytes([len(inner)]) + inner
        r = decode_message(
            bytes.fromhex('80120000%02x' % len(body)) + body + b'\x90\x00')
        return r['cmd'].get('qualifier')

    def test_set_up_call_value_table(self):
        self.assertEqual(self._fetch_qual(0x10, 0x04),
                         '0x04 set up call, disconnecting all other calls (if any)')

    def test_display_text_bits(self):
        self.assertEqual(self._fetch_qual(0x21, 0x81),
                         'high priority, wait for user to clear message')
        self.assertIsNone(self._fetch_qual(0x21, 0x00))

    def test_get_inkey_bits(self):
        self.assertEqual(self._fetch_qual(0x22, 0x0B),
                         'alphabet set requested, UCS2 alphabet requested, '
                         'immediate digit response requested')

    def test_get_input_bits(self):
        self.assertEqual(self._fetch_qual(0x23, 0x04),
                         'input shall not be revealed')

    def test_select_item_presentation_and_help(self):
        self.assertEqual(self._fetch_qual(0x24, 0x05),
                         'data values presentation, '
                         'selection using soft key preferred')

    def test_timer_management_ops(self):
        # TS 102 223 §8.6: bits 1-2 — '00' start, '01' deactivate,
        # '10' get current value, '11' RFU.
        self.assertIsNone(self._fetch_qual(0x27, 0x00))  # start = default
        self.assertEqual(self._fetch_qual(0x27, 0x01), 'deactivate timer')
        self.assertEqual(self._fetch_qual(0x27, 0x02),
                         'get current timer value')
        self.assertEqual(self._fetch_qual(0x27, 0x04), '0x04')  # b1-b2=00

    def test_send_sm_packing_bit(self):
        self.assertEqual(self._fetch_qual(0x13, 0x01),
                         'SMS packing by terminal required')

    def test_open_channel_bearer_dependent(self):
        self.assertIn('immediate link establishment',
                      self._fetch_qual(0x40, 0x01))
        self.assertIn('bearer-dependent', self._fetch_qual(0x40, 0x01))

    def test_launch_browser_value_table(self):
        self.assertEqual(self._fetch_qual(0x15, 0x03),
                         "0x03 close browser session and launch new")

    def test_lsi_command_values(self):
        self.assertEqual(self._fetch_qual(0x79, 0x01), '0x01 UICC Platform Reset')

    def test_rfu_byte_commands_stay_raw(self):
        self.assertEqual(self._fetch_qual(0x02, 0xFF), '0xFF')  # MORE TIME
        self.assertIsNone(self._fetch_qual(0x02, 0x00))

    def test_get_inkey_yes_no_suppresses_alphabet_bits(self):
        # b3 (Yes/No) disables the b1/b2 character-set coding per §8.6
        self.assertEqual(self._fetch_qual(0x22, 0x04),
                         'Yes/No response requested')


class TestFileDescriptor(unittest.TestCase):
    """TS 102 221 V18.4.0 Table 11.5 "File descriptor byte", p. 91 (clause
    11.1.1.4.3).

    Descriptor layout (clause 11.1.1.4.3, p. 90): descriptor byte, then a
    mandatory data-coding byte, then record length (2 bytes) and number of
    records (1 byte) — the latter two mandatory for linear-fixed/cyclic
    files and "otherwise they are not applicable".  There is no "number of
    DFs/EFs" field in the descriptor: the second byte of the 0x82 DO is the
    data-coding byte for every file type (ISO 7816-4 Table 12 says the same;
    corpus MF FCP `82 02 78 21` = descriptor 0x78 + data coding 0x21).

    b7 = shareable; b6-b4 = file type; b3-b1 = EF structure under "Not all
    set to 1" in b6-b4: 001 transparent, 010 linear fixed, 110 cyclic, 100
    and 111 RFU; 011 and 101 are blank rows (no meaning defined).  BER-TLV
    is a separate row: b6-b4 = 111 with b3-b1 = 001 -> 0x39 non-shareable /
    0x79 shareable.  ISO 7816-4:2005 Table 14 differs (110/111 cyclic);
    the ETSI/3GPP table wins for UICC.
    """

    def _fdb(self, hexstr):
        from simtrace_analyser.decode import _decode_file_descriptor
        return _decode_file_descriptor(bytes.fromhex(hexstr))

    def test_df_shareable(self):
        r = self._fdb('78')
        self.assertEqual(r['file_type'], 'DF or ADF')
        self.assertEqual(r['shareable'], 'shareable')

    def test_transparent_working_ef(self):
        r = self._fdb('01')
        self.assertEqual(r['file_type'], 'Working EF')
        self.assertEqual(r['structure'], 'transparent')

    def test_cyclic_is_110_not_100(self):
        # Table 11.5: b3-b1 = 110 is cyclic, 100 and 111 are RFU.
        r = self._fdb('06')
        self.assertEqual(r['file_type'], 'Working EF')
        self.assertEqual(r['structure'], 'cyclic')
        r = self._fdb('0e')  # b6-b4 = 001 (Internal EF)
        self.assertEqual(r['file_type'], 'Internal EF')
        self.assertEqual(r['structure'], 'cyclic')

    def test_rfu_structure_bits(self):
        # Table 11.5: b3-b1 = 100 and 111 are RFU.
        self.assertEqual(self._fdb('04')['structure'], 'RFU')
        self.assertEqual(self._fdb('07')['structure'], 'RFU')

    def test_blank_structure_bits_have_no_structure(self):
        # Table 11.5: b3-b1 = 011 and 101 are blank rows - no meaning, so
        # they are not reported as RFU either.
        self.assertNotIn('structure', self._fdb('03'))
        self.assertNotIn('structure', self._fdb('05'))

    def test_ber_tlv_is_39_or_79(self):
        # Table 11.5: b6-b4 = 111 with b3-b1 = 001 -> BER-TLV structure.
        r = self._fdb('39')
        self.assertEqual(r['file_type'], 'Working EF')
        self.assertEqual(r['structure'], 'BER-TLV')
        self.assertEqual(r['shareable'], 'not shareable')
        r = self._fdb('79')
        self.assertEqual(r['file_type'], 'Working EF')
        self.assertEqual(r['structure'], 'BER-TLV')
        self.assertEqual(r['shareable'], 'shareable')

    def test_ber_tlv_data_coding(self):
        # Clause 11.1.1.4.3 (p. 90): after the descriptor byte comes the
        # data coding byte; record length/number of records are only for
        # linear-fixed/cyclic files, so they are absent here.
        r = self._fdb('3921')
        self.assertEqual(r['structure'], 'BER-TLV')
        self.assertEqual(r['data_coding'], '0x21')
        self.assertNotIn('record_length', r)
        self.assertNotIn('num_records', r)

    def test_df_or_adf_is_38_not_ber_tlv(self):
        # Table 11.5: b6-b4 = 111 with b3-b1 = 000 -> DF or ADF.
        r = self._fdb('38')
        self.assertEqual(r['file_type'], 'DF or ADF')
        self.assertNotIn('structure', r)
        self.assertEqual(self._fdb('78')['file_type'], 'DF or ADF')
        # Clause 11.1.1.4.3: the second byte is the data-coding byte, for a
        # DF/ADF too — there is no "number of DFs/EFs" field.
        r = self._fdb('3802')
        self.assertEqual(r['file_type'], 'DF or ADF')
        self.assertEqual(r['data_coding'], '0x02')
        self.assertNotIn('num_dfs_efs', r)
        r = self._fdb('7821')  # corpus MF FCP `82 02 78 21`
        self.assertEqual(r['file_type'], 'DF or ADF')
        self.assertEqual(r['data_coding'], '0x21')
        self.assertNotIn('num_dfs_efs', r)

    def test_rfu_file_type_uses_data_coding(self):
        # The 0x82 DO's second byte is the data-coding byte for every file
        # type, not a "number of DFs/EFs" (clause 11.1.1.4.3 p. 90).
        r = self._fdb('2021')  # b6-b4 = 100 (RFU file type)
        self.assertEqual(r['file_type'], 'RFU')
        self.assertEqual(r['data_coding'], '0x21')
        self.assertNotIn('num_dfs_efs', r)

    def test_cyclic_record_params(self):
        # Same shape as the local corpus's EF.ACM 6F39 FCP (not a committed
        # fixture): `82 05 46 21 00 03 0A` -> shareable Working EF, cyclic,
        # data coding 0x21, record length 3, 10 records.
        r = self._fdb('462100030A')
        self.assertEqual(r['file_type'], 'Working EF')
        self.assertEqual(r['structure'], 'cyclic')
        self.assertEqual(r['data_coding'], '0x21')
        self.assertEqual(r['record_length'], 3)
        self.assertEqual(r['num_records'], 10)

    def test_non_record_file_has_no_record_params(self):
        # Clause 11.1.1.4.3: record length/number of records are "not
        # applicable" outside linear-fixed/cyclic files, even if the bytes
        # are present.
        r = self._fdb('012100300A')
        self.assertEqual(r['structure'], 'transparent')
        self.assertEqual(r['data_coding'], '0x21')
        self.assertNotIn('record_length', r)
        self.assertNotIn('num_records', r)

    def test_fcp_ber_tlv_sfi_fallback(self):
        # BER-TLV EF (`82 02 39 21`) with no `88` DO: the SFI falls back to
        # the FID's five least-significant bits (2F06 & 0x1F = 6).
        from simtrace_analyser.decode import _decode_fcp
        r = _decode_fcp(bytes.fromhex('62088202392183022F06'))
        fd = r['file_descriptor']
        self.assertEqual(fd['file_type'], 'Working EF')
        self.assertEqual(fd['structure'], 'BER-TLV')
        self.assertEqual(fd['data_coding'], '0x21')
        self.assertEqual(r['sfi'], 6)

    def test_fcp_df_or_adf_has_no_sfi(self):
        from simtrace_analyser.decode import _decode_fcp
        r = _decode_fcp(bytes.fromhex('620782013883023F00'))
        self.assertEqual(r['file_descriptor']['file_type'], 'DF or ADF')
        self.assertNotIn('sfi', r)

    def test_remaining_111_combinations_are_rfu(self):
        # Table 11.5: b6-b4 = 111 with b3-b1 other than 000/001 stays RFU.
        r = self._fdb('3e')  # b3-b1 = 110
        self.assertEqual(r['file_type'], 'RFU')
        self.assertNotIn('structure', r)

    def test_record_file_helper(self):
        from simtrace_analyser.decode import _is_record_file
        self.assertTrue(_is_record_file({'structure': 'cyclic'}))
        self.assertFalse(_is_record_file({'structure': 'BER-TLV'}))
        # Documented best-effort path: an unknown structure allows decoding.
        self.assertTrue(_is_record_file({}))
        self.assertTrue(_is_record_file(None))

    def test_type_bits_b6_b4(self):
        # 0x09 = 0b00001001: type bits b6b5b4=001 (Internal), structure 001
        r = self._fdb('09')
        self.assertEqual(r['file_type'], 'Internal EF')
        self.assertEqual(r['structure'], 'transparent')

    def test_record_params(self):
        r = self._fdb('42020030')  # shareable linear, data coding 0x02, rec len 48
        self.assertEqual(r['file_type'], 'Working EF')
        self.assertEqual(r['structure'], 'linear fixed')
        self.assertEqual(r['data_coding'], '0x02')
        self.assertEqual(r['record_length'], 48)

    def test_descriptor_byte_reported(self):
        r = self._fdb('42020030')
        self.assertEqual(r['descriptor_byte'], '42')
        self.assertEqual(self._fdb('80')['descriptor_byte'], '80')

    def test_b8_rfu_row_not_interpreted(self):
        # Table 11.5 p. 91: the b8=1 row is RFU for the whole byte; b7/b6/b3
        # must not be interpreted as shareable/file-type/structure.
        for hexstr in ('80', 'C0', '81', 'FF'):
            r = self._fdb(hexstr)
            self.assertEqual(r['file_type'], 'RFU')
            self.assertNotIn('shareable', r)
            self.assertNotIn('structure', r)
            self.assertNotIn('record_length', r)
            self.assertNotIn('num_records', r)
        self.assertEqual(self._fdb('C0')['descriptor_byte'], 'C0')

    def test_blank_file_type_rows_have_no_file_type(self):
        # Table 11.5 p. 91: b6-b4 = 010/011/101/110 are blank rows (no
        # Meaning defined) — neither file_type nor structure is emitted.
        for hexstr in ('11', '18', '28', '30'):
            r = self._fdb(hexstr)
            self.assertNotIn('file_type', r)
            self.assertNotIn('structure', r)
            self.assertIn('shareable', r)
            self.assertIn('descriptor_byte', r)

    def test_rfu_file_type_still_rfu(self):
        # b6-b4 = 100 is a real RFU row, not a blank row.
        r = self._fdb('20')
        self.assertEqual(r['file_type'], 'RFU')
        self.assertNotIn('structure', r)


class TestFcpTags(unittest.TestCase):
    """Audit: FCP tag registry per ISO T12 / TS 221 §11.1.1.4."""

    def test_ab_is_security_attributes(self):
        from simtrace_analyser.decode import _decode_fcp
        r = _decode_fcp(bytes.fromhex('6204ab02aabb'))
        # outer 6F wrapper → recurse; AB = security attributes template
        self.assertIn('security_attr_template', r)
        self.assertNotIn('short_ef_id', r)

    def test_sfi_tag_88_high_bits(self):
        from simtrace_analyser.decode import _decode_fcp
        # SFI 7 in bits b8-b4 → value byte 0x38
        r = _decode_fcp(bytes.fromhex('880138'))
        self.assertEqual(r['sfi'], 7)

    def test_sfi_fallback_fid_low_bits(self):
        from simtrace_analyser.decode import _decode_fcp
        r = _decode_fcp(bytes.fromhex('83026f7e'))
        self.assertEqual(r['sfi'], 0x1e)  # 6F7E & 0x1F = 30


class TestFcpPartial(unittest.TestCase):
    """FCP `objects` map and structural `error` reporting."""

    def test_clean_objects_map(self):
        from simtrace_analyser.decode import _decode_fcp
        r = _decode_fcp(bytes.fromhex('62088202392183022F06'))
        self.assertEqual(r['objects'], {'82': '3921', '83': '2F06'})
        self.assertNotIn('error', r)

    def test_unknown_tag_preserved_in_objects(self):
        from simtrace_analyser.decode import _decode_fcp
        r = _decode_fcp(bytes.fromhex('6207820278219901AB'))
        self.assertEqual(r['objects']['99'], 'AB')
        self.assertEqual(r['objects']['82'], '7821')
        self.assertNotIn('error', r)

    def test_first_occurrence_wins_in_objects(self):
        from simtrace_analyser.decode import _decode_fcp
        r = _decode_fcp(bytes.fromhex('62088002001080020020'))
        self.assertEqual(r['objects']['80'], '0010')
        # Decoded fields agree with the objects map (first occurrence wins).
        self.assertEqual(r['file_size'], 16)

    def test_a5_wrapper_objects_use_effective_body(self):
        from simtrace_analyser.decode import _decode_fcp
        r = _decode_fcp(bytes.fromhex('a50a82017883023f00800110'))
        self.assertEqual(r['wrapper'], 'A5')
        self.assertEqual(r['objects'], {'82': '78', '83': '3F00', '80': '10'})
        self.assertNotIn('error', r)

    def test_truncated_inner_tlv_keeps_earlier_fields_with_error(self):
        from simtrace_analyser.decode import _decode_fcp
        # 62 len 7: complete 82 02 78 21 then 83 03 with only 1 byte.
        r = _decode_fcp(bytes.fromhex('62078202782183033F'))
        self.assertEqual(r['template'], 'FCP')
        self.assertEqual(r['file_descriptor']['file_type'], 'DF or ADF')
        self.assertEqual(r['file_descriptor']['descriptor_byte'], '78')
        self.assertNotIn('file_id', r)
        self.assertEqual(r['objects'], {'82': '7821'})
        self.assertEqual(r['error'], 'TLV 83 declares 3 bytes, only 1 available')

    def test_truncated_outer_template_partial_decode_with_error(self):
        from simtrace_analyser.decode import _decode_fcp
        # 62 declares 9 bytes but only 8 follow; the inner objects still parse.
        r = _decode_fcp(bytes.fromhex('62098202782183023F00'))
        self.assertEqual(r['template'], 'FCP')
        self.assertEqual(r['file_id'], '3F00')
        self.assertEqual(r['file_descriptor']['file_type'], 'DF or ADF')
        self.assertEqual(r['objects'], {'82': '7821', '83': '3F00'})
        self.assertIn('declares 9 bytes, only 8 available', r['error'])

    def test_trailing_incomplete_bytes_error(self):
        from simtrace_analyser.decode import _decode_fcp
        r = _decode_fcp(bytes.fromhex('620582027821FF'))
        self.assertEqual(r['file_descriptor']['descriptor_byte'], '78')
        self.assertEqual(r['error'], 'trailing incomplete bytes: FF')
        self.assertNotIn('error', _decode_fcp(bytes.fromhex('620482027821')))

    def test_indefinite_length_reports_error_without_raising(self):
        from simtrace_analyser.decode import _decode_fcp
        r = _decode_fcp(bytes.fromhex('6280027801'))
        self.assertIn('indefinite length', r['error'])

    def test_valid_existing_fcps_have_no_error(self):
        from simtrace_analyser.decode import _decode_fcp
        for hexstr in ('8202012183026f07800109810109',
                       '8202412183026f7e880158',
                       '6f0d620b82017883022fe280020010',
                       '6f0b82017883022fe280020010',
                       '640782017883023f00',
                       '880138'):
            self.assertNotIn('error', _decode_fcp(bytes.fromhex(hexstr)), hexstr)

    def test_malformed_inputs_never_raise(self):
        from simtrace_analyser.decode import _decode_fcp
        for raw in (b'', b'\x62', b'\x62\x01', b'\x62\x81',
                    bytes.fromhex('6281'), bytes.fromhex('62ff'),
                    bytes.fromhex('6f0d62')):
            r = _decode_fcp(raw)
            self.assertIsInstance(r, dict)

    def test_6f_wrapping_62_reports_fci(self):
        from simtrace_analyser.decode import _decode_fcp
        r = _decode_fcp(bytes.fromhex('6f0d620b82017883022fe280020010'))
        self.assertEqual(r['template'], 'FCI')
        self.assertEqual(r['file_id'], '2FE2')
        self.assertEqual(r['objects']['83'], '2FE2')
        self.assertNotIn('error', r)


class TestNewFileDecoders(unittest.TestCase):
    """Audit: file decoders added per UICC_FILES.md."""

    def test_ecc_bcd_and_esc(self):
        # TS 51.011 10.3.27 pp. 58-59: DF.GSM EF.ECC is transparent, 3-byte
        # codes only (no emergency category byte): 6 BCD digits packed
        # nibble-wise with unused F nibbles.
        from simtrace_analyser.decode import _decode_ecc_sim
        self.assertEqual(_decode_ecc_sim(bytes.fromhex('19F1FF')), {'number': '911'})
        self.assertEqual(_decode_ecc_sim(bytes.fromhex('11F2FF')), {'number': '112'})
        self.assertEqual(_decode_ecc_sim(bytes.fromhex('19F1FF11F2FF')),
                         {'numbers': ['911', '112']})
        self.assertEqual(_decode_ecc_sim(bytes.fromhex('FFFFFFFF')), {'empty': True})

    def test_kc_ksi(self):
        from simtrace_analyser.decode import _decode_kc
        r = _decode_kc(bytes.fromhex('0011223344556677' + '07'), p1=None)
        self.assertEqual(r['kc'], '0011223344556677')
        self.assertEqual(r['ksi'], 0)

    def test_opl_record(self):
        from simtrace_analyser.decode import _decode_opl
        # PLMN 250-01 (52 f0 f1), LAC 0000..FFFE, PNN rec 1
        r = _decode_opl(bytes.fromhex('52f0100000fffe01'), p1=None)
        self.assertEqual(r['mcc'], '250')
        self.assertEqual(r['mnc'], '01')
        self.assertEqual(r['lac_range'], ['0000', 'FFFE'])
        self.assertEqual(r['pnn_record'], 1)

    def test_ext1(self):
        from simtrace_analyser.decode import _decode_ext1
        raw = bytes.fromhex('03' + '21f39210000000000000' + 'ff' + 'ff')
        r = _decode_ext1(raw, p1=None)
        self.assertTrue(r['number'].startswith('123'))
        self.assertIsNone(r['ccp'])
        self.assertIsNone(r['ext'])

    def test_ad(self):
        from simtrace_analyser.decode import _decode_ad
        r = _decode_ad(bytes.fromhex('00000003'), p1=None)
        self.assertEqual(r['op_mode'], 'normal operation')
        self.assertEqual(r['mnc_length'], 3)

    def test_acl(self):
        from simtrace_analyser.decode import _decode_acl
        r = _decode_acl(bytes.fromhex('01dd08696e7465726e6574'), p1=None)
        self.assertEqual(r['apns'], ['internet'])

    def test_spdi(self):
        from simtrace_analyser.decode import _decode_spdi
        # Standard form: A3 wrapping inner '80' TLVs, one PLMN each
        r = _decode_spdi(bytes.fromhex('a30a8003' '52f010' '8003' '72f010'), p1=None)
        self.assertEqual(r['plmns'], [{'mcc': '250', 'mnc': '01'},
                                      {'mcc': '270', 'mnc': '01'}])

    def test_spdi_bare_records_fallback(self):
        from simtrace_analyser.decode import _decode_spdi
        r = _decode_spdi(bytes.fromhex('a306' '52f010' '00f110'), p1=None)
        self.assertEqual(r['plmns'], [{'mcc': '250', 'mnc': '01'},
                                      {'mcc': '001', 'mnc': '01'}])

    def test_spdi_read_binary_regression(self):
        # stk_test1 session msg 14036: READ BINARY of EF_SPDI crashed
        # _build_summary (plmns were strings, not dicts) → whole message
        # decoded as None ("No decoded data available").
        prev = {'sel': {'fid': '6fcd', 'name': 'EF_SPDI',
                        'structure': 'transparent'},
                'ins': 0xA4, 'ins_name': 'SELECT', 'sw1': '61'}
        r = decode_message(bytes.fromhex(
            '00b000000da305800352f020ffffffffffff9000'), prev=prev)
        self.assertEqual(r['file']['plmns'],
                         [{'mcc': '250', 'mnc': '02'}])
        self.assertIn('250/02', r['summary'])

    def test_smsp(self):
        from simtrace_analyser.decode import _decode_smsp
        raw = bytes.fromhex('00' + '00' + 'ff' * 24 + '000000')
        r = _decode_smsp(raw, p1=None)
        self.assertEqual(r['param_indicators'], '0x00')

    def test_cbmir_multiple_ranges(self):
        from simtrace_analyser.decode import _decode_cbmir
        r = _decode_cbmir(bytes.fromhex('00 01 00 02' .replace(' ', '') + 'fffe0000'), p1=None)
        self.assertEqual(r['ranges'], [[1, 2], [65534, 0]])

    def test_missing_apdu_spec_names(self):
        from simtrace_analyser.decode import decode_message
        for ins, name in [('d0', 'WRITE BINARY'), ('a0', 'SEARCH BINARY'),
                          ('b3', 'READ RECORD (odd INS)'),
                          ('c3', 'ENVELOPE (odd INS)'),
                          ('7a', 'EXCHANGE CAPABILITIES'),
                          ('d4', 'RESIZE FILE'),
                          ('2a', 'PERFORM SECURITY OPERATION'),
                          ('46', 'GENERATE ASYMMETRIC KEY PAIR')]:
            r = decode_message(bytes.fromhex('00' + ins + '000000' + '9000'))
            self.assertEqual(r['ins_name'], name, ins)


class TestSwUiccSpecific(unittest.TestCase):
    """TS 102 221 UICC-specific SWs (tables 10.7-10.15)."""

    def _sw(self, hexstr):
        from simtrace_analyser.decode import decode_sw
        return decode_sw(bytes.fromhex(hexstr))

    def test_91xx_proactive_pending(self):
        self.assertEqual(self._sw('9107')['name'],
                         'Proactive command pending (7 bytes)')
        self.assertEqual(self._sw('910b')['name'],
                         'Proactive command pending (11 bytes)')

    def test_62f_more_data(self):
        self.assertEqual(self._sw('62f1')['name'], 'More data available')
        self.assertEqual(self._sw('62f2')['name'],
                         'More data available and proactive command pending')
        self.assertEqual(self._sw('62f3')['name'], 'Response data available')

    def test_63f_not_pin_failure(self):
        # 63F1/F2 are "more data expected", NOT PIN retries
        self.assertEqual(self._sw('63f1')['name'], 'More data expected')
        self.assertEqual(self._sw('63f2')['name'],
                         'More data expected and proactive command pending')

    def test_63cx_still_pin_retries(self):
        self.assertIn('retries remaining', self._sw('63c3')['name'])
        self.assertIn('Verification failed', self._sw('63c3')['name'])

    def test_sat_busy_and_auth_errors(self):
        self.assertEqual(self._sw('9300')['name'], 'SIM Application Toolkit busy')
        self.assertEqual(self._sw('9850')['name'],
                         'INCREASE cannot be performed, max value reached')
        self.assertEqual(self._sw('9862')['name'],
                         'Authentication error, application specific')
        self.assertEqual(self._sw('9863')['name'],
                         'Security session or association expired')
        self.assertEqual(self._sw('9864')['name'],
                         'Minimum UICC suspension time too long')

    def test_6401_immediate_response(self):
        self.assertEqual(self._sw('6401')['name'],
                         'Execution error — immediate response required')

    def test_6500_nv_memory_changed(self):
        # TS 102 221 table 10.10: 6500 = no info given, NV memory CHANGED
        name = self._sw('6500')['name']
        self.assertIn('NV memory changed', name)
        self.assertNotEqual(name, 'Execution error — memory failure')

    def test_existing_patterns_intact(self):
        self.assertIn('GET RESPONSE', self._sw('6110')['name'])
        self.assertIn('correct length is 0x38', self._sw('6c38')['name'])
        self.assertIsNone(self._sw('6205')['name'])


class TestSecuredCiphering(unittest.TestCase):
    """Ciphered SCP80 packets: on-wire CNTR/PCNTR/RC are ciphertext
    (TS 102 225 Table 2 note 1) — flagged, not shown as real values."""

    def test_ciphered_packet_flagged(self):
        # stk_test1-style SMS-PP DOWNLOAD secured packet (ciphering on):
        # CNTR on the wire is ciphertext; the card's real counter (~200)
        # is only recoverable after 3DES decryption.
        from simtrace_analyser.decode import _decode_secured_packet
        sec = bytes.fromhex('003815160115 15b000011830a44e4191ad45d0ec'
                            '2a291315986468a539d248fcdce7952c31cd635baec'
                            '7e93a5d567b59f6283316c0dad8603bf3'.replace(' ', ''))
        r = _decode_secured_packet(sec)
        self.assertTrue(r['ciphered'])
        self.assertTrue(r['spi']['ciphering'])
        self.assertEqual(r['cntr'], '1830A44E41')  # wire bytes kept, flagged

    def test_unciphered_packet_plain_cntr(self):
        # SPI1 = 0x10: counter present, NO ciphering, RC/CC/DS none →
        # CNTR is genuine plaintext (e.g. 200 = 0x00000000C8).
        from simtrace_analyser.decode import _decode_secured_packet
        sec = bytes.fromhex('00100d10011515b0000100000000c800aabb')
        r = _decode_secured_packet(sec)
        self.assertFalse(r['ciphered'])
        self.assertEqual(r['cntr'], '00000000C8')
        self.assertNotIn('rc_cc_ds', r)

    def test_response_packet_ciphered_flag(self):
        from simtrace_analyser.decode import _decode_response_packet
        body = bytes.fromhex('001f0a00000000000000500000ab12800101230d08a0000001510000000f9a9000')
        r = _decode_response_packet(body, ciphered=True)
        self.assertTrue(r['ciphered'])
        r2 = _decode_response_packet(body)
        self.assertFalse(r2['ciphered'])

    def test_por_ciphered_via_context(self):
        # GET RESPONSE after a ciphered ENVELOPE: the response packet's
        # ciphered flag flows from the command's SPI2.b5 via prev context.
        prev = {'ins': 0xC2, 'ins_name': 'ENVELOPE', 'sw1': '61',
                'por_ciphered': True}
        raw = bytes.fromhex('80c0000019' +
                            '0271' +
                            '001f0a00000000000000500000ab12800101230d08a0000001510000000f9a9000'[:0x19 * 2] +
                            '9000')
        r = decode_message(raw, prev=prev)
        self.assertTrue(r['response']['ciphered'])

    def test_cipher_block_contiguous(self):
        # cipher_block = the on-wire ciphered octets (CNTR..end) and equals
        # the reassembled cntr+pcntr+rc+data — what a client-side decryptor
        # feeds to 3DES/AES-CBC.
        from simtrace_analyser.decode import _decode_secured_packet
        sec = bytes.fromhex('00381516011515b000011830a44e4191ad45d0ec'
                            '2a291315986468a539d248fcdce7952c31cd635baec'
                            '7e93a5d567b59f6283316c0dad8603bf3'.replace(' ', ''))
        r = _decode_secured_packet(sec)
        self.assertEqual(len(r['cipher_block']) // 2, 48)
        self.assertEqual(r['cipher_block'],
                         (r['cntr'] + f'{r["pcntr"]:02X}' + r['rc_cc_ds'] + r['data']))
        self.assertEqual(r['kic_raw'], 0x15)
        self.assertEqual(r['kid_raw'], 0x15)

    def test_aes_algorithm_recognized(self):
        # AES must stay recognized for ciphering (KIc nibble 2) and for the
        # CC (KID nibble 2 = AES-CMAC) — the client-side decryptor relies on it.
        from simtrace_analyser.decode import _KIC_ALGO, _KID_CC_ALGO
        self.assertEqual(_KIC_ALGO[0x02], 'AES-CBC')
        self.assertEqual(_KID_CC_ALGO[0x02], 'AES-CMAC')


class TestSpiBits(unittest.TestCase):
    """TS 102 225 §5.1.1: SPI1 b3 = ciphering, SPI2 b5 = PoR ciphering."""

    def _spi(self, spi_hex):
        from simtrace_analyser.decode import _decode_secured_packet
        # CPL(2) CHL(1)=0x0D SPI(2) KIc KID TAR(3) CNTR(5) PCNTR + 1 data byte
        body = bytes.fromhex('000d0d' + spi_hex + '1505000001000000000000aa')
        return _decode_secured_packet(body)['spi']

    def test_spi1_ciphering_b3(self):
        # 0x16 = 0001 0110: b3=1 → ciphering ON; old code checked b4 (0x08) → False
        self.assertTrue(self._spi('1605')['ciphering'])
        # 0x12 = 0001 0010: b3=0 → ciphering OFF
        self.assertFalse(self._spi('1205')['ciphering'])
        # 0x04 = 0000 0100: only b3 set → ciphering ON
        self.assertTrue(self._spi('0405')['ciphering'])

    def test_spi2_por_ciphered_b5(self):
        # 0x10 = 0001 0000: b5=1 → PoR ciphered; old code checked b6 (0x20) → False
        self.assertTrue(self._spi('0510')['por_ciphered'])
        # 0x20 = 0010 0000: b6=0... wait, b5=0 → NOT ciphered
        self.assertFalse(self._spi('0520')['por_ciphered'])

    def test_por_transport_field(self):
        # TS 31.115: SPI2 b6 (0x20) = PoR transport (0 = SMS-DELIVER-REPORT, 1 = SMS-SUBMIT)
        self.assertEqual(self._spi('0500')['por_transport'], 'SMS-DELIVER-REPORT')
        self.assertEqual(self._spi('0520')['por_transport'], 'SMS-SUBMIT')


class TestApduSpecCoverage(unittest.TestCase):
    """Newly added APDU_SPEC entries decode with names."""

    def _ins(self, cla, ins, p1p2='0000', body='', le=''):
        raw = bytes.fromhex(cla + ins + p1p2 + '%02x' % (len(body) // 2) + body + le)
        return decode_message(raw)['ins_name']

    def test_update_binary_odd_ins(self):
        r = self._ins('00', 'd7', '0010', 'aabb')
        self.assertEqual(r, 'UPDATE BINARY (odd INS)')

    def test_update_record_odd_ins(self):
        r = self._ins('00', 'dd', '0104', 'aabb')
        self.assertEqual(r, 'UPDATE RECORD (odd INS)')

    def test_write_record(self):
        r = self._ins('00', 'd2', '0104', 'aabb')
        self.assertEqual(r, 'WRITE RECORD')

    def test_external_authenticate(self):
        r = self._ins('00', '82', '0100', 'aabbccdd')
        self.assertEqual(r, 'EXTERNAL AUTHENTICATE')

    def test_general_authenticate(self):
        r = self._ins('00', '86', '0000', '7c0aa50401020304')
        self.assertEqual(r, 'GENERAL AUTHENTICATE')

    def test_manage_security_environment(self):
        r = self._ins('00', '22', '41a4', '')
        self.assertEqual(r, 'MANAGE SECURITY ENVIRONMENT')

    def test_erase_binary(self):
        r = self._ins('00', '0e', '0010', '0020')
        self.assertEqual(r, 'ERASE BINARY')

    def test_erase_records(self):
        r = self._ins('00', '0c', '0304', '')
        self.assertEqual(r, 'ERASE RECORDS')

    def test_manage_lsi(self):
        r = self._ins('80', '7c', '0000', '0201')
        self.assertEqual(r, 'MANAGE LSI')


class TestFileAttribution(unittest.TestCase):
    """Non-SFI READ/UPDATE attribute to the last file selected in the
    channel — even when the file has no content decoder (mobileid
    session 63 regression: UPDATE BINARY after a proactive group)."""

    SEL_SMSS = {'sel': {'fid': '6f43', 'name': 'EF_SMSS', 'structure': 'transparent'}}

    def _upd(self, prev):
        raw = bytes.fromhex('00d6000004aabbccdd' + '9000')
        return decode_message(raw, prev=prev)

    def test_update_atributed_without_content_decoder(self):
        # EF_SMSS (6F43) has no FILE_DECODERS entry — attribution must
        # still carry the file name.
        r = self._upd(dict(self.SEL_SMSS, ins=0xB0, ins_name='SELECT', sw1='61'))
        self.assertEqual(r['file'], {'fid': '6f43', 'ef': 'EF_SMSS'})

    def test_update_with_content_decoder_wins(self):
        prev = dict(self.SEL_SMSS, ins=0xB0, ins_name='SELECT', sw1='61')
        prev['sel'] = {'fid': '6f7e', 'name': 'EF_LOCI', 'structure': 'transparent'}
        raw = bytes.fromhex('00d600000b' + '00' * 11 + '9000')
        r = decode_message(raw, prev=prev)
        self.assertEqual(r['file']['ef'], 'EF_LOCI')
        self.assertIn('mcc', r['file'])

    def test_update_nonzero_offset_attributed(self):
        # Content decode skipped for non-zero offset, attribution kept.
        raw = bytes.fromhex('00d6001004aabbccdd' + '9000')
        r = decode_message(raw, prev=dict(self.SEL_SMSS, ins=0xB0,
                                          ins_name='SELECT', sw1='61'))
        self.assertEqual(r['file']['ef'], 'EF_SMSS')

    def test_get_response_attribution(self):
        # READ BINARY (61 XX) → GET RESPONSE on a decoder-less file
        prev = dict(self.SEL_SMSS, ins=0xB0, ins_name='READ BINARY', sw1='61',
                    file_ok=True)
        raw = bytes.fromhex('00c0000002' + 'cafe' + '9000')
        r = decode_message(raw, prev=prev)
        self.assertEqual(r['file'], {'fid': '6f43', 'ef': 'EF_SMSS'})


class TestClaDecode(unittest.TestCase):
    """ISO 7816-4 §5.1.1 first/further interindustry CLA coding."""

    def _cla(self, value):
        from simtrace_analyser.decode import decode_cla
        return decode_cla(value)

    def test_basic_channel_iso(self):
        r = self._cla(0x00)
        self.assertEqual(r['channel'], 0)
        self.assertEqual(r['secure_messaging'], 'none')
        self.assertEqual(r['chain'], 'last or only')

    def test_sm_header_authenticated(self):
        # 0x1C = 0001 1100: SM bits b4-b3 = 11 → header authenticated
        r = self._cla(0x1c)
        self.assertEqual(r['secure_messaging'], 'SM header authenticated')

    def test_sm_proprietary(self):
        # 0x04 = 0000 0100: b4-b3 = 01 → proprietary secure messaging;
        # 0x0C = b4-b3 = 11 → header authenticated (ISO 7816-4 Table 2).
        r = self._cla(0x04)
        self.assertEqual(r['secure_messaging'], 'proprietary')
        r = self._cla(0x0c)
        self.assertEqual(r['channel'], 0)
        self.assertEqual(r['secure_messaging'], 'SM header authenticated')

    def test_chain_bit_b5(self):
        # 0x10 = 0001 0000: b5=1 → first or continuing command of chain
        # (ISO 7816-4 §5.1.1 Table 2).
        r = self._cla(0x10)
        self.assertEqual(r['chain'], 'first or continuing')

    def test_reserved_class_001x(self):
        # 0x20 = 0010 0000: the '001x xxxx' range is reserved by ISO
        # 7816-4; its bits carry no defined SM/chaining meaning.
        r = self._cla(0x20)
        self.assertEqual(r['interclass'], 'reserved (ISO 7816-4)')
        self.assertEqual(r['chain'], 'n/a')
        self.assertEqual(r['secure_messaging'], 'n/a')

    def test_further_interindustry_channel_offset(self):
        # 0x40 = 0100 0000: further format, channel = b4-b1 + 4 = 4
        r = self._cla(0x40)
        self.assertEqual(r['interclass'], 'inter-industry (further format)')
        self.assertEqual(r['channel'], 4)

    def test_extended_channels_iso(self):
        # TS 102 221 §10.3: the further-interindustry coding carries the
        # extended channels 4-19 in b4-b1 (ISO 7816-4 §5.1.1 Table 3).
        for cla, channel in ((0x44, 8), (0x49, 13), (0x4a, 14), (0x4f, 19),
                             (0x60, 4), (0x6f, 19)):
            r = self._cla(cla)
            self.assertEqual(r['channel'], channel, f'CLA {cla:#04x}')
        # b6 of the further format is the SM indication, b5 the chaining bit.
        self.assertEqual(self._cla(0x60)['secure_messaging'],
                         'SM header not authenticated')
        self.assertEqual(self._cla(0x70)['chain'], 'first or continuing')

    def test_extended_channels_etsi(self):
        # TS 102 221 Table 10.4a: the ETSI '11x0 xxxx' coding addresses the
        # extended channels too (b4-b1 + 4).
        for cla, channel in ((0xc0, 4), (0xc5, 9), (0xcf, 19), (0xe0, 4),
                             (0xe5, 9), (0xef, 19)):
            r = self._cla(cla)
            self.assertEqual(r['interclass'],
                             'ETSI-defined (extended logical channels)',
                             f'CLA {cla:#04x}')
            self.assertEqual(r['channel'], channel, f'CLA {cla:#04x}')
        # b6 is the SM indication (Table 10.4b), b5 must be 0.
        self.assertEqual(self._cla(0xe5)['secure_messaging'],
                         'SM header not authenticated')
        self.assertEqual(self._cla(0xc5)['secure_messaging'], 'none')

    def test_etsi_uicc(self):
        r = self._cla(0x80)
        self.assertEqual(r['interclass'], 'ETSI-defined (UICC/USIM)')
        self.assertEqual(r['channel'], 0)
        # The low nibble of the ETSI classes carries SM (b4-b3) and the
        # standard channel (b2-b1), TS 102 221 Table 10.3/10.4.
        r = self._cla(0x8c)
        self.assertEqual(r['interclass'], 'ETSI-defined (UICC/USIM)')
        self.assertEqual(r['channel'], 0)
        self.assertEqual(r['secure_messaging'], 'SM header authenticated')
        r = self._cla(0x83)
        self.assertEqual(r['channel'], 3)

    def test_etsi_sim(self):
        r = self._cla(0xa0)
        self.assertEqual(r['interclass'], 'ETSI-defined (SIM/GSM)')
        r = self._cla(0xa3)
        self.assertEqual(r['interclass'], 'ETSI-defined (SIM/GSM)')
        self.assertEqual(r['channel'], 3)

    def test_proprietary_and_invalid(self):
        # b5 = 1 contradicts the ETSI class codings (TS 102 221 §10.1.1) and
        # 0xFF is invalid; both keep the best-effort channel reading.
        self.assertEqual(self._cla(0x90)['interclass'], 'proprietary')
        self.assertEqual(self._cla(0xd5)['channel'], 9)
        self.assertEqual(self._cla(0xff)['interclass'], 'invalid (ISO 7816-4)')

    def test_cla_channel_helper(self):
        # The tracker/state paths share this helper with decode_cla.
        from simtrace_analyser.decode import cla_channel
        self.assertEqual(cla_channel(0x00), 0)
        self.assertEqual(cla_channel(0x03), 3)
        self.assertEqual(cla_channel(0x80), 0)
        self.assertEqual(cla_channel(0x44), 8)
        self.assertEqual(cla_channel(0x4f), 19)
        self.assertEqual(cla_channel(0xef), 19)

    def test_looks_like_apdu(self):
        from simtrace_analyser.decode import looks_like_apdu
        self.assertTrue(looks_like_apdu(bytes.fromhex('00a40004023f00')))
        self.assertTrue(looks_like_apdu(bytes.fromhex('80f2000000')))
        self.assertFalse(looks_like_apdu(b''))
        self.assertFalse(looks_like_apdu(bytes.fromhex('00a4')))
        self.assertFalse(looks_like_apdu(bytes.fromhex('ff10957aff10957a')))
        self.assertFalse(looks_like_apdu(bytes.fromhex('2d6ccfb0ff')))
        self.assertFalse(looks_like_apdu(bytes.fromhex('31e073fe211b66')))


class TestLineEvents(unittest.TestCase):
    """sigrok-iso7816-stream RST/VCC line events (GSMTAP 0x10/0x11)."""

    def _dec(self, kind, payload):
        from simtrace_analyser.decode import decode_line_event
        return decode_line_event(bytes.fromhex(payload), kind)

    def test_rst_asserted(self):
        r = self._dec('rst', '010000')
        self.assertEqual(r['type'], 'rst')
        self.assertEqual(r['event'], 'reset asserted')
        self.assertEqual(r['label'], 'RESET ASSERTED')
        self.assertEqual(r['level'], 'low')

    def test_rst_deasserted(self):
        r = self._dec('rst', '000100')
        self.assertEqual(r['event'], 'reset de-asserted')
        self.assertEqual(r['label'], 'RST de-asserted — ATR follows')
        self.assertEqual(r['level'], 'high')

    def test_vcc_on(self):
        r = self._dec('vcc', '010100')
        self.assertEqual(r['event'], 'power applied')
        self.assertEqual(r['label'], 'VCC ON (power-up)')
        self.assertEqual(r['level'], 'high')

    def test_vcc_off(self):
        r = self._dec('vcc', '000000')
        self.assertEqual(r['event'], 'power removed')
        self.assertEqual(r['label'], 'VCC OFF (power-down)')
        self.assertEqual(r['level'], 'low')

    def test_db_roundtrip_label(self):
        # rst/vcc must be decoded server-side (database.py dispatch) so the
        # PWA receives decoded.label/event, not just the raw bytes.
        import tempfile
        from simtrace_analyser.database import Database
        with tempfile.NamedTemporaryFile(suffix='.db') as tmp:
            db = Database(tmp.name)
            sid = db.create_session('capture')
            db.insert_message(sid, 0.1, 'rst', bytes.fromhex('000100'), 0)
            db.insert_message(sid, 0.2, 'vcc', bytes.fromhex('010100'), 0)
            msgs = db.get_messages(sid)
            self.assertEqual(msgs[0]['decoded']['label'], 'RST de-asserted — ATR follows')
            self.assertEqual(msgs[1]['decoded']['label'], 'VCC ON (power-up)')

    def test_sniff_routing(self):
        from simtrace_analyser.decode import decode_sniff_msg
        self.assertEqual(decode_sniff_msg(b'\x01\x00\x00', 'rst')['type'], 'rst')
        self.assertEqual(decode_sniff_msg(b'\x00\x01\x00', 'vcc')['type'], 'vcc')

    def test_bad_fcs_flag_marks_tpdu(self):
        from simtrace_analyser.decode import decode_sniff_msg
        r = decode_sniff_msg(b'\x80\xf2\x00\x00\x00', 'tpdu', flags=0x01)
        self.assertIn('bad FCS (desynced)', r['errors'])

    def test_bad_fcs_flag_marks_rst(self):
        from simtrace_analyser.decode import decode_sniff_msg
        r = decode_sniff_msg(b'\x01\x00\x00', 'rst', flags=0x01)
        self.assertIn('bad FCS (desynced)', r['errors'])
        self.assertEqual(r['event'], 'reset asserted')

    def test_no_fcs_flag_no_error(self):
        from simtrace_analyser.decode import decode_sniff_msg
        r = decode_sniff_msg(b'\x01\x00\x00', 'rst', flags=0)
        self.assertNotIn('errors', r)

    def test_short_payload(self):
        r = self._dec('rst', '01')
        self.assertEqual(r['type'], 'rst')
        self.assertNotIn('event', r)

    def test_rst_clk_extension(self):
        # v1.9.0 payload: direction, level, flags(bit0=CLK), clk_hz_be32.
        r = self._dec('rst', '000101003d0900')  # 4 MHz
        self.assertEqual(r['event'], 'reset de-asserted')
        self.assertEqual(r['clk_hz'], 4000000)

    def test_rst_clk_extension_asserted(self):
        r = self._dec('rst', '010001003d0900')  # 4 MHz
        self.assertEqual(r['event'], 'reset asserted')
        self.assertEqual(r['clk_hz'], 4000000)

    def test_rst_clk_flag_absent(self):
        r = self._dec('rst', '000100003d0900')
        self.assertNotIn('clk_hz', r)

    def test_rst_clk_flag_truncated(self):
        # Flag says CLK follows but the payload is too short — ignore.
        r = self._dec('rst', '000101003d09')
        self.assertNotIn('clk_hz', r)

    def test_db_atr_data_rate(self):
        # CLK from RST → data rate on the following ATR; rate consumed once,
        # so a second ATR without a preceding RST has no rate.
        import tempfile
        from simtrace_analyser.database import Database
        with tempfile.NamedTemporaryFile(suffix='.db') as tmp:
            db = Database(tmp.name)
            sid = db.create_session('capture')
            db.insert_message(sid, 0.1, 'rst', bytes.fromhex('000101003d0900'), 0)
            db.insert_message(sid, 0.2, 'atr', bytes.fromhex('3B12110000'), 0)
            db.insert_message(sid, 0.3, 'atr', bytes.fromhex('3B12110000'), 0)
            msgs = db.get_messages(sid)
            self.assertEqual(msgs[1]['decoded']['data_rate'], 10753)  # 4 MHz / 372
            self.assertEqual(msgs[1]['decoded']['etu_us'], 93.0)
            self.assertNotIn('data_rate', msgs[2]['decoded'])

    def test_db_atr_rate_backfill(self):
        # Ordering caveat: a short ATR can be emitted before the RST event
        # that measured its CLK rate — the rate is backfilled onto it.
        import tempfile
        from simtrace_analyser.database import Database
        with tempfile.NamedTemporaryFile(suffix='.db') as tmp:
            db = Database(tmp.name)
            sid = db.create_session('capture')
            db.insert_message(sid, 0.1, 'atr', bytes.fromhex('3B12110000'), 0)
            db.insert_message(sid, 0.2, 'rst', bytes.fromhex('000101003d0900'), 0)
            msgs = db.get_messages(sid)
            self.assertEqual(msgs[0]['decoded']['data_rate'], 10753)


class TestSpecTables(unittest.TestCase):
    """The file/SFI dictionaries are spec-sourced: this pins them against
    tests/data/spec_files.json (extracted from the PDFs in docs/uicc/)."""

    @classmethod
    def setUpClass(cls):
        import json
        import pathlib
        cls.fixture = json.loads(
            (pathlib.Path(__file__).parent / 'data' / 'spec_files.json')
            .read_text())

    def test_file_name_is_df_aware(self):
        from simtrace_analyser.decode import _file_name
        # 4F09: SUPI-as-NAI under DF_5GS, group communication under DF_ProSe.
        self.assertEqual(_file_name('4f09', '5fc0'), 'EF_SUPI_NAI')
        self.assertEqual(_file_name('4f09', '5f90'), 'EF_PROSE_GC')
        # 6F07: IMSI in the USIM/SIM, the ISIM service table in the ISIM.
        self.assertEqual(_file_name('6f07', '7fff'), 'EF_IMSI')
        self.assertEqual(_file_name('6f07', '7f20'), 'EF_IMSI')
        self.assertEqual(_file_name('6f07', 'aid:a0000000871004'), 'EF_IST')
        # 6F4E: EF_EXT4 under DF_TELECOM, EF_EXT5 in the USIM ADF.
        self.assertEqual(_file_name('6f4e', '7f10'), 'EF_EXT4')
        self.assertEqual(_file_name('6f4e', '7fff'), 'EF_EXT5')
        # Without a DF the unambiguous flat table is the fallback; a FID
        # that is ambiguous (or unknown) stays numeric.
        self.assertEqual(_file_name('2fe2'), 'EF_ICCID')
        self.assertEqual(_file_name('2fe2', '7fff'), 'EF_ICCID')
        self.assertEqual(_file_name('4f09'), '4F09')
        self.assertEqual(_file_name('1234', '7fff'), '1234')

    def test_file_tables_cover_the_pinned_specs(self):
        from simtrace_analyser.decode import _file_name
        for df, files in self.fixture['files'].items():
            for fid, name in files.items():
                self.assertEqual(_file_name(fid, df), name, f'{df}/{fid}')

    def test_sfi_tables_match_the_pinned_specs(self):
        from simtrace_analyser.decode import sfi_table
        for df, table in self.fixture['sfi'].items():
            self.assertEqual(sfi_table(df),
                             {int(s, 16): fid for s, fid in table.items()},
                             df)

    def test_flat_names_are_spec_verified(self):
        import collections
        from simtrace_analyser.decode import KNOWN_FIDS
        # Every flat name must be the spec name of that FID somewhere (the DF
        # tables, the DF identifiers, or the two intentional specials): a typo
        # or an invented name fails, and a DF-specific name can no longer
        # sneak into the flat table under a conflicting FID.
        names = collections.defaultdict(set)
        for files in self.fixture['files'].values():
            for fid, name in files.items():
                names[fid].add(name)
        for fid, name in self.fixture['df_fids'].items():
            names[fid].add(name)
        names['3f00'].add('MF')
        names['6f65'].add('EF_RPLMNAcT')  # legacy value, not re-assigned
        for fid, name in KNOWN_FIDS.items():
            self.assertIn(name, names.get(fid, set()), f'{fid}={name}')


class TestDfAwareDispatch(unittest.TestCase):
    """DF-specific decoders win over the flat FID registry."""

    def test_df_normalization(self):
        from simtrace_analyser.decode import _normalize_df
        self.assertEqual(_normalize_df('7f20'), 'df_gsm')
        for df in ('7fff', 'ADF.USIM', 'aid:a0000000871002ff49ff0589',
                   'aid:a000000087100bff'):
            self.assertEqual(_normalize_df(df), 'adf.usim', df)
        for df in ('ADF.ISIM', 'aid:a0000000871004ff49'):
            self.assertEqual(_normalize_df(df), 'adf.isim', df)
        self.assertEqual(_normalize_df('5F3A'), '5f3a')
        self.assertEqual(_normalize_df(None), '')

    def test_ust_vs_sst(self):
        from simtrace_analyser.decode import _decode_file_data
        sst = _decode_file_data('6f38', bytes.fromhex('0c'), df='7f20')
        self.assertEqual(sst['ef'], 'EF_SST')
        self.assertEqual(sst['services'][0]['n'], 2)
        self.assertTrue(sst['services'][0]['allocated'])
        self.assertTrue(sst['services'][0]['activated'])
        # mixed-case FID/DF still resolves the name and decoder
        sst_upper = _decode_file_data('6F38', bytes.fromhex('0c'), df='7F20')
        self.assertEqual(sst_upper['ef'], 'EF_SST')
        self.assertEqual(sst_upper['fid'], '6f38')
        for df in ('7fff', 'adf.usim', 'aid:a0000000871002ff49'):
            ust = _decode_file_data('6f38', bytes.fromhex('07'), df=df)
            self.assertNotIn('allocated', ust['services'][0])
            self.assertEqual([s['n'] for s in ust['services']], [1, 2, 3], df)

    def test_ecc_vs_usim(self):
        from simtrace_analyser.decode import _decode_file_data
        sim = _decode_file_data('6fb7', bytes.fromhex('19F1FF'), df='7f20')
        self.assertEqual(sim['number'], '911')
        usim = _decode_file_data('6fb7', bytes.fromhex('19F1FF01'),
                                 df='adf.usim')
        self.assertEqual(usim['code'], '911')
        self.assertEqual(usim['category'], 'police')
        self.assertEqual(_decode_file_data('6fb7', bytes.fromhex('19F1FF'))['number'],
                         '911')
        aid = _decode_file_data('6fb7', bytes.fromhex('11F2FF40'),
                                df='aid:a0000000871002ff49')
        self.assertEqual(aid['code'], '112')
        self.assertEqual(aid['category'], 'automatic eCall')

    def test_ad_variants(self):
        from simtrace_analyser.decode import _decode_file_data
        sim = _decode_file_data('6fad', bytes.fromhex('000000ff'), df='7f20')
        self.assertNotIn('mnc_length', sim)
        sim2 = _decode_file_data('6fad', bytes.fromhex('00000003'), df='7f20')
        self.assertEqual(sim2['mnc_length'], 3)
        usim = _decode_file_data('6fad', bytes.fromhex('000000ff'), df='7fff')
        self.assertEqual(usim['mnc_length'], 255)
        isim = _decode_file_data('6fad', bytes.fromhex('00000003'),
                                 df='aid:a0000000871004ff')
        self.assertNotIn('mnc_length', isim)

    def test_pbr_vs_sai_and_phonebook(self):
        from simtrace_analyser.decode import _decode_file_data
        raw = bytes.fromhex('A80AC0034F3A02C5034F0904')
        self.assertEqual(_decode_file_data('4f30', raw, df='5f3a')['master'], '4F3A')
        self.assertEqual(_decode_file_data('4f30', raw)['master'], '4F3A')
        self.assertIsNone(_decode_file_data('4f30', raw, df='5f70'))


class TestServiceTablesAndScalars(unittest.TestCase):
    def test_ust_services_147_to_150(self):
        from simtrace_analyser.decode import _decode_service_table, UST_SERVICES
        # service n -> bit (n-1): 147..150 are byte 18 bits 2..5 = 0x3C.
        r = _decode_service_table(bytes([0] * 18 + [0x3C]), UST_SERVICES)
        self.assertEqual([(s['n'], s['name']) for s in r['services']], [
            (147, '5MBS UE pre-configuration'),
            (148, "UE configured for using 'Operator controlled signal threshold per access technology'"),
            (149, 'A2X'),
            (150, 'IMS Data Channel Indication'),
        ])

    def test_est_service_table(self):
        from simtrace_analyser.decode import _decode_file_data
        r = _decode_file_data('6f56', bytes.fromhex('07'))
        self.assertEqual(r['ef'], 'EF_EST')
        self.assertEqual([(s['n'], s['name']) for s in r['services']], [
            (1, 'Fixed Dialling Numbers (FDN)'),
            (2, 'Barred Dialling Numbers (BDN)'),
            (3, 'APN Control List (ACL)'),
        ])

    def test_sst_allocated_activated(self):
        from simtrace_analyser.decode import _decode_sst
        self.assertEqual(_decode_sst(bytes.fromhex('0C')), {'services': [
            {'n': 2, 'name': 'Abbreviated Dialling Numbers (ADN)',
             'allocated': True, 'activated': True}]})
        self.assertEqual(_decode_sst(bytes.fromhex('04')), {'services': [
            {'n': 2, 'name': 'Abbreviated Dialling Numbers (ADN)',
             'allocated': True, 'activated': False}]})
        # TS 51.011 §10.3.7 p. 41: with the allocation bit 0, the second
        # bit has no meaning and must not be reported as "activated".
        self.assertEqual(_decode_sst(bytes.fromhex('08')), {'services': [
            {'n': 2, 'name': 'Abbreviated Dialling Numbers (ADN)',
             'allocated': False, 'activated': False}]})
        self.assertEqual(_decode_sst(bytes.fromhex('C0')), {'services': [
            {'n': 4, 'name': 'Short Message Storage (SMS)',
             'allocated': True, 'activated': True}]})
        self.assertEqual(_decode_sst(bytes.fromhex('00')), {'services': []})

    def test_acc_class_bit_order(self):
        from simtrace_analyser.decode import _decode_acc
        self.assertEqual(_decode_acc(bytes.fromhex('8000'))['access_classes'], [15])
        self.assertEqual(_decode_acc(bytes.fromhex('0001'))['access_classes'], [0])
        self.assertEqual(_decode_acc(bytes.fromhex('8001'))['access_classes'], [15, 0])
        self.assertEqual(_decode_acc(bytes.fromhex('0000'))['access_classes'], [])

    def test_plmn_act_ec_gsm_iot_code(self):
        from simtrace_analyser.decode import _decode_plmn_act
        self.assertIn('EC-GSM-IoT', _decode_plmn_act(0x0088))
        self.assertNotIn('GSM', _decode_plmn_act(0x0088))
        self.assertEqual(_decode_plmn_act(0x0084), ['GSM'])
        self.assertEqual(_decode_plmn_act(0x0086), ['GSM'])
        self.assertEqual(sorted(_decode_plmn_act(0x008C)),
                         ['EC-GSM-IoT', 'GSM'])

    def test_phase_names(self):
        from simtrace_analyser.decode import _decode_phase, _decode_file_data
        # TS 51.011 V4.15.0 §10.3.19 pp. 50-51.
        self.assertEqual(_decode_phase(bytes([0x00])),
                         {'phase': 'phase 1'})
        self.assertEqual(_decode_phase(bytes([0x02])),
                         {'phase': 'phase 2'})
        self.assertEqual(_decode_phase(bytes([0x03])),
                         {'phase': 'phase 2 and PROFILE DOWNLOAD required'})
        self.assertEqual(_decode_file_data('6fae', bytes([0x03]), df='df_gsm')
                         ['phase'],
                         'phase 2 and PROFILE DOWNLOAD required')

    def test_fplmn_skips_ff_slots(self):
        from simtrace_analyser.decode import _decode_fplmn, _decode_plmn_list
        r = _decode_fplmn(bytes.fromhex('22F860FFFFFF62F210'))
        self.assertEqual(r['plmns'], [{'mcc': '228', 'mnc': '06'},
                                      {'mcc': '262', 'mnc': '01'}])
        self.assertEqual(_decode_fplmn(bytes.fromhex('FFFFFFFF'))['plmns'], [])
        # the other PLMN lists keep stopping at the first empty slot
        self.assertEqual(len(_decode_plmn_list(bytes.fromhex('22F860FFFFFF62F210'))['plmns']), 1)

    def test_hpplmn_interval(self):
        from simtrace_analyser.decode import _decode_file_data
        r = _decode_file_data('6f31', bytes.fromhex('05'))
        self.assertEqual(r['ef'], 'EF_HPPLMN')
        self.assertEqual(r['interval'], '0x05')

    def test_spn_display_condition_flags(self):
        from simtrace_analyser.decode import _decode_spn
        # TS 31.102 V18.10.0 §4.2.12 p. 38: B1 requires display of the
        # registered PLMN name in HPLMN or an EF.SPDI PLMN; B2=0 requires
        # display of the service provider name in any other PLMN (B2=1 not).
        r = _decode_spn(bytes.fromhex('0147534d2d52204348ffffffffffffffff'))
        self.assertEqual(r, {
            'display_condition': '0x01',
            'display_registered_plmn_in_hplmn_or_spdi': True,
            'display_spn_when_not_hplmn_or_spdi': True,
            'name': 'GSM-R CH',
        })
        r = _decode_spn(bytes.fromhex('00') + b'X')
        self.assertFalse(r['display_registered_plmn_in_hplmn_or_spdi'])
        self.assertTrue(r['display_spn_when_not_hplmn_or_spdi'])
        r = _decode_spn(bytes.fromhex('02') + b'X')
        self.assertEqual(r['display_condition'], '0x02')
        self.assertFalse(r['display_registered_plmn_in_hplmn_or_spdi'])
        self.assertFalse(r['display_spn_when_not_hplmn_or_spdi'])


class TestSmspVectors(unittest.TestCase):
    def test_live_indicators_and_sca(self):
        from simtrace_analyser.decode import _decode_smsp
        r = _decode_smsp(bytes.fromhex(
            'ffffffffffffffffffffffffffe9ffffffffffffffffffffffff'
            '07919733824009f0ffffffff0000ff'))
        self.assertEqual(r['param_indicators'], '0xE9')
        self.assertEqual(r['sca'], '+79332804900')
        self.assertEqual(r['tp_pid'], '0x00')
        self.assertEqual(r['tp_vp'], '0xFF')
        self.assertNotIn('tp_da', r)
        self.assertNotIn('tp_dcs', r)

    def test_tp_da_length_is_digit_count(self):
        from simtrace_analyser.decode import _decode_smsp
        raw = ('FF' * 13 + 'FE' + '048121430000FFFFFFFFFFFF'
               + 'FF' * 12 + 'FF' * 3)
        r = _decode_smsp(bytes.fromhex(raw))
        self.assertEqual(r['param_indicators'], '0xFE')
        self.assertEqual(r['tp_da'], '1234')

    def test_sca_empty_and_length(self):
        from simtrace_analyser.decode import _decode_smsp_sca
        self.assertEqual(_decode_smsp_sca(bytes.fromhex('00') + b'\x00' * 11), '')
        self.assertEqual(_decode_smsp_sca(bytes.fromhex('ff') + b'\xff' * 11), '')
        self.assertEqual(_decode_smsp_sca(bytes.fromhex('07919733824009f0ffffffff')),
                         '+79332804900')


class TestEccSimAndUsim(unittest.TestCase):
    def test_sim_ecc_vectors(self):
        from simtrace_analyser.decode import _decode_ecc_sim
        self.assertEqual(_decode_ecc_sim(bytes.fromhex('19F1FF')), {'number': '911'})
        self.assertEqual(_decode_ecc_sim(bytes.fromhex('11F2FF')), {'number': '112'})
        self.assertEqual(_decode_ecc_sim(bytes.fromhex('19F1FF11F2FF')),
                         {'numbers': ['911', '112']})
        self.assertEqual(_decode_ecc_sim(bytes.fromhex('FFFFFFFF')), {'empty': True})

    def test_usim_ecc_vectors(self):
        from simtrace_analyser.decode import _decode_ecc_usim
        self.assertEqual(_decode_ecc_usim(bytes.fromhex('19F1FF01')),
                         {'code': '911', 'category': 'police'})
        self.assertEqual(_decode_ecc_usim(bytes.fromhex('19F3FF02')),
                         {'code': '913', 'category': 'ambulance'})
        self.assertEqual(_decode_ecc_usim(bytes.fromhex('11F2FF40')),
                         {'code': '112', 'category': 'automatic eCall'})
        self.assertEqual(_decode_ecc_usim(bytes.fromhex('19F1FF424F4204')),
                         {'code': '911', 'category': 'fire brigade', 'alpha': 'BOB'})
        self.assertEqual(_decode_ecc_usim(bytes.fromhex('19F1FF800042004F004205')),
                         {'code': '911', 'category': 'police, fire brigade',
                          'alpha': 'BOB'})
        self.assertEqual(_decode_ecc_usim(bytes.fromhex('19F1FF80')),
                         {'code': '911', 'category': '0x80'})
        self.assertEqual(_decode_ecc_usim(bytes.fromhex('FFFFFFFFFFFF')),
                         {'empty': True})
        self.assertEqual(_decode_ecc_usim(bytes.fromhex('FFFFFF02')),
                         {'empty': True})
        self.assertEqual(_decode_ecc_usim(bytes.fromhex('19F1FF')),
                         {'raw': '19F1FF'})


class TestAdnAndBdnLayout(unittest.TestCase):
    def test_bdn_15_byte_layout(self):
        from simtrace_analyser.decode import _decode_file_data
        raw = bytes.fromhex('54455354' + '06' + '91' + '2143658709'
                            + 'FF' * 7 + '03')
        r = _decode_file_data('6f4d', raw)
        self.assertEqual(r['ef'], 'EF_BDN')
        self.assertEqual(r['name'], 'TEST')
        self.assertEqual(r['number'], '+1234567890')
        self.assertEqual(r['cmi'], 3)
        self.assertNotIn('ccp', r)
        self.assertNotIn('ext1', r)

    def test_adn_14_byte_unchanged(self):
        from simtrace_analyser.decode import _decode_file_data
        raw = bytes.fromhex('42204841203120536963FFFFFFFFFFFF06810628560810FFFFFFFFFFFFFF')
        r = _decode_file_data('6f3a', raw)
        self.assertEqual(r['name'], 'B HA 1 Sic')
        self.assertEqual(r['number'], '6082658001')
        self.assertNotIn('cmi', r)


class TestIciOciDecoders(unittest.TestCase):
    """TS 31.102 V18.10.0 §4.2.33 pp. 54-58 (EF.ICI, X+28), §4.2.34 p. 58
    (EF.OCI, X+27)."""

    ICI = bytes.fromhex('414206912143658709FFFFFFFFFF0304'
                        '62802141030021' '00003C' '00' '000205')
    OCI = bytes.fromhex('414206912143658709FFFFFFFFFF0304'
                        '62802141030021' '00003C' '01FF03')

    def test_ici_record(self):
        from simtrace_analyser.decode import _decode_file_data, _file_summary
        self.assertEqual(len(self.ICI), 2 + 28)
        r = _decode_file_data('6f80', self.ICI, df='7fff')
        self.assertEqual(r['ef'], 'EF_ICI')
        self.assertEqual(r['name'], 'AB')
        self.assertEqual(r['number'], '+1234567890')
        self.assertEqual(r['ccp2'], 3)
        self.assertEqual(r['ext5'], 4)
        self.assertEqual(r['date_time'],
                         '2026-08-12 14:30:00 (UTC+03:00)')
        self.assertEqual(r['duration'], 60)
        self.assertEqual(r['status'], 'answered')
        self.assertEqual(r['link_book'], 'global')
        self.assertEqual(r['link_pbr'], 2)
        self.assertEqual(r['link_adn'], 5)
        self.assertEqual(_file_summary(r), 'AB +1234567890')

    def test_oci_record(self):
        from simtrace_analyser.decode import _decode_file_data
        self.assertEqual(len(self.OCI), 2 + 27)
        r = _decode_file_data('6f81', self.OCI, df='7fff')
        self.assertEqual(r['ef'], 'EF_OCI')
        self.assertEqual(r['name'], 'AB')
        self.assertEqual(r['number'], '+1234567890')
        self.assertEqual(r['ccp2'], 3)
        self.assertEqual(r['ext5'], 4)
        self.assertEqual(r['date_time'],
                         '2026-08-12 14:30:00 (UTC+03:00)')
        self.assertEqual(r['duration'], 60)
        self.assertNotIn('status', r)
        self.assertEqual(r['link_book'], 'local')
        self.assertIsNone(r['link_pbr'])
        self.assertEqual(r['link_adn'], 3)

    def test_ici_not_answered_and_no_link(self):
        from simtrace_analyser.decode import _decode_ici
        raw = bytearray(self.ICI)
        raw[-4] = 0x01  # call status: not answered
        raw[-3:] = b'\xff\xff\xff'  # no phone-book link
        r = _decode_ici(bytes(raw))
        self.assertEqual(r['status'], 'not answered')
        self.assertNotIn('link_book', r)
        self.assertNotIn('link_pbr', r)
        self.assertNotIn('link_adn', r)

    def test_ici_ff_fields_and_invalid_datetime(self):
        from simtrace_analyser.decode import _decode_ici
        # All-FF apart from the status: invalid contents stay FF per §4.2.33.
        raw = (bytes.fromhex('414206912143658709FFFFFFFFFF') +
               b'\xff\xff' + b'\xff' * 7 + b'\xff' * 3 +
               b'\x00' + b'\xff' * 3)
        r = _decode_ici(raw)
        self.assertEqual(r['name'], 'AB')
        self.assertEqual(r['number'], '+1234567890')
        self.assertNotIn('ccp2', r)
        self.assertNotIn('ext5', r)
        self.assertIsNone(r['date_time'])
        self.assertIsNone(r['duration'])
        self.assertEqual(r['status'], 'answered')
        self.assertNotIn('link_book', r)
        # Non-FF but invalid BCD date is kept raw.
        bad = bytearray(self.ICI)
        bad[2 + 1 + 1 + 10 + 2] = 0xA0  # year high nibble > 9
        self.assertEqual(_decode_ici(bytes(bad))['date_time'],
                         'A0802141030021')

    def test_call_record_empty_and_short(self):
        from simtrace_analyser.decode import _decode_ici, _decode_oci
        self.assertEqual(_decode_ici(b'\xff' * 30), {'empty': True})
        self.assertEqual(_decode_oci(b'\xff' * 29), {'empty': True})
        self.assertEqual(_decode_ici(bytes.fromhex('4142')),
                         {'raw': '4142'})
        self.assertEqual(_decode_oci(bytes.fromhex('4142')),
                         {'raw': '4142'})


class TestPnnTextVectors(unittest.TestCase):
    def test_live_pnn_vectors(self):
        from simtrace_analyser.decode import _decode_pnn_text
        cases = [
            ('8441b6390c', 'Alfa'),
            ('87cdb43cec268701', 'Miranda'),
            ('83d7b41b', 'Win'),
            ('83cdb41c442db3cbeb771b', 'Mir Telekom'),
            ('82ab1b885a6697d7ef36', '+7 Telekom'),
            ('85c6b23b8d07', 'Fenix'),
            ('83cde514', 'MKS'),
            ('91004d006900720061006e00640061', 'Miranda'),
        ]
        for hx, want in cases:
            self.assertEqual(_decode_pnn_text(bytes.fromhex(hx)), want, hx)

    def test_trailing_cr_is_real_data_in_sms_and_pnn(self):
        # TS 23.038 V18.0.0 §6.1.2.3.1's padding-CR removal is USSD-specific;
        # §6.1.2.1.1 (SMS packing) states no such removal, so a real final CR
        # (and the PNN/network-name text) must preserve it.
        from simtrace_analyser.decode import _decode_gsm7, _decode_pnn_text
        self.assertEqual(_decode_gsm7(bytes.fromhex('cdb43cec26871b'), 8),
                         'Miranda\r')
        self.assertEqual(_decode_pnn_text(bytes.fromhex('80cdb43cec26871b')),
                         'Miranda\r')


class TestAdVariants(unittest.TestCase):
    def test_op_mode_enum(self):
        from simtrace_analyser.decode import _decode_ad
        cases = {
            '00': 'normal operation',
            '80': 'type approval',
            '01': 'normal operation + specific facilities',
            '81': 'type approval + specific facilities',
            '02': 'maintenance (off line)',
            '04': 'cell test operation',
            '03': '0x03',
        }
        for b, want in cases.items():
            r = _decode_ad(bytes.fromhex(b + 'aabb03'))
            self.assertEqual(r['op_mode'], want, b)
            self.assertNotIn('test_mode', r)
        self.assertEqual(_decode_ad(bytes.fromhex('80aabb03'))['additional_info'],
                         'AABB')
        self.assertEqual(_decode_ad(bytes.fromhex('80aabb03'))['mnc_length'], 3)

    def test_mnc_length_per_variant(self):
        from simtrace_analyser.decode import _decode_ad
        self.assertNotIn('mnc_length',
                         _decode_ad(bytes.fromhex('000000ff'), variant='sim'))
        self.assertEqual(_decode_ad(bytes.fromhex('00000002'), variant='sim')['mnc_length'], 2)
        self.assertEqual(_decode_ad(bytes.fromhex('000000ff'), variant='usim')['mnc_length'], 255)
        self.assertNotIn('mnc_length',
                         _decode_ad(bytes.fromhex('00000003'), variant='isim'))


class TestArrStructured(unittest.TestCase):
    def test_simple_vectors(self):
        from simtrace_analyser.decode import _decode_arr
        r = _decode_arr(bytes.fromhex('800101a40683010a950108'))
        self.assertEqual(r['rules'], [
            {'tag': '0x80', 'hex': '01'},
            {'tag': '0xA4', 'hex': '83010A950108'},
        ])
        self.assertEqual(r['decoded_rules'], [
            'AM 0x01 (READ/SEARCH (EF) / DELETE FILE child (DF)): ADM1 (verify)'])
        r = _decode_arr(bytes.fromhex(
            '800102a010a406830101950108a4068301029501088001019000'))
        self.assertEqual(r['decoded_rules'], [
            'AM 0x02 (UPDATE/ERASE (EF) / CREATE FILE EF (DF)): '
            '(PIN Appl 1 (verify) OR PIN Appl 2 (verify))',
            'AM 0x01 (READ/SEARCH (EF) / DELETE FILE child (DF)): always',
        ])
        self.assertEqual(
            _decode_arr(bytes.fromhex('8401329000'))['decoded_rules'],
            ['INCREASE (AM_DO 0x84, INS 0x32): always'])
        self.assertEqual(
            _decode_arr(bytes.fromhex('8401D49000'))['decoded_rules'],
            ['RESIZE FILE (AM_DO 0x84, INS 0xD4): always'])
        self.assertEqual(
            _decode_arr(bytes.fromhex('8001819000'))['decoded_rules'],
            ['AM 0x81 (bits 7-4 proprietary + READ/SEARCH (EF) / '
             'DELETE FILE child (DF)): always'])

    def test_sc_forms_and_usage(self):
        from simtrace_analyser.decode import _decode_arr
        # A4 with usage 00 -> verification not used; 01 -> usage 0x01
        self.assertEqual(
            _decode_arr(bytes.fromhex('800101a406830101950100'))['decoded_rules'],
            ['AM 0x01 (READ/SEARCH (EF) / DELETE FILE child (DF)): '
             'PIN Appl 1 (verification not used)'])
        self.assertEqual(
            _decode_arr(bytes.fromhex('800101a406830101950101'))['decoded_rules'],
            ['AM 0x01 (READ/SEARCH (EF) / DELETE FILE child (DF)): '
             'PIN Appl 1 (usage 0x01)'])
        # unknown key reference
        self.assertEqual(
            _decode_arr(bytes.fromhex('800101a40383010f'))['decoded_rules'],
            ['AM 0x01 (READ/SEARCH (EF) / DELETE FILE child (DF)): '
             'key ref 0x0F (verify)'])
        # AND template and the ISO NOT label
        self.assertEqual(
            _decode_arr(bytes.fromhex('800101af07a40383010a9000'))['decoded_rules'],
            ['AM 0x01 (READ/SEARCH (EF) / DELETE FILE child (DF)): '
             '(ADM1 (verify) AND always)'])
        self.assertEqual(
            _decode_arr(bytes.fromhex('800101a705a40383010a'))['decoded_rules'],
            ['AM 0x01 (READ/SEARCH (EF) / DELETE FILE child (DF)): '
             'NOT (ISO 7816-4) (ADM1 (verify))'])
        # A7 contains security condition data objects (plural): keep all.
        self.assertEqual(
            _decode_arr(bytes.fromhex('800101a70490009700'))['decoded_rules'],
            ['AM 0x01 (READ/SEARCH (EF) / DELETE FILE child (DF)): '
             'NOT (ISO 7816-4) (always, never)'])


class TestPbrDecode(unittest.TestCase):
    VECTORS = [
        ('A80AC0034F3A02C5034F0904AA0ACB034F3D07C2034F4A06', '4F3A', [
            {'link': 1, 'tag': 'C0', 'kind': 'EF.ADN', 'fid': '4F3A', 'sfi': '02'},
            {'link': 1, 'tag': 'C5', 'kind': 'EF.PBC', 'fid': '4F09', 'sfi': '04'},
            {'link': 3, 'tag': 'CB', 'kind': 'EF.CCP1', 'fid': '4F3D', 'sfi': '07'},
            {'link': 3, 'tag': 'C2', 'kind': 'EF.EXT1', 'fid': '4F4A', 'sfi': '06'},
        ], ['4F3A', '4F09', '4F3D', '4F4A'], None),
        ('A808C0024F3AC1024F09A90AC6034F0B06C7034F0C07', '4F3A', [
            {'link': 1, 'tag': 'C0', 'kind': 'EF.ADN', 'fid': '4F3A', 'sfi': None},
            {'link': 1, 'tag': 'C1', 'kind': 'EF.IAP', 'fid': '4F09', 'sfi': None},
            {'link': 2, 'tag': 'C6', 'kind': 'EF.GRP', 'fid': '4F0B', 'sfi': '06'},
            {'link': 2, 'tag': 'C7', 'kind': 'EF.AAS', 'fid': '4F0C', 'sfi': '07'},
        ], ['4F3A', '4F09', '4F0B', '4F0C'], '4F09'),
        ('A80AC0034F3A02C5034F0904AA0ACB034F3D07C2034F4A06' + 'FF' * 8,
         '4F3A', [
            {'link': 1, 'tag': 'C0', 'kind': 'EF.ADN', 'fid': '4F3A', 'sfi': '02'},
            {'link': 1, 'tag': 'C5', 'kind': 'EF.PBC', 'fid': '4F09', 'sfi': '04'},
            {'link': 3, 'tag': 'CB', 'kind': 'EF.CCP1', 'fid': '4F3D', 'sfi': '07'},
            {'link': 3, 'tag': 'C2', 'kind': 'EF.EXT1', 'fid': '4F4A', 'sfi': '06'},
        ], ['4F3A', '4F09', '4F3D', '4F4A'], None),
        ('A80AC0034F3A02C5034F0904C5', '4F3A', [
            {'link': 1, 'tag': 'C0', 'kind': 'EF.ADN', 'fid': '4F3A', 'sfi': '02'},
            {'link': 1, 'tag': 'C5', 'kind': 'EF.PBC', 'fid': '4F09', 'sfi': '04'},
        ], ['4F3A', '4F09'], None),
        ('A80AC0034F3A02CE034F0904', '4F3A', [
            {'link': 1, 'tag': 'C0', 'kind': 'EF.ADN', 'fid': '4F3A', 'sfi': '02'},
            {'link': 1, 'tag': 'CE', 'kind': None, 'fid': '4F09', 'sfi': '04',
             'raw': '4F0904'},
        ], ['4F3A'], None),
        ('A832C0034F3A01C5034F0902C6034F2603C4034F1104C4034F1305'
         'C4034F1506C3034F1907C9034F2112CA034F5009CC034F5416'
         'AA0FC7034F4B14C8034F4C15C2034F4A08', '4F3A', [
            {'link': 1, 'tag': 'C0', 'kind': 'EF.ADN', 'fid': '4F3A', 'sfi': '01'},
            {'link': 1, 'tag': 'C5', 'kind': 'EF.PBC', 'fid': '4F09', 'sfi': '02'},
            {'link': 1, 'tag': 'C6', 'kind': 'EF.GRP', 'fid': '4F26', 'sfi': '03'},
            {'link': 1, 'tag': 'C4', 'kind': 'EF.ANR', 'fid': '4F11', 'sfi': '04'},
            {'link': 1, 'tag': 'C4', 'kind': 'EF.ANR', 'fid': '4F13', 'sfi': '05'},
            {'link': 1, 'tag': 'C4', 'kind': 'EF.ANR', 'fid': '4F15', 'sfi': '06'},
            {'link': 1, 'tag': 'C3', 'kind': 'EF.SNE', 'fid': '4F19', 'sfi': '07'},
            {'link': 1, 'tag': 'C9', 'kind': 'EF.UID', 'fid': '4F21', 'sfi': '12'},
            {'link': 1, 'tag': 'CA', 'kind': 'EF.EMAIL', 'fid': '4F50', 'sfi': '09'},
            {'link': 1, 'tag': 'CC', 'kind': 'EF.PURI', 'fid': '4F54', 'sfi': '16'},
            {'link': 3, 'tag': 'C7', 'kind': 'EF.AAS', 'fid': '4F4B', 'sfi': '14'},
            {'link': 3, 'tag': 'C8', 'kind': 'EF.GAS', 'fid': '4F4C', 'sfi': '15'},
            {'link': 3, 'tag': 'C2', 'kind': 'EF.EXT1', 'fid': '4F4A', 'sfi': '08'},
        ], ['4F3A', '4F09', '4F26', '4F11', '4F13', '4F15', '4F19',
            '4F21', '4F50', '4F54', '4F4B', '4F4C', '4F4A'], None),
    ]

    def test_shared_vectors(self):
        from simtrace_analyser.decode import _decode_pbr
        for hx, master, links, files, iap in self.VECTORS:
            r = _decode_pbr(bytes.fromhex(hx))
            self.assertEqual(r['master'], master, hx[:20])
            self.assertEqual(r['links'], links, hx[:20])
            self.assertEqual(r['files'], files, hx[:20])
            self.assertEqual(r['iap'], iap, hx[:20])

    def test_truncation_and_aa_fallback_notes(self):
        from simtrace_analyser.decode import _decode_pbr
        bad = _decode_pbr(bytes.fromhex('A80AC0034F3A02C5034F0904AA0ACB034F3D07'))
        self.assertEqual(len(bad['links']), 2)
        self.assertIn('truncated TLV', bad['note'])
        aa = _decode_pbr(bytes.fromhex('AA03C0FF01'))
        self.assertEqual(aa['links'], [
            {'link': 3, 'tag': 'AA', 'kind': None, 'fid': None,
             'sfi': None, 'raw': 'C0FF01'}])
        self.assertIn('not a primitive list', aa['note'])
        self.assertEqual(_decode_pbr(bytes.fromhex('FFFFFFFF')), {'empty': True})

    def test_unknown_primitive_note(self):
        from simtrace_analyser.decode import _decode_pbr
        r = _decode_pbr(bytes.fromhex('A80AC0034F3A02CE034F0904'))
        self.assertIn('CE', r['note'])
        self.assertEqual(r['files'], ['4F3A'])

    def test_type3_path_reference_and_unexpected_top_level_raw(self):
        from simtrace_analyser.decode import _decode_pbr
        r = _decode_pbr(bytes.fromhex(
            'A80AC0034F3A02C5034F0904AA07C2054F4A0601FF990100'))
        self.assertEqual(r['links'][-1], {
            'link': 3, 'tag': 'C2', 'kind': 'EF.EXT1',
            'fid': None, 'sfi': None, 'path': '4F4A0601FF',
            'raw': '4F4A0601FF'})
        self.assertNotIn('malformed', r['note'])
        self.assertEqual(r['raw_tlv'], [{'tag': '99', 'value': '00'}])

    def test_adm_key_references(self):
        from simtrace_analyser.decode import PIN_KEY_REFS
        self.assertEqual(PIN_KEY_REFS[0x8A], 'ADM6')
        self.assertEqual(PIN_KEY_REFS[0x8E], 'ADM10')


class TestSumeAndMoreRegistrations(unittest.TestCase):
    def test_sume_vectors(self):
        from simtrace_analyser.decode import _decode_file_data
        r = _decode_file_data('6f54', bytes.fromhex('05054D656E75211E020123FFFFFFFF'))
        self.assertEqual(r['ef'], 'EF_SUME')
        self.assertEqual(r['title'], 'Menu!')
        self.assertEqual(r['icon'], '0123')
        r = _decode_file_data('6f54', bytes.fromhex('050980004D0065006E0075FFFFFFFF'))
        self.assertEqual(r['title'], 'Menu')
        self.assertEqual(_decode_file_data('6f54', bytes.fromhex('FFFFFFFF')),
                         {'empty': True, 'fid': '6f54', 'ef': 'EF_SUME'})
        # TS 102 222 V17.1.0 §7.1 p. 27 + TS 101 220 Table 7.23: the USIM
        # Title Text Attribute is 50/D0; unknown tags stay visible raw.
        r = _decode_file_data('6f54', bytes.fromhex(
            '0504414243445002AABB990100'))
        self.assertEqual(r['title'], 'ABCD')
        self.assertEqual(r['text_attribute'], 'AABB')
        self.assertEqual(r['raw_tlv'], [{'tag': '99', 'value': '00'}])

    def test_cbmid_locigprs_lnd_registrations(self):
        from simtrace_analyser.decode import _decode_file_data
        cbmid = _decode_file_data('6f48', bytes.fromhex('0010FFFF0020'))
        self.assertEqual(cbmid['ef'], 'EF_CBMID')
        self.assertEqual(cbmid['message_ids'], [16, 32])
        # EF.LOCIGPRS is DF_GSM (7F20) 6F53; under DF_TELECOM (7F10) the
        # same FID is EF.RMA and must not be decoded with the LOCIGPRS layout.
        loci = _decode_file_data('6f53', bytes.fromhex('1111111122222252f0991d990001'),
                                 df='7f20')
        self.assertEqual(loci['ef'], 'EF_LOCIGPRS')
        self.assertEqual(loci['mcc'], '250')
        self.assertEqual(loci['mnc'], '99')
        self.assertIsNone(_decode_file_data(
            '6f53', bytes.fromhex('0102030405060708090a0b0c0d0e'), df='7f10'))
        lnd = _decode_file_data('6f44', bytes.fromhex(
            'ffffffffffffffffffffffffffffffffffffffff04b12143f5ffffffffffffffffff'))
        self.assertEqual(lnd['ef'], 'EF_LND')
        self.assertEqual(lnd['number'], '12345')


class TestFcpFciExtensions(unittest.TestCase):
    def test_outer_6f_fci_template(self):
        from simtrace_analyser.decode import _decode_fcp
        r = _decode_fcp(bytes.fromhex('6f0d620b82017883022fe280020010'))
        self.assertEqual(r['template'], 'FCI')
        self.assertEqual(r['file_id'], '2FE2')
        self.assertEqual(r['file_size'], 16)
        # direct children under 6F and a 6F sibling next to a nested 62
        r = _decode_fcp(bytes.fromhex('6f0b82017883022fe280020010'))
        self.assertEqual(r['template'], 'FCI')
        self.assertEqual(r['file_size'], 16)
        r = _decode_fcp(bytes.fromhex('6f11620b82017883022fe2800200108402aabb'))
        self.assertEqual(r['template'], 'FCI')
        self.assertEqual(r['df_name'], 'AABB')
        self.assertEqual(r['file_size'], 16)
        # 64 stays FMD, 62 stays FCP
        self.assertEqual(_decode_fcp(bytes.fromhex('640782017883023f00'))['template'],
                         'FMD')
        self.assertEqual(_decode_fcp(bytes.fromhex('620782017883023f00'))['template'],
                         'FCP')

    def test_a5_wrapper_heuristic(self):
        from simtrace_analyser.decode import _decode_fcp
        wrapped = _decode_fcp(bytes.fromhex('a50a82017883023f00800110'))
        self.assertEqual(wrapped['wrapper'], 'A5')
        self.assertEqual(wrapped['file_id'], '3F00')
        self.assertEqual(wrapped['file_size'], 16)
        # a regular FCP carrying 82/83 must not unwrap its A5
        normal = _decode_fcp(bytes.fromhex('620c82017883023f00a503800110'))
        self.assertNotIn('wrapper', normal)
        self.assertNotIn('file_size', normal)

    def test_ps_template_in_fcp(self):
        from simtrace_analyser.decode import _decode_fcp
        fcp = _decode_fcp(bytes.fromhex(
            '621282017883023f00c60990014083010183010a'))
        self.assertEqual(fcp['ps_template'], '90014083010183010A')
        self.assertEqual(fcp['ps_pins'], [
            {'key_ref': '01', 'name': 'PIN Appl 1', 'enabled': False,
             'usage': 'always verified'},
            {'key_ref': '0A', 'name': 'ADM1', 'enabled': True,
             'usage': 'always verified'},
        ])

    def test_ps_template_vectors(self):
        from simtrace_analyser.decode import _decode_ps_template
        vectors = [
            ('9001C0830101', '01', True),
            ('9001C0830101830181', '01', True),
            ('9001C0830101830181', '81', True),
            ('9002E000830101830181830182', '82', True),
            ('90020080830101830181830182830183830184830185830186830187830188',
             '88', True),
            ('900140830101950108830181', '01', False),
            ('900140830101950108830181', '81', True),
            ('9001C0830101', '81', None),
            ('830101', '01', None),
            ('', '01', None),
            ('9001C0830201', '01', None),
            ('9001C0830101830181830182830183830184830185830186830187830188',
             '88', None),
            ('90016083010183010A830181', '01', False),
            ('90016083010183010A830181', '0A', True),
            ('90016083010183010A830181', '81', True),
            ('90016083010183010A830181', '02', None),
            ('9001009001C0830101', '01', False),
            ('8301019001C0', '01', None),
            ('8301019001C0830181', '81', True),
            ('9001C083010183010A', '01', True),
            ('9001C083010183010A', '0A', True),
            ('9001C083010183010A', '81', None),
        ]
        for template, ref, expected in vectors:
            pins = _decode_ps_template(bytes.fromhex(template))
            found = [p for p in pins if p['key_ref'] == ref]
            got = found[0]['enabled'] if found else None
            self.assertIs(got, expected, f'{template} ref {ref}')

    def test_ps_pin_usage_and_names(self):
        from simtrace_analyser.decode import _decode_ps_template
        pins = _decode_ps_template(bytes.fromhex(
            '9001e083010195010083010f950101830181830182'))
        self.assertEqual([(p['key_ref'], p['name'], p['enabled'], p['usage'])
                          for p in pins], [
            ('01', 'PIN Appl 1', True, 'always verified'),
            ('0F', 'key ref 0x0F', True, 'verification not used'),
            ('81', 'Second PIN Appl 1', True, 'usage 0x01'),
            ('82', 'Second PIN Appl 2', False, 'always verified'),
        ])
        # a 95 qualifier applies only to the next 83 reference
        pins = _decode_ps_template(bytes.fromhex('9001ff950108830101830181'))
        self.assertEqual([p['usage'] for p in pins], ['verify', 'always verified'])

    def test_existing_get_response_ps_template(self):
        from simtrace_analyser.decode import decode_message
        gr = bytes.fromhex(
            '00C000002962278202782183023F00A50A8001718302F9628701018A01058B032F0601C60990014083010183010A9000')
        r = decode_message(gr, prev={'ins': 0xA4, 'ins_name': 'SELECT', 'sw1': '61'})
        resp = r['response']
        self.assertEqual(resp['ps_template'], '90014083010183010A')
        self.assertEqual(resp['ps_pins'][0]['enabled'], False)
        self.assertEqual(resp['ps_pins'][1]['key_ref'], '0A')
        self.assertEqual(resp['ps_pins'][1]['enabled'], True)


class TestGsmSelect(unittest.TestCase):
    ICCID = '0000000A2FE204000F00FF01060000002F0604'
    IMSI = '000000096F07040014001401060000002F060C'
    ARR = '000009342F0604000400FF0106014C002F0601'

    def test_transparent_file(self):
        from simtrace_analyser.decode import _decode_gsm_select
        r = _decode_gsm_select(bytes.fromhex(self.ICCID))
        self.assertEqual(r, {
            'form': 'gsm', 'type_of_file': 'EF', 'file_size': 10,
            'file_id': '2FE2', 'file_id_name': 'EF_ICCID',
            'structure': 'transparent'})

    def test_linear_fixed_file(self):
        from simtrace_analyser.decode import _decode_gsm_select
        r = _decode_gsm_select(bytes.fromhex(self.ARR))
        self.assertEqual(r['form'], 'gsm')
        self.assertEqual(r['type_of_file'], 'EF')
        self.assertEqual(r['file_size'], 2356)
        self.assertEqual(r['file_id'], '2F06')
        self.assertEqual(r['structure'], 'linear fixed')
        self.assertEqual(r['record_length'], 76)
        self.assertEqual(r['num_records'], 31)

    def test_cyclic_file(self):
        from simtrace_analyser.decode import _decode_gsm_select
        r = _decode_gsm_select(bytes.fromhex('0000000C6F3904000F00FF01060306'))
        self.assertEqual((r['structure'], r['record_length'], r['num_records']),
                         ('cyclic', 6, 2))

    def test_mf_and_df_responses_are_not_ef_responses(self):
        # TS 51.011 §9.2.1 pp. 23-24: MF/DF bytes 3-4 are unallocated
        # directory memory, byte 14 file characteristics, byte 15 child DFs.
        from simtrace_analyser.decode import _decode_gsm_select
        mf = _decode_gsm_select(bytes.fromhex(
            '000000103f0001000000000009000205020000010001'))
        self.assertEqual(mf, {
            'form': 'gsm', 'type_of_file': 'MF', 'file_id': '3F00',
            'file_id_name': 'MF', 'free_directory_memory': 16,
            'file_characteristics': '0x00', 'number_of_child_dfs': 2,
        })
        self.assertNotIn('file_size', mf)
        self.assertNotIn('structure', mf)
        df = _decode_gsm_select(bytes.fromhex(
            '000000047f2002000000000007000100'))
        self.assertEqual(df['type_of_file'], 'DF')
        self.assertEqual(df['file_id'], '7F20')
        self.assertEqual(df['free_directory_memory'], 4)
        self.assertNotIn('structure', df)

    def test_short_response_no_fields(self):
        from simtrace_analyser.decode import _decode_gsm_select
        r = _decode_gsm_select(bytes.fromhex('0000'))
        self.assertEqual(r, {'form': 'gsm'})

    def test_fcp_collision_does_not_hide_sim_select(self):
        # A valid EF_ARR response whose bytes also look like an FCP tag
        # stream must decode as the 2G SELECT response, not as an FCI.
        from simtrace_analyser.decode import _decode_response_for
        r = _decode_response_for(0xA4, bytes.fromhex(
            '000001006F0604000400FF0106011000000000'))
        self.assertEqual(r['form'], 'gsm')
        self.assertEqual(r['file_id'], '6F06')
        self.assertEqual(r['file_size'], 256)
        self.assertEqual(r['structure'], 'linear fixed')
        self.assertEqual(r['record_length'], 16)
        self.assertEqual(r['num_records'], 16)

    def test_status_2g_mf_response(self):
        from simtrace_analyser.decode import decode_message
        body = bytes.fromhex('000000103f0001000000000009000205020000010001')
        apdu = bytes.fromhex('a0f2000016') + body + b'\x90\x00'
        r = decode_message(apdu)
        self.assertNotIn('length_mismatch', r)
        self.assertEqual(r['response']['type_of_file'], 'MF')
        self.assertEqual(r['response']['free_directory_memory'], 16)

    def test_decode_message_get_response_select(self):
        from simtrace_analyser.decode import decode_message
        body = bytes.fromhex(self.ICCID)
        apdu = bytes.fromhex('00c00000%02x' % len(body)) + body + bytes.fromhex('9000')
        r = decode_message(apdu, prev={'ins': 0xA4, 'ins_name': 'SELECT',
                                       'sw1': '61'})
        self.assertEqual(r['response_for'], 'SELECT')
        self.assertEqual(r['response']['form'], 'gsm')
        self.assertEqual(r['response']['type_of_file'], 'EF')
        self.assertEqual(r['response']['file_size'], 10)
        self.assertEqual(r['response']['file_id'], '2FE2')
        self.assertEqual(r['response']['structure'], 'transparent')
        self.assertEqual(r['summary'],
                         'response for SELECT, EF, transparent, 10 B')

    def test_selection_after_uses_gsm_structure(self):
        from simtrace_analyser.database import Database
        db = Database.__new__(Database)
        d = {'ins_hex': 'c0', 'ins_name': 'GET RESPONSE', 'sw1': '90',
             'response_for': 'SELECT',
             'response': {'form': 'gsm', 'type_of_file': 'EF',
                          'structure': 'linear fixed'}}
        sel = {'fid': '6f06', 'name': 'EF_ARR', 'structure': None}
        self.assertEqual(db._selection_after(d, sel)['structure'],
                         'linear fixed')

    def test_get_response_linear_summary_and_brief(self):
        from simtrace_analyser.decode import decode_message, _fcp_brief
        body = bytes.fromhex(self.ARR)
        apdu = bytes.fromhex('00c00000%02x' % len(body)) + body + bytes.fromhex('9000')
        r = decode_message(apdu, prev={'ins': 0xA4, 'ins_name': 'SELECT',
                                       'sw1': '61'})
        self.assertEqual(r['summary'],
                         'response for SELECT, EF, linear fixed, 31 rec \u00d7 76 B')
        self.assertEqual(
            _fcp_brief({'form': 'gsm', 'type_of_file': 'EF',
                        'file_id': '2FE2', 'file_id_name': 'EF_ICCID',
                        'structure': 'transparent', 'file_size': 10}),
            'FCP of EF_ICCID (EF, transparent, 10 B)')


class TestEventDownloadEnriched(unittest.TestCase):
    """Event-specific EVENT DOWNLOAD objects (TS 102 223 / TS 31.111)."""

    @staticmethod
    def _event_envelope(event_code, objects_hex):
        objs = bytes.fromhex(objects_hex)
        inner = bytes([0x19, 0x01, event_code]) + objs
        body = bytes([0xD6, len(inner)]) + inner
        apdu = bytes([0x80, 0xC2, 0x00, 0x00, len(body)]) + body + b'\x90\x00'
        return decode_message(apdu)['cmd']

    def test_data_available_channel_status_and_length(self):
        # Corpus: push session 190, ENVELOPE EVENT DOWNLOAD Data available.
        r = decode_message(bytes.fromhex(
            '80C2000010D60E1901090202828138028100370158910E'))
        cmd = r['cmd']
        self.assertEqual(cmd['events'], ['Data available'])
        self.assertEqual(cmd['event_codes'], [0x09])
        self.assertEqual(cmd['device_ids'], {'src': 'Terminal', 'dst': 'UICC'})
        self.assertEqual(cmd['channel_status'], {
            'channel': 1, 'established': True,
            'info': 'No further info can be given', 'info_code': 0,
            'raw': '8100',
        })
        self.assertEqual(cmd['channel_data_length'], 88)

    def test_channel_status_event_link_dropped(self):
        # Corpus: push session 190, Channel status event (link dropped).
        r = decode_message(bytes.fromhex(
            '80C200000DD60B19010A0202828138020105910E'))
        cmd = r['cmd']
        self.assertEqual(cmd['events'], ['Channel status'])
        self.assertEqual(cmd['channel_status'], {
            'channel': 1, 'established': False,
            'info': 'Link dropped (network failure or user cancellation)',
            'info_code': 5, 'raw': '0105',
        })

    def test_call_disconnected_call_cause(self):
        # TS 102 223 §8.26 p. 169 / TS 24.008 Table 10.5.123 p. 581:
        # E0 91 -> cause value 17 'User busy'.
        r = decode_message(bytes.fromhex(
            '80C2000010D60E190102020282811C01801A02E0919000'))
        cmd = r['cmd']
        self.assertEqual(cmd['events'], ['Call disconnected'])
        self.assertEqual(cmd['transaction_id'], 128)
        self.assertEqual(cmd['call_cause'], {
            'raw': 'E091', 'code': 17, 'name': 'User busy'})

    def test_network_rejection_objects(self):
        # Corpus: PLMN 52 F0 99 -> MCC 250 / MNC 99 (two-digit MNC),
        # TAC 1D99, access technology 08 E-UTRAN, update type 09 EPS Attach.
        r = decode_message(bytes.fromhex(
            '80C2000019D617990112820283817D0552F0991D99BF0108F40109F5010A910B'))
        cmd = r['cmd']
        self.assertEqual(cmd['events'], ['Network Rejection'])
        self.assertEqual(cmd['tracking_area'], {
            'mcc': '250', 'mnc': '99', 'tac': '1D99'})
        self.assertEqual(cmd['access_technology'], 'E-UTRAN')
        self.assertEqual(cmd['update_attach_type'], 'EPS Attach')
        self.assertEqual(cmd['rejection_cause'], '0x0A')
        self.assertEqual(cmd['device_ids'], {'src': 'Network', 'dst': 'UICC'})

    def test_network_rejection_extra_objects(self):
        # Routing area (73), extended rejection cause (57) and extended
        # information (72) in Network Rejection context.
        cmd = self._event_envelope(
            0x12,
            '730652F099123456' '570107' '7203AABBCC')
        self.assertEqual(cmd['routing_area'], {
            'mcc': '250', 'mnc': '99', 'lac': '1234', 'rac': '56'})
        self.assertEqual(cmd['extended_rejection_cause'], '0x07')
        self.assertEqual(cmd['extended_info'], 'AABBCC')

    def test_channel_data_length_ff(self):
        # TS 102 223 §7.5.10.2 p. 130: FF means more than 255 bytes.
        cmd = self._event_envelope(0x09, '380281003701FF')
        self.assertEqual(cmd['channel_status']['channel'], 1)
        self.assertEqual(cmd['channel_data_length'], 255)
        self.assertTrue(cmd['channel_data_length_more'])

    def test_data_connection_status_change(self):
        # TS 31.111 §7.5.25.2 pp. 85-86 objects: status (9D), type (AA),
        # (E/5G)SM cause (AE), PDU type (8B), location status (9B), APN
        # (C7), date-time (A6), access technology (BF).  CR-set tags.
        cmd = self._event_envelope(
            0x1D,
            '9D0102' 'AA0101' 'AE012E' '8B0103' '9B0100'
            'C70B076D656761666F6E2E7275'
            'A607628021410300FF' 'BF0108')
        self.assertEqual(cmd['events'], ['Data Connection Status Change'])
        self.assertEqual(cmd['data_connection_status'], 'dropped/deactivated')
        self.assertEqual(cmd['data_connection_type'], 'PDN')
        self.assertEqual(cmd['sm_cause'], '0x2E')
        self.assertEqual(cmd['pdu_type'], 'IPv4v6')
        self.assertEqual(cmd['location_status'], 'Normal service')
        self.assertEqual(cmd['apn'], 'megafon.ru')
        self.assertEqual(cmd['datetime'],
                         '2026-08-12 14:30:00 (UTCunknown)')
        self.assertEqual(cmd['access_technology'], 'E-UTRAN')

    def test_slices_status_values(self):
        for code, expected in [
                (0x01, 'Allowed'), (0x02, 'Rejected'), (0x04, 'Served'),
                (0x81, 'Partially Allowed'), (0x82, 'Partially Rejected'),
                (0x00, '0x00'), (0x03, '0x03')]:
            cmd = self._event_envelope(0x1F, 'D501%02X' % code)
            self.assertEqual(cmd['slices_status'], expected, hex(code))

    def test_slices_opaque_containers_and_partial_nssai(self):
        cmd = self._event_envelope(
            0x1F,
            'D50181' 'F903010203' 'F000'
            'F702AABB' 'D602CCDD' 'F802EEFF' 'D7021122' 'B1023344')
        self.assertEqual(cmd['slices_status'], 'Partially Allowed')
        self.assertEqual(cmd['partial_nssai'], '010203')
        self.assertTrue(cmd['last_envelope'])
        raw = {entry['tag']: entry['value'] for entry in cmd['raw_tlv']}
        self.assertEqual(raw, {
            '77': 'AABB', '56': 'CCDD', '78': 'EEFF',
            '57': '1122', '31': '3344',
        })

    def test_channel_status_helper_reserved_and_channel0(self):
        from simtrace_analyser.decode import _decode_channel_status
        self.assertEqual(_decode_channel_status(bytes.fromhex('8106')), {
            'channel': 1, 'established': True,
            'info': '0x06', 'info_code': 6, 'raw': '8106'})
        self.assertEqual(_decode_channel_status(bytes.fromhex('0101')), {
            'channel': 1, 'established': False,
            'info': 'Not used', 'info_code': 1, 'raw': '0101'})
        self.assertEqual(_decode_channel_status(bytes.fromhex('0000')), {
            'channel': 0, 'established': False,
            'info': 'No further info can be given', 'info_code': 0,
            'raw': '0000'})
        self.assertIsNone(_decode_channel_status(b'\x81'))

    def test_call_cause_helper(self):
        from simtrace_analyser.decode import _decode_call_cause
        self.assertEqual(_decode_call_cause(bytes.fromhex('E091')), {
            'raw': 'E091', 'code': 17, 'name': 'User busy'})
        # Unknown cause value: raw + numeric code, no fabricated name.
        self.assertEqual(_decode_call_cause(bytes.fromhex('E081')), {
            'raw': 'E081', 'code': 1})
        # Non-final first cause octet (b8 clear) or short value: raw only.
        self.assertEqual(_decode_call_cause(bytes.fromhex('E011')),
                         {'raw': 'E011'})
        self.assertEqual(_decode_call_cause(bytes.fromhex('91')),
                         {'raw': '91'})

    def test_call_cause_zero_length_radio_link_timeout(self):
        # TS 102 223 V18.3.0 §8.26 p. 169: zero-length cause = Radio Link
        # Timeout.
        from simtrace_analyser.decode import _decode_call_cause
        self.assertEqual(_decode_call_cause(b''),
                         {'raw': '', 'name': 'Radio Link Timeout'})
        cmd = self._event_envelope(0x02, '1A00')
        self.assertEqual(cmd['call_cause'],
                         {'raw': '', 'name': 'Radio Link Timeout'})

    def test_tracking_and_routing_area_lengths(self):
        from simtrace_analyser.decode import (_decode_tracking_area,
                                              _decode_routing_area)
        self.assertIsNone(_decode_tracking_area(bytes.fromhex('52F0991D')))
        self.assertIsNone(_decode_tracking_area(bytes.fromhex('52F0991D990102')))
        self.assertEqual(
            _decode_tracking_area(bytes.fromhex('52F0991D99')),
            {'mcc': '250', 'mnc': '99', 'tac': '1D99'})
        self.assertEqual(
            _decode_tracking_area(bytes.fromhex('52F0991D9901')),
            {'mcc': '250', 'mnc': '99', 'tac': '1D9901'})
        self.assertIsNone(_decode_routing_area(bytes.fromhex('52F0991234')))
        self.assertIsNone(_decode_routing_area(bytes.fromhex('52F09912345601')))
        self.assertEqual(
            _decode_routing_area(bytes.fromhex('52F099123456')),
            {'mcc': '250', 'mnc': '99', 'lac': '1234', 'rac': '56'})

    def test_malformed_scalar_objects_stay_raw(self):
        # One-byte scalar objects with wrong lengths stay in raw_tlv.
        cmd = self._event_envelope(0x09, '37025800')
        self.assertNotIn('channel_data_length', cmd)
        self.assertIn({'tag': '37', 'value': '5800'}, cmd['raw_tlv'])
        cmd = self._event_envelope(0x03, '1B020000')
        self.assertNotIn('location_status', cmd)
        self.assertIn({'tag': '1B', 'value': '0000'}, cmd['raw_tlv'])
        cmd = self._event_envelope(
            0x12,
            '7D0452F0991D' '730552F0991234' 'F4020901' 'F5020A00' '57020100')
        for key in ('tracking_area', 'routing_area', 'update_attach_type',
                    'rejection_cause', 'extended_rejection_cause'):
            self.assertNotIn(key, cmd)
        raw = {e['tag'] for e in cmd['raw_tlv']}
        self.assertEqual(raw, {'7D', '73', '74', '75', '57'})
        cmd = self._event_envelope(0x1D, '9D020000' 'AA020000' 'AE020100'
                                        '8B020300')
        for key in ('data_connection_status', 'data_connection_type',
                    'sm_cause', 'pdu_type'):
            self.assertNotIn(key, cmd)
        self.assertEqual({e['tag'] for e in cmd['raw_tlv']},
                         {'1D', '2A', '2E', '0B'})
        cmd = self._event_envelope(0x1F, 'D5020100')
        self.assertNotIn('slices_status', cmd)
        self.assertIn({'tag': '55', 'value': '0100'}, cmd['raw_tlv'])

    def test_event_context_isolation(self):
        # Event-specific objects in another event's context stay raw.
        cmd = self._event_envelope(0x03, '550101' '1D0100' '8B0103')
        self.assertNotIn('slices_status', cmd)
        self.assertNotIn('data_connection_status', cmd)
        self.assertNotIn('pdu_type', cmd)
        self.assertEqual({e['tag'] for e in cmd['raw_tlv']},
                         {'55', '1D', '0B'})

    def test_access_technology_table(self):
        # TS 102 223 V18.3.0 §8.61 pp. 182-183 pinned values.
        from simtrace_analyser.decode import _ACCESS_TECH_NAMES, \
            _decode_access_technology
        expected = {
            0x00: 'GSM', 0x01: 'TIA/EIA-553-A', 0x02: 'TIA/EIA-136-270',
            0x03: 'UTRAN', 0x04: 'TETRA', 0x05: 'TIA-95-B',
            0x06: 'cdma2000 1x', 0x07: 'cdma2000 HRPD', 0x08: 'E-UTRAN',
            0x09: 'eHRPD', 0x0A: '3GPP NG-RAN',
            0x0B: '3GPP Satellite NG-RAN', 0x0C: '3GPP Satellite E-UTRAN',
        }
        for code, name in expected.items():
            self.assertEqual(_ACCESS_TECH_NAMES.get(code), name, hex(code))
        self.assertNotIn(0x0D, _ACCESS_TECH_NAMES)
        self.assertEqual(_decode_access_technology(bytes([0x03, 0x08])),
                         'UTRAN, E-UTRAN')


if __name__ == '__main__':
    unittest.main()
