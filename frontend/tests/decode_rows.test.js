// ATR/historical rows, the card-capabilities summary and the MANAGE CHANNEL
// response row (server-decoded fields rendered by the detail panel).

const { test } = require('node:test');
const assert = require('node:assert');
const { loadSrc, extractFunc } = require('./helpers.js');

const src = loadSrc();
const DECRYPT_CACHE = {};
const PAYLOAD_DECODE_CACHE = {};
eval(
	extractFunc(src, 'ifaceValue') + '\n' +
	extractFunc(src, 'atrPpsRows') + '\n' +
	extractFunc(src, 'hx') + '\n' +
	extractFunc(src, 'bytesToHex') + '\n' +
	extractFunc(src, 'escapeHtml') + '\n' +
	extractFunc(src, 'smsTpduRows') + '\n' +
	extractFunc(src, 'openChannelRows') + '\n' +
	extractFunc(src, 'securedCommandDataRows') + '\n' +
	extractFunc(src, 'parseCompactApdus') + '\n' +
	extractFunc(src, 'responseRows') + '\n' +
	extractFunc(src, 'cmdRows') + '\n' +
	extractFunc(src, 'fileRows')
);

function row(rows, label) {
	const found = rows.find(r => r[0] === label);
	return found ? found[1] : undefined;
}

function htmlRow(html, label) {
	const esc = label.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
	const m = new RegExp('<td class="label">' + esc +
		'</td><td class="value">([\\s\\S]*?)</td>').exec(html || '');
	if (!m) return undefined;
	return m[1].replace(/&#39;/g, "'").replace(/&quot;/g, '"')
		.replace(/&gt;/g, '>').replace(/&lt;/g, '<').replace(/&amp;/g, '&');
}

test('atrPpsRows: COMPACT-TLV historical and card capabilities', () => {
	const rows = atrPpsRows({
		type: 'atr',
		historical: {
			raw: '8031E073FE211B66D0022A761300',
			category: 'COMPACT-TLV objects',
			card_capabilities: {
				raw: 'FE211B', tables: 3,
				max_channels: 4,
				channel_assignment: ['by the card', 'by the interface device'],
			},
			objects: [
				{ tag: '3', name: 'Card service data', value: 'E0' },
				{ tag: '7', name: 'Card capabilities', value: 'FE211B' },
				{ tag: '6', name: 'Pre-issuing data', value: 'D0022A761300' },
			],
		},
	});
	assert.match(row(rows, 'Historical'), /COMPACT-TLV objects/);
	const caps = row(rows, 'Card capabilities');
	assert.match(caps, /logical channels: up to 4/);
	assert.match(caps, /assigned by the card, by the interface device/);
	assert.match(caps, /FE211B/);
	assert.match(row(rows, 'Historical objects'), /Card service data \(E0\)/);
	assert.match(row(rows, 'Historical objects'), /Pre-issuing data/);
});

test('atrPpsRows: "8 or more" logical channels', () => {
	const rows = atrPpsRows({
		type: 'atr',
		historical: {
			raw: '8031E073FE2157',
			category: 'COMPACT-TLV objects',
			card_capabilities: {
				raw: 'FE2157', tables: 3,
				max_channels: '8 or more',
				channel_assignment: ['by the card'],
				extended_lc_le: true,
			},
		},
	});
	const caps = row(rows, 'Card capabilities');
	assert.match(caps, /logical channels: 8 or more/);
	assert.match(caps, /extended Lc\/Le/);
});

test('atrPpsRows: a plain status-indicator historical stays short', () => {
	const rows = atrPpsRows({
		type: 'atr',
		historical: { raw: '808105', category: 'COMPACT-TLV objects',
			life_cycle: 'operational state (activated)' },
	});
	assert.match(row(rows, 'Historical'), /operational state \(activated\)/);
	assert.equal(row(rows, 'Card capabilities'), undefined);
});

test('responseRows: MANAGE CHANNEL assigned channel', () => {
	const html = responseRows({ channel: 5 });
	assert.match(html, /Assigned channel/);
	assert.match(html, /<td class="value">5<\/td>/);
});

test('fileRows: new file decoder fields', () => {
	const sst = fileRows({
		ef: 'EF.SST', fid: '6F38',
		services: [
			{n: 1, name: 'PIN', allocated: true, activated: true},
			{n: 2, name: 'Fixed Dialling', allocated: true, activated: false},
			{n: 3, name: 'Barred Dialling', allocated: false, activated: false},
		],
	});
	assert.match(sst, /Service 1<\/td><td class="value">PIN — allocated, activated/);
	assert.match(sst, /Service 2<\/td><td class="value">Fixed Dialling — allocated, not activated/);
	assert.match(sst, /Service 3<\/td><td class="value">Barred Dialling — not allocated<\/td>/);
	assert.doesNotMatch(sst, /not allocated, not activated|not allocated, activated/);

	const ecc = fileRows({
		ef: 'EF.ECC', fid: '6FB7',
		code: '112', category: 'police, ambulance', alpha: 'Emergency',
	});
	assert.match(ecc, /Code<\/td><td class="value">112<\/td>/);
	assert.match(ecc, /Category<\/td><td class="value">police, ambulance<\/td>/);
	assert.match(ecc, /Alpha<\/td><td class="value">Emergency<\/td>/);

	const eccSim = fileRows({ef: 'EF.ECC', fid: '6FB7', number: '112'});
	assert.match(eccSim, /Number<\/td><td class="value">112<\/td>/);
	const eccSimMulti = fileRows({ef: 'EF.ECC', fid: '6FB7', numbers: ['112', '911']});
	assert.match(eccSimMulti, /Numbers<\/td><td class="value">112, 911<\/td>/);

	const sume = fileRows({
		ef: 'EF.SUME', fid: '6F54', title: 'My menu', icon: '1E02AABB',
		text_attribute: '800102',
	});
	assert.match(sume, /Title<\/td><td class="value">My menu<\/td>/);
	assert.match(sume, /Text attribute<\/td><td class="value">800102<\/td>/);
	assert.match(sume, /Icon<\/td><td class="value">1E02AABB<\/td>/);

	const bdn = fileRows({ef: 'EF.BDN', fid: '6F4D', cmi: 2});
	assert.match(bdn, /Comparison method<\/td><td class="value">0x02<\/td>/);

	const hpplmn = fileRows({ef: 'EF.HPPLMN', fid: '6F31', interval: '0x03'});
	assert.match(hpplmn, /Interval<\/td><td class="value">0x03<\/td>/);

	const spn = fileRows({
		ef: 'EF.SPN', fid: '6F46',
		display_registered_plmn_in_hplmn_or_spdi: true,
		display_spn_when_not_hplmn_or_spdi: false,
	});
	assert.match(spn, /Registered PLMN name \(HPLMN\/SPDI\)<\/td><td class="value">yes<\/td>/);
	assert.match(spn, /Service provider name \(other PLMN\)<\/td><td class="value">no<\/td>/);
	assert.doesNotMatch(spn, /Show in HPLMN|Hide in OPLMN/);
});

test('fileRows: SMSP, ARR and PBR fields', () => {
	const smsp = fileRows({
		ef: 'EF.SMSP', fid: '6F42',
		param_indicators: '0xE9',
		tp_da: '+12345', sca: '+67890',
		tp_pid: '0x00', tp_dcs: '0x00', tp_vp: '0xA7',
	});
	assert.match(smsp, /Parameter indicators<\/td><td class="value">0xE9<\/td>/);
	assert.match(smsp, /TP-DA<\/td><td class="value">\+12345<\/td>/);
	assert.match(smsp, /SCA<\/td><td class="value">\+67890<\/td>/);
	assert.match(smsp, /TP-PID<\/td><td class="value">0x00<\/td>/);
	assert.match(smsp, /TP-DCS<\/td><td class="value">0x00<\/td>/);
	assert.match(smsp, /TP-VP<\/td><td class="value">0xA7<\/td>/);

	const arr = fileRows({
		ef: 'EF.ARR', fid: '2F06',
		rules: [{tag: '0x80', hex: '0101'}],
		decoded_rules: ['AM 0x01 (READ): always', 'AM 0x04 (WRITE): PIN (verify)'],
	});
	assert.match(arr, /Access rule<\/td><td class="value">AM 0x01 \(READ\): always<\/td>/);
	assert.match(arr, /Access rule<\/td><td class="value">AM 0x04 \(WRITE\): PIN \(verify\)<\/td>/);
	assert.doesNotMatch(arr, />Rules<\/td>/);

	const rawArr = fileRows({
		ef: 'EF.ARR', fid: '2F06',
		rules: [{tag: '0x80', hex: '0101'}],
	});
	assert.match(rawArr, /Rules<\/td><td class="value">0x80 0101<\/td>/);

	const pbr = fileRows({
		ef: 'EF.PBR', fid: '4F30',
		master: '4F3A', iap: '4F33',
		files: ['4F3A', '4F33', '4F3B'],
		links: [
			{link: 1, tag: 'C0', kind: 'EF.ADN', fid: '4F3A', sfi: '02'},
			{link: 2, tag: 'C1', kind: 'EF.IAP', fid: '4F33', sfi: null},
			{link: 3, tag: 'AA', kind: null, fid: null, sfi: null, raw: '0102'},
			{link: 3, tag: 'C2', kind: 'EF.ANR', fid: null, sfi: null, path: '7F105F20', raw: '7F105F20'},
		],
		note: 'truncated TLV inside the A9 container',
	});
	assert.match(pbr, /Master EF<\/td><td class="value">4F3A<\/td>/);
	assert.match(pbr, /IAP EF<\/td><td class="value">4F33<\/td>/);
	assert.match(pbr, /Files<\/td><td class="value">4F3A, 4F33, 4F3B<\/td>/);
	assert.match(pbr, /Link 1 · C0<\/td><td class="value">EF\.ADN — 4F3A \(SFI 02\)/);
	assert.match(pbr, /Link 2 · C1<\/td><td class="value">EF\.IAP — 4F33/);
	assert.match(pbr, /Link 3 · AA<\/td><td class="value">tag 0xAA · raw 0102/);
	assert.match(pbr, /Link 3 · C2<\/td><td class="value">EF\.ANR · path 7F105F20 · raw 7F105F20/);
	assert.match(pbr, /Note<\/td><td class="value">truncated TLV/);
});

test('cmdRows: BIP object fields and truncation', () => {
	const longData = 'AB'.repeat(80);
	const html = cmdRows({
		type: 'OPEN CHANNEL',
		bip: {
			channel: 3,
			bearer: '0x02',
			buffer_size: 1024,
			apn: 'internet',
			other_address: '1.2.3.4:80',
			transport: {protocol: 'tcp', name: 'TCP client, remote', port: 80},
			channel_data_length: 512,
			channel_data: longData,
		},
	});
	assert.match(html, /BIP channel<\/td><td class="value">3<\/td>/);
	assert.match(html, /BIP bearer<\/td><td class="value">0x02<\/td>/);
	assert.match(html, /BIP buffer size<\/td><td class="value">1024<\/td>/);
	assert.match(html, /BIP APN<\/td><td class="value">internet<\/td>/);
	assert.match(html, /BIP destination<\/td><td class="value">1\.2\.3\.4:80<\/td>/);
	assert.match(html, /BIP transport<\/td><td class="value">TCP client, remote · tcp · port 80<\/td>/);
	assert.match(html, /BIP channel data length<\/td><td class="value">512<\/td>/);
	assert.ok(html.includes('BIP channel data</td><td class="value">' +
		'AB'.repeat(60) + '…</td>'));
	assert.ok(!html.includes('AB'.repeat(61)));
});

test('cmdRows: input flags and default text', () => {
	const inkey = cmdRows({
		type: 'GET INKEY',
		input: {
			kind: 'get_inkey', digits_only: false, alphabet: true,
			ucs2: false, yes_no: false, immediate: true, hidden: false,
			packed: false, help: true,
		},
		default_text: 'Yes',
	});
	assert.match(inkey, /Input<\/td><td class="value">GET INKEY — alphabet set, immediate, help<\/td>/);
	assert.match(inkey, /Default text<\/td><td class="value">Yes<\/td>/);
	assert.doesNotMatch(inkey, /digits only/);
	assert.doesNotMatch(inkey, /yes\/no|hidden|packed/);

	const input = cmdRows({
		type: 'GET INPUT',
		input: {
			kind: 'get_input', digits_only: true, alphabet: false,
			ucs2: true, yes_no: false, immediate: false, hidden: true,
			packed: true, help: false,
		},
	});
	assert.match(input, /Input<\/td><td class="value">GET INPUT — digits only, UCS2, hidden, packed<\/td>/);
});

test('responseRows: GSM select, PS pins, TR fields and poll negotiation', () => {
	const gsm = responseRows({
		form: 'gsm',
		type_of_file: 'EF',
		file_id: '2FE2', file_id_name: 'EF.ICCID',
		file_size: 10, structure: 'linear fixed',
		record_length: 10, num_records: 1,
	});
	assert.match(gsm, /Format<\/td><td class="value">GSM \(2G SIM\) file information<\/td>/);
	assert.match(gsm, /Type of file<\/td><td class="value">EF<\/td>/);
	assert.match(gsm, /File ID<\/td><td class="value">2FE2 \(EF\.ICCID\)<\/td>/);
	assert.match(gsm, /File Size<\/td><td class="value">10 B<\/td>/);
	assert.match(gsm, /Structure<\/td><td class="value">linear fixed<\/td>/);
	assert.match(gsm, /Record length<\/td><td class="value">10<\/td>/);
	assert.match(gsm, /Records<\/td><td class="value">1<\/td>/);

	const gsmDf = responseRows({
		form: 'gsm',
		type_of_file: 'DF',
		file_id: '7F20',
		free_directory_memory: 512,
		file_characteristics: '0x00',
		number_of_child_dfs: 3,
	});
	assert.match(gsmDf, /Format<\/td><td class="value">GSM \(2G SIM\) file information<\/td>/);
	assert.match(gsmDf, /Type of file<\/td><td class="value">DF<\/td>/);
	assert.match(gsmDf, /Free directory memory<\/td><td class="value">512 B<\/td>/);
	assert.match(gsmDf, /File characteristics<\/td><td class="value">0x00<\/td>/);
	assert.match(gsmDf, /Child DFs<\/td><td class="value">3<\/td>/);
	assert.doesNotMatch(gsmDf, /File Size|Structure|Record length|Records<\/td>/);

	const ps = responseRows({
		file_descriptor: {file_type: 'Working EF', shareable: 'not shareable'},
		ps_template: '9001830101830A01',
		ps_pins: [
			{key_ref: '01', name: 'PIN Appl 1', enabled: true, usage: 'always verified'},
			{key_ref: '0A', name: 'PIN Appl 2', enabled: false, usage: 'verify'},
			{key_ref: '0B', name: 'PIN Appl 3', enabled: null, usage: 'verification not used'},
		],
	});
	assert.match(ps, /PS template<\/td><td class="value">9001830101830A01<\/td>/);
	assert.match(ps, /PIN 01 PIN Appl 1<\/td><td class="value">enabled — always verified<\/td>/);
	assert.match(ps, /PIN 0A PIN Appl 2<\/td><td class="value">disabled — verify<\/td>/);
	assert.match(ps, /PIN 0B PIN Appl 3<\/td><td class="value">unknown — verification not used<\/td>/);

	const tr = responseRows({
		code: '0x00', name: 'Command performed successfully',
		additional_info: '01', additional_info_name: 'Screen is busy',
		timer_id: 1, timer_value: '00:01:00',
	});
	assert.match(tr, /Result<\/td><td class="value">0x00 — Command performed successfully · additional info 0x01 \(Screen is busy\)<\/td>/);
	assert.match(tr, /Timer id<\/td><td class="value">0x01<\/td>/);
	assert.match(tr, /Timer value<\/td><td class="value">00:01:00<\/td>/);

	const pn = responseRows({
		poll_negotiation: {
			result: 0, result_name: 'Command performed successfully',
			unit: 1, interval: 30, seconds: 30, unit_name: 'seconds',
		},
	});
	assert.match(pn, /Poll negotiation<\/td><td class="value">0 — Command performed successfully<\/td>/);
	assert.match(pn, /Poll interval<\/td><td class="value">30 seconds \(30 s\)<\/td>/);
});

test('detail rows escape HTML in labels and values', () => {
	const payload = '<img src=x onerror=alert(1)>';
	const resp = responseRows({
		code: 0,
		name: payload,
		local_info: {[payload]: payload},
	});
	assert.ok(resp.includes('&lt;img src=x onerror=alert(1)&gt;'));
	assert.ok(!resp.includes('<img'));
	assert.ok(resp.includes('&lt;img src=x onerror=alert(1)&gt;</td><td class="value">&lt;img'));

	const cmd = cmdRows({
		title: payload,
		default_text: payload,
	});
	assert.ok(cmd.includes('&lt;img src=x onerror=alert(1)&gt;'));
	assert.ok(!cmd.includes('<img'));

	const file = fileRows({
		ef: 'EF.SPN', fid: '6F46', name: payload, title: payload,
	});
	assert.ok(file.includes('&lt;img src=x onerror=alert(1)&gt;'));
	assert.ok(!file.includes('<img'));
});

test('responseRows: FCP error, descriptor byte and unknown objects', () => {
	const err = responseRows({
		error: 'truncated FCP template',
		file_descriptor: {
			descriptor_byte: '43', structure: 'transparent',
			shareable: 'shareable',
		},
	});
	assert.equal(htmlRow(err, 'FCP error'), 'truncated FCP template');
	assert.equal(htmlRow(err, 'File descriptor'), '0x43');
	assert.equal(htmlRow(err, 'Shareable'), 'shareable');
	assert.equal(htmlRow(err, 'File type'), undefined);

	const blank = responseRows({
		file_descriptor: {descriptor_byte: '38', data_coding: '0x00'},
	});
	assert.equal(htmlRow(blank, 'File descriptor'), '0x38');
	assert.equal(htmlRow(blank, 'File type'), undefined);
	assert.equal(htmlRow(blank, 'Shareable'), undefined);
	assert.equal(htmlRow(blank, 'Data coding'), '0x00');

	const objs = responseRows({
		objects: {
			'80': '000A', '82': '4121000A', 'AB': '01',
			'85': 'AABB', '0x85': 'CCDD', '99': 'FF', '0x9A': 'EE',
		},
	});
	assert.equal(htmlRow(objs, 'Object 0x85'), 'AABB');
	assert.equal(htmlRow(objs, 'Object 0x99'), 'FF');
	assert.equal(htmlRow(objs, 'Object 0x9A'), 'EE');
	assert.equal(htmlRow(objs, 'Object 0x80'), undefined);
	assert.equal(htmlRow(objs, 'Object 0x82'), undefined);
	assert.equal(htmlRow(objs, 'Object 0xAB'), undefined);
	assert.doesNotMatch(objs, /CCDD/);

	const decoded = responseRows({
		total_file_size: 4096,
		security_attr_proprietary: '0102',
		extending_ef_id: '0304',
		security_attr_expanded: 'AABB',
		security_attr_compact: 'CC',
		security_attr_template: 'DDEE',
		objects: {
			'81': '1000', '86': '0102', '87': '0304',
			'8B': 'AABB', '8C': 'CC', 'AB': 'DDEE',
		},
	});
	assert.equal(htmlRow(decoded, 'Total file size'), '4096 B');
	assert.equal(htmlRow(decoded, 'Security attr (proprietary)'), '0102');
	assert.equal(htmlRow(decoded, 'Extending EF ID'), '0304');
	assert.equal(htmlRow(decoded, 'Security attr (expanded)'), 'AABB');
	assert.equal(htmlRow(decoded, 'Security attr (compact)'), 'CC');
	assert.equal(htmlRow(decoded, 'Security attr (template)'), 'DDEE');
	assert.equal(htmlRow(decoded, 'Object 0x81'), undefined);
	assert.equal(htmlRow(decoded, 'Object 0x86'), undefined);
	assert.equal(htmlRow(decoded, 'Object 0x87'), undefined);
	assert.equal(htmlRow(decoded, 'Object 0x8B'), undefined);
	assert.equal(htmlRow(decoded, 'Object 0x8C'), undefined);
	assert.equal(htmlRow(decoded, 'Object 0xAB'), undefined);
});

test('cmdRows: ENVELOPE event download fields', () => {
	const ev = cmdRows({
		events: ['Channel status'],
		channel_status: {
			channel: 3, established: true, info_code: 0,
			info: 'No further info can be given', raw: '8300',
		},
		channel_data_length: 255,
		channel_data_length_more: true,
		call_cause: {raw: 'E091', code: 17, name: 'User busy'},
		access_technology: 'E-UTRAN',
	});
	assert.equal(htmlRow(ev, 'Channel status'), 'channel 3 — link established');
	assert.equal(htmlRow(ev, 'Channel data length'), '255 (>255 available)');
	assert.equal(htmlRow(ev, 'Call cause'), '0xE091 — cause 17 (User busy)');
	assert.equal(htmlRow(ev, 'Access technology'), 'E-UTRAN');

	const dropped = cmdRows({
		channel_status: {
			channel: 2, established: false, info_code: 5,
			info: 'Link dropped (network failure or user cancellation)',
			raw: '0205',
		},
	});
	assert.equal(htmlRow(dropped, 'Channel status'),
		'channel 2 — link not established · info: Link dropped (network failure or user cancellation)');

	const noChannel = cmdRows({
		channel_status: {
			channel: 0, established: false, info_code: 0,
			info: 'No further info can be given', raw: '0000',
		},
	});
	assert.equal(htmlRow(noChannel, 'Channel status'), 'no channel available');

	const callNoName = cmdRows({call_cause: {raw: 'E012', code: 18}});
	assert.equal(htmlRow(callNoName, 'Call cause'), '0xE012 — cause 18');
	const callRaw = cmdRows({call_cause: {raw: 'E0'}});
	assert.equal(htmlRow(callRaw, 'Call cause'), '0xE0');
	const callTimeout = cmdRows({call_cause: {raw: '', name: 'Radio Link Timeout'}});
	assert.equal(htmlRow(callTimeout, 'Call cause'), 'Radio Link Timeout');

	const rej = cmdRows({
		tracking_area: {mcc: '250', mnc: '99', tac: '1D99'},
		routing_area: {mcc: '250', mnc: '99', lac: '1234', rac: 'AB'},
		update_attach_type: 'EPS Attach',
		rejection_cause: '0x0A',
		extended_rejection_cause: '0x02',
		extended_info: 'AABB',
	});
	assert.equal(htmlRow(rej, 'Tracking area'), 'MCC 250 MNC 99 · TAC 0x1D99');
	assert.equal(htmlRow(rej, 'Routing area'), 'MCC 250 MNC 99 · LAC 0x1234 · RAC 0xAB');
	assert.equal(htmlRow(rej, 'Update/attach type'), 'EPS Attach');
	assert.equal(htmlRow(rej, 'Rejection cause'), '0x0A');
	assert.equal(htmlRow(rej, 'Extended rejection cause'), '0x02');
	assert.equal(htmlRow(rej, 'Extended information'), 'AABB');

	const dc = cmdRows({
		data_connection_status: 'successful',
		data_connection_type: 'PDN',
		sm_cause: '0x1B',
		pdu_type: 'IPv4v6',
		datetime: '2026-08-12 14:30:00 (UTC+03:00)',
		apn: 'internet',
		slices_status: 'Allowed',
		partial_nssai: '0102',
		last_envelope: true,
	});
	assert.equal(htmlRow(dc, 'Data connection status'), 'successful');
	assert.equal(htmlRow(dc, 'Data connection type'), 'PDN');
	assert.equal(htmlRow(dc, 'SM cause'), '0x1B');
	assert.equal(htmlRow(dc, 'PDU type'), 'IPv4v6');
	assert.equal(htmlRow(dc, 'Date/time'), '2026-08-12 14:30:00 (UTC+03:00)');
	assert.equal(htmlRow(dc, 'APN'), 'internet');
	assert.equal(htmlRow(dc, 'Slices status'), 'Allowed');
	assert.equal(htmlRow(dc, 'Partial NSSAI'), '0102');
	assert.equal(htmlRow(dc, 'Last envelope'), 'yes');
});

test('cmdRows: SMS-STATUS-REPORT, SMS-COMMAND and reassembly rows', () => {
	const status = cmdRows({
		tpdu: {
			mti: 'SMS-STATUS-REPORT', mm: true, lp: true, srq: true,
			mr: 0x42, ra: '+79031234567',
			scts: '2026-08-12 14:30:00 (UTC+03:00)',
			dt: '2025-05-12 14:30:00 (UTC+03:00)',
			status_code: 33, status_name: 'SME busy',
			pi: '07', pid: 0, pid_name: 'SME-to-SME (implicit)',
			dcs: 0, encoding: 'GSM 7-bit', text: 'hello',
		},
	});
	assert.equal(htmlRow(status, 'SMS TPDU'), 'SMS-STATUS-REPORT');
	assert.equal(htmlRow(status, 'TP-RA'), '+79031234567');
	assert.equal(htmlRow(status, 'TP-MR'), '0x42');
	assert.equal(htmlRow(status, 'TP-SCTS'), '2026-08-12 14:30:00 (UTC+03:00)');
	assert.equal(htmlRow(status, 'TP-DT'), '2025-05-12 14:30:00 (UTC+03:00)');
	assert.equal(htmlRow(status, 'TP-ST'), '0x21 — SME busy');
	assert.equal(htmlRow(status, 'TP-MMS'), 'no more messages waiting');
	assert.equal(htmlRow(status, 'TP-LP'), 'set');
	assert.equal(htmlRow(status, 'TP-SRQ'), 'result of SMS-COMMAND');
	assert.equal(htmlRow(status, 'TP-PI'), '07');
	assert.equal(htmlRow(status, 'TP-PID'), '0x00 — SME-to-SME (implicit)');
	assert.equal(htmlRow(status, 'TP-DCS'), '0x00 — GSM 7-bit');
	assert.equal(htmlRow(status, 'TP-UD'), 'hello');

	const statusClear = cmdRows({
		tpdu: {
			mti: 'SMS-STATUS-REPORT', mm: false, lp: false, srq: false,
			mr: 0x01, ra: '+1', status_code: 0, status_name: 'received by SME',
		},
	});
	assert.equal(htmlRow(statusClear, 'TP-MMS'), 'more messages waiting');
	assert.equal(htmlRow(statusClear, 'TP-LP'), undefined);
	assert.equal(htmlRow(statusClear, 'TP-SRQ'), 'result of SMS-SUBMIT');
	assert.equal(htmlRow(statusClear, 'TP-ST'), '0x00 — received by SME');

	const srqSubmit = cmdRows({
		tpdu: {mti: 'SMS-STATUS-REPORT', srq: 'SMS-SUBMIT'},
	});
	assert.equal(htmlRow(srqSubmit, 'TP-SRQ'), 'result of SMS-SUBMIT');
	const srqCommand = cmdRows({
		tpdu: {mti: 'SMS-STATUS-REPORT', srq: 'SMS-COMMAND'},
	});
	assert.equal(htmlRow(srqCommand, 'TP-SRQ'), 'result of SMS-COMMAND');
	const srqOther = cmdRows({
		tpdu: {mti: 'SMS-STATUS-REPORT', srq: 'CUSTOM'},
	});
	assert.equal(htmlRow(srqOther, 'TP-SRQ'), 'CUSTOM');

	const command = cmdRows({
		tpdu: {
			mti: 'SMS-COMMAND', srr: true, mr: 0x11,
			pid: 0, pid_name: 'SME-to-SME (implicit)',
			ct: 2, ct_name: 'Delete previously submitted Short Message',
			mn: 0x0A, da: '+79031234567', cdl: 8,
			cd: '0102030405060708',
		},
	});
	assert.equal(htmlRow(command, 'SMS TPDU'), 'SMS-COMMAND');
	assert.equal(htmlRow(command, 'TP-CT'),
		'0x02 — Delete previously submitted Short Message');
	assert.equal(htmlRow(command, 'TP-MN'), '0x0A');
	assert.equal(htmlRow(command, 'TP-SRR'), 'set');
	assert.equal(htmlRow(command, 'TP-DA'), '+79031234567');
	assert.equal(htmlRow(command, 'TP-CDL'), '8');
	assert.equal(htmlRow(command, 'TP-CD'), '0102030405060708');

	const longCd = cmdRows({
		tpdu: {mti: 'SMS-COMMAND', ct: 1, cd: 'AB'.repeat(70)},
	});
	assert.equal(htmlRow(longCd, 'TP-CD'), 'AB'.repeat(60) + '…');

	const reas = cmdRows({
		tpdu: {
			mti: 'SMS-DELIVER', oa: '+1',
			reassembled: {
				reference: 7, max: 2, parts: 2, complete: true,
				text: 'hello world',
			},
		},
	});
	assert.equal(htmlRow(reas, 'SMS reassembled'), 'ref 7 · 2 parts');
	assert.equal(htmlRow(reas, 'Text (reassembled)'), 'hello world');

	const reasPayload = cmdRows({
		tpdu: {
			mti: 'SMS-SUBMIT', da: '+1',
			reassembled: {
				reference: 9, max: 1, parts: 1, complete: true,
				payload: 'AB'.repeat(70),
			},
		},
	});
	assert.equal(htmlRow(reasPayload, 'Payload (reassembled)'),
		'AB'.repeat(60) + '…');
});

test('fileRows: SMS TPDU status-report, command and reassembly fields', () => {
	const status = fileRows({
		ef: 'EF.SMS', fid: '6F3C',
		tpdu: {
			mti: 'SMS-STATUS-REPORT', mm: true, lp: true, srq: false,
			ra: '+79031234567', dt: '2025-05-12 14:30:00 (UTC+03:00)',
			status_code: 33, status_name: 'SME busy',
		},
	});
	assert.equal(htmlRow(status, 'TP-RA'), '+79031234567');
	assert.equal(htmlRow(status, 'TP-DT'), '2025-05-12 14:30:00 (UTC+03:00)');
	assert.equal(htmlRow(status, 'TP-ST'), '0x21 — SME busy');
	assert.equal(htmlRow(status, 'TP-MMS'), 'no more messages waiting');
	assert.equal(htmlRow(status, 'TP-LP'), 'set');
	assert.equal(htmlRow(status, 'TP-SRQ'), 'result of SMS-SUBMIT');

	const command = fileRows({
		ef: 'EF.SMS', fid: '6F3C',
		tpdu: {
			mti: 'SMS-COMMAND', srr: true, ct: 3,
			ct_name: 'Enable Status Report Request', mn: 0x05,
			cdl: 2, cd: 'AABB',
		},
	});
	assert.equal(htmlRow(command, 'TP-CT'),
		'0x03 — Enable Status Report Request');
	assert.equal(htmlRow(command, 'TP-MN'), '0x05');
	assert.equal(htmlRow(command, 'TP-SRR'), 'set');
	assert.equal(htmlRow(command, 'TP-CD'), 'AABB');

	const reas = fileRows({
		ef: 'EF.SMS', fid: '6F3C',
		tpdu: {
			mti: 'SMS-DELIVER', oa: '+1',
			reassembled: {
				reference: 5, max: 2, parts: 2, complete: true,
				text: 'joined text',
			},
		},
	});
	assert.equal(htmlRow(reas, 'SMS reassembled'), 'ref 5 · 2 parts');
	assert.equal(htmlRow(reas, 'Text (reassembled)'), 'joined text');
});

test('fileRows: EF.ICI / EF.OCI call-record fields', () => {
	const ici = fileRows({
		ef: 'EF_ICI', fid: '6F80',
		name: 'AB', number: '+1234567890',
		ccp2: 3, ext5: 4,
		date_time: '2026-08-12 14:30:00 (UTC+03:00)',
		duration: 60, status: 'answered',
		link_book: 'global', link_pbr: 2, link_adn: 5,
	});
	assert.equal(htmlRow(ici, 'Name'), 'AB');
	assert.equal(htmlRow(ici, 'Number'), '+1234567890');
	assert.equal(htmlRow(ici, 'CCP2'), '0x03');
	assert.equal(htmlRow(ici, 'Ext5'), '0x04');
	assert.equal(htmlRow(ici, 'Date/time'), '2026-08-12 14:30:00 (UTC+03:00)');
	assert.equal(htmlRow(ici, 'Duration'), '60 s');
	assert.equal(htmlRow(ici, 'Call status'), 'answered');
	assert.equal(htmlRow(ici, 'Phonebook link'), 'global · PBR 2 · ADN 5');

	const oci = fileRows({
		ef: 'EF_OCI', fid: '6F81',
		name: 'AB', number: '+1234567890', duration: 0,
		date_time: null, link_book: 'local', link_pbr: null, link_adn: 3,
	});
	assert.equal(htmlRow(oci, 'Duration'), '0 s');
	assert.equal(htmlRow(oci, 'Date/time'), undefined);
	assert.equal(htmlRow(oci, 'Phonebook link'), 'local · ADN 3');
	assert.equal(htmlRow(oci, 'Call status'), undefined);

	// EF.SMS keeps its own status rendering, never "Call status".
	const sms = fileRows({
		ef: 'EF_SMS', fid: '6F3C',
		direction: 'MO', status: 'message to be sent',
	});
	assert.equal(htmlRow(sms, 'SMS'), 'MO — message to be sent');
	assert.equal(htmlRow(sms, 'Call status'), undefined);
});

test('openChannelRows: connection objects and malformed raw', () => {
	const rows = openChannelRows('Push', {
		command_name: 'OPEN CHANNEL',
		qualifier: 1,
		qualifier_name: 'immediate link establishment (bearer-dependent)',
		device_ids: {src: 'UICC', dst: 'Terminal'},
		alpha: 'Menu',
		bearer: '0x03',
		buffer_size: 512,
		apn: 'megafon.ru',
		transport: {protocol: 0, name: 'protocol 0x00', port: 4096},
		other_address: '77.221.153.19',
		channel_data: '',
		text_strings: ['login', 'password'],
		raw_tlv: [{tag: '1E', value: '01'}],
	});
	assert.equal(row(rows, 'Push command'),
		'OPEN CHANNEL — immediate link establishment (bearer-dependent)');
	assert.equal(row(rows, 'Push devices'), 'UICC → Terminal');
	assert.equal(row(rows, 'Push alpha'), 'Menu');
	assert.equal(row(rows, 'Push bearer'), '0x03');
	assert.equal(row(rows, 'Push buffer size'), '512');
	assert.equal(row(rows, 'Push APN'), 'megafon.ru');
	assert.equal(row(rows, 'Push transport'), 'protocol 0x00 · 0 · port 4096');
	assert.equal(row(rows, 'Push destination'), '77.221.153.19');
	assert.equal(row(rows, 'Push channel data'), '');
	assert.equal(row(rows, 'Push text'), 'login, password');
	assert.equal(row(rows, 'Push TLV 0x1E'), '01');

	const longData = openChannelRows('Push', {channel_data: 'AB'.repeat(80)});
	assert.equal(row(longData, 'Push channel data'), 'AB'.repeat(60) + '…');

	const raw = openChannelRows('Trigger', {raw: '0105'});
	assert.equal(row(raw, 'Trigger raw'), '0105');

	const cmdOnly = openChannelRows('Push', {command_name: 'OPEN CHANNEL'});
	assert.equal(row(cmdOnly, 'Push command'), 'OPEN CHANNEL');
});

test('securedCommandDataRows: admin trigger fields', () => {
	const rows = securedCommandDataRows({
		kind: 'admin_trigger',
		connection: {
			command_name: 'OPEN CHANNEL',
			qualifier_name: 'immediate link establishment (bearer-dependent)',
			device_ids: {src: 'UICC', dst: 'Terminal'},
			bearer: '0x03', buffer_size: 512, apn: 'megafon.ru',
			transport: {protocol: 2, name: 'TCP client, remote', port: 10174},
			other_address: '77.221.153.19',
		},
		security: {
			psk_identity: '0123456789ABCDEF0123',
			psk_identity_hex: '3031323334353637383941424344454630313233',
			key_version: '40', key_id: '01',
		},
		retry: {
			counter: 1, delay: '00:00:01',
			failure_raw: '4641494C', failure_text: 'FAIL',
		},
		http: {host: '', agent: 'agent1', uri: '/Download'},
		raw_tlv: [{tag: '07', value: 'AA'}],
	});
	assert.equal(row(rows, 'Push SMS trigger'), 'Administration session parameters');
	assert.equal(row(rows, 'Trigger command'),
		'OPEN CHANNEL — immediate link establishment (bearer-dependent)');
	assert.equal(row(rows, 'Trigger devices'), 'UICC → Terminal');
	assert.equal(row(rows, 'Trigger bearer'), '0x03');
	assert.equal(row(rows, 'Trigger buffer size'), '512');
	assert.equal(row(rows, 'Trigger APN'), 'megafon.ru');
	assert.equal(row(rows, 'Trigger transport'),
		'TCP client, remote · 2 · port 10174');
	assert.equal(row(rows, 'Trigger destination'), '77.221.153.19');
	assert.equal(row(rows, 'PSK identity'), '0123456789ABCDEF0123');
	assert.equal(row(rows, 'PSK identity (hex)'),
		'3031323334353637383941424344454630313233');
	assert.equal(row(rows, 'Key version'), '40');
	assert.equal(row(rows, 'Key id'), '01');
	assert.equal(row(rows, 'Retry counter'), '1');
	assert.equal(row(rows, 'Retry delay'), '00:00:01');
	assert.equal(row(rows, 'Retry failure'), 'FAIL (4641494C)');
	assert.equal(row(rows, 'HTTP host'), '');
	assert.equal(row(rows, 'X-Admin-From'), 'agent1');
	assert.equal(row(rows, 'HTTP URI'), '/Download');
	assert.equal(row(rows, 'Trigger TLV 0x07'), 'AA');

	const sameIdentity = securedCommandDataRows({
		kind: 'admin_trigger',
		security: {psk_identity: '01020304', psk_identity_hex: '01020304'},
		retry: {counter: 2, failure_raw: '626F6F6D', failure_text: 'boom'},
		connection: {raw: '0105'},
	});
	assert.equal(row(sameIdentity, 'PSK identity'), '01020304');
	assert.equal(row(sameIdentity, 'PSK identity (hex)'), undefined);
	assert.equal(row(sameIdentity, 'Retry failure'), 'boom (626F6F6D)');
	assert.equal(row(sameIdentity, 'Trigger raw'), '0105');
	assert.equal(row(sameIdentity, 'Trigger command'), undefined);

	const badSecurity = securedCommandDataRows({
		kind: 'admin_trigger', security: {raw: '050102'},
	});
	assert.equal(row(badSecurity, 'PSK parameters raw'), '050102');
});

test('securedCommandDataRows: PUSH command fields', () => {
	const rows = securedCommandDataRows({
		kind: 'push', p2: 2, p2_name: 'CAT_TP link establishment',
		framing: 'compact', raw: '80EC0102',
		objects: {
			transport: {protocol: 0, name: 'protocol 0x00', port: 4096},
			buffer_size: 512, channel_data: '0102',
		},
	});
	assert.equal(row(rows, 'Push command'), 'CAT_TP link establishment (P2=0x02)');
	assert.equal(row(rows, 'Push framing'), 'compact');
	assert.equal(row(rows, 'Push transport'), 'protocol 0x00 · 0 · port 4096');
	assert.equal(row(rows, 'Push buffer size'), '512');
	assert.equal(row(rows, 'Push channel data'), '0102');
	assert.equal(row(rows, 'Push raw'), undefined);

	const emptyObjects = securedCommandDataRows({
		kind: 'push', p2: 4, p2_name: 'Identification Packet',
		framing: 'expanded', raw: '80EC010400', objects: {},
	});
	assert.equal(row(emptyObjects, 'Push command'), 'Identification Packet (P2=0x04)');
	assert.equal(row(emptyObjects, 'Push raw'), '80EC010400');
});

test('cmdRows: secured command_data replaces the C-APDU fallback', () => {
	const baseSec = {
		cpl: 40, chl: 13, ciphered: false,
		spi: {
			hex: '1220', counter: 'counter must be one higher',
			ciphering: false, rc_cc_ds: 'CC', por: 'PoR required',
		},
		kic: {key: 1, algo: 'DES (unused)'},
		kid: {key: 1, algo: 'AES-CMAC (unused)'},
		tar: 'B00000', cntr: '0000000000', pcntr: 0, data: '81AABB',
		command_data: {
			kind: 'admin_trigger',
			connection: {
				command_name: 'OPEN CHANNEL',
				qualifier_name: 'immediate link establishment (bearer-dependent)',
				device_ids: {src: 'UICC', dst: 'Terminal'},
				apn: 'megafon.ru',
			},
			http: {uri: '/Download'},
		},
	};
	const html = cmdRows({
		tpdu: {mti: 'SMS-DELIVER', secured: baseSec},
	});
	assert.equal(htmlRow(html, 'Push SMS trigger'),
		'Administration session parameters');
	assert.equal(htmlRow(html, 'Trigger command'),
		'OPEN CHANNEL — immediate link establishment (bearer-dependent)');
	assert.equal(htmlRow(html, 'Trigger APN'), 'megafon.ru');
	assert.equal(htmlRow(html, 'HTTP URI'), '/Download');
	assert.doesNotMatch(html, /Application message/);

	// A reassembled secured packet carries t.secured + reassembled metadata.
	const reas = cmdRows({
		tpdu: {
			mti: 'SMS-SUBMIT',
			secured: {
				...baseSec,
				command_data: {
					kind: 'push', p2: 1, p2_name: 'BIP channel opening',
					framing: 'compact',
					objects: {apn: 'internet', buffer_size: 1024},
				},
			},
			reassembled: {
				reference: 3, max: 2, parts: 2, complete: true,
			},
		},
	});
	assert.equal(htmlRow(reas, 'SMS reassembled'), 'ref 3 · 2 parts');
	assert.equal(htmlRow(reas, 'Push command'),
		'BIP channel opening (P2=0x01)');
	assert.equal(htmlRow(reas, 'Push APN'), 'internet');
	assert.equal(htmlRow(reas, 'Push buffer size'), '1024');
	assert.doesNotMatch(reas, /Application message/);
});

test('cmdRows: decrypted payload cache feeds command_data rows', () => {
	const cipher = 'CIPHERTESTBLOCK';
	DECRYPT_CACHE[cipher] = {
		cntr: [0, 0, 0, 0, 1], pcntr: 0, rc: [], data: [0xAA, 0xBB], pad: 0,
	};
	PAYLOAD_DECODE_CACHE['AABB'] = {
		kind: 'push', p2: 3, p2_name: 'TCP connection', framing: 'expanded',
		objects: {apn: 'internet'},
	};
	const html = cmdRows({
		tpdu: {
			mti: 'SMS-DELIVER',
			secured: {
				cpl: 40, chl: 13, ciphered: true, cipher_block: cipher,
				kic_raw: 0x12,
				spi: {
					hex: '1224', counter: 'counter must be one higher',
					ciphering: true, rc_cc_ds: 'CC', por: 'PoR required',
				},
				kic: {key: 1, algo: 'DES'},
				kid: {key: 1, algo: 'AES-CMAC'},
				tar: 'B00000', cntr: '0000000000', pcntr: 0,
				data: 'DEADBEEF',
			},
		},
	});
	assert.equal(htmlRow(html, 'CNTR (decrypted)'), '0x0000000001 (1)');
	assert.equal(htmlRow(html, 'Secured data (decrypted)'), 'AABB');
	assert.equal(htmlRow(html, 'Push command'), 'TCP connection (P2=0x03)');
	assert.equal(htmlRow(html, 'Push framing'), 'expanded');
	assert.equal(htmlRow(html, 'Push APN'), 'internet');
	assert.doesNotMatch(html, /Application message/);
	delete DECRYPT_CACHE[cipher];
	delete PAYLOAD_DECODE_CACHE['AABB'];
});

test('cmdRows: secured data without command_data keeps the C-APDU fallback', () => {
	const html = cmdRows({
		tpdu: {
			mti: 'SMS-SUBMIT',
			secured: {
				cpl: 18, chl: 13, ciphered: false,
				spi: {
					hex: '1220', counter: 'counter must be one higher',
					ciphering: false, rc_cc_ds: 'CC', por: 'PoR required',
				},
				kic: {key: 1, algo: 'DES (unused)'},
				kid: {key: 1, algo: 'AES-CMAC (unused)'},
				tar: 'B00000', cntr: '0000000000', pcntr: 0, data: 'AA',
			},
		},
	});
	assert.equal(htmlRow(html, 'Application message (plaintext)'), '1 C-APDU');
	assert.doesNotMatch(html, /Push SMS trigger|Push command/);
});

test('SCP80 decrypt strip uses the stateless decode endpoint', () => {
	assert.match(src, /decodeScp80Data\(hex\)\s*\{\s*return this\._fetch\('POST', '\/api\/decode\/scp80-data', \{ hex \}\);\s*\}/);
	assert.match(src, /const res = await API\.decodeScp80Data\(dataHex\);/);
	assert.match(src, /PAYLOAD_DECODE_CACHE\[dataHex\] = res && res\.decoded \? res\.decoded : null;/);
	assert.match(src, /PAYLOAD_DECODE_CACHE\[dataHex\] = null;/);
});
