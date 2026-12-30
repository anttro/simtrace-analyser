// ATR/historical rows, the card-capabilities summary and the MANAGE CHANNEL
// response row (server-decoded fields rendered by the detail panel).

const { test } = require('node:test');
const assert = require('node:assert');
const { loadSrc, extractFunc } = require('./helpers.js');

const src = loadSrc();
const DECRYPT_CACHE = {};
eval(
	extractFunc(src, 'ifaceValue') + '\n' +
	extractFunc(src, 'atrPpsRows') + '\n' +
	extractFunc(src, 'hx') + '\n' +
	extractFunc(src, 'escapeHtml') + '\n' +
	extractFunc(src, 'responseRows') + '\n' +
	extractFunc(src, 'cmdRows') + '\n' +
	extractFunc(src, 'fileRows')
);

function row(rows, label) {
	const found = rows.find(r => r[0] === label);
	return found ? found[1] : undefined;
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
