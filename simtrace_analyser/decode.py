"""APDU/TPDU decoding — CLA, INS, P1/P2, body, and status word.

Pure Python, no dependencies.  Decodes raw TPDU bytes captured by
the SIMtrace2 sniffer into structured dicts for the PWA to display.
"""

from simtrace2_pysniff.gsmtap import GSMTAP_FLAG_BAD_FCS

from .ef_tables import KNOWN_FIDS, DF_CHILDREN, SFI_BY_DF as _SFI_BY_DF

# ──────────────────── Status Word names ────────────────────

SW_NAMES = {
    (0x90, 0x00): 'Normal ending',
    (0x61, 0x00): 'Response data available',
    (0x62, 0x00): 'Warning — no information',
    (0x62, 0x81): 'Warning — part of data may be corrupted',
    (0x62, 0x82): 'Warning — EOF reached before reading Le bytes',
    (0x62, 0x83): 'Warning — selected file deactivated',
    (0x62, 0x84): 'Warning — FCI not formatted per ISO',
    (0x62, 0x85): 'Warning — selected file in termination state',
    (0x62, 0x86): 'No input data available from a sensor on the card',
    (0x62, 0xf1): 'More data available',
    (0x62, 0xf2): 'More data available and proactive command pending',
    (0x62, 0xf3): 'Response data available',
    (0x63, 0x00): 'Warning — no information',
    (0x63, 0x81): 'File filled up by the last write',
    (0x63, 0xf1): 'More data expected',
    (0x63, 0xf2): 'More data expected and proactive command pending',
    (0x64, 0x00): 'Execution error — no information',
    (0x64, 0x01): 'Execution error — immediate response required',
    (0x65, 0x00): 'Execution error — no information, NV memory changed',
    (0x65, 0x81): 'Execution error — memory failure',
    (0x67, 0x00): 'Checking error — wrong length',
    (0x68, 0x00): 'Checking error — no information',
    (0x68, 0x81): 'Logical channel not supported',
    (0x68, 0x82): 'Secure messaging not supported',
    (0x68, 0x83): 'Last command of chain expected',
    (0x68, 0x84): 'Command chaining not supported',
    (0x69, 0x00): 'Checking error — no information',
    (0x69, 0x81): 'Command incompatible with file structure',
    (0x69, 0x82): 'Security status not satisfied',
    (0x69, 0x83): 'Authentication method blocked',
    (0x69, 0x84): 'Referenced data invalidated',
    (0x69, 0x85): 'Conditions of use not satisfied',
    (0x69, 0x86): 'Command not allowed (no current EF)',
    (0x69, 0x87): 'Expected SM data objects missing',
    (0x69, 0x88): 'SM data objects incorrect',
    (0x69, 0x89): 'Command not allowed — secure channel security not satisfied',
    (0x6a, 0x00): 'Checking error — no information',
    (0x6a, 0x80): 'Incorrect data in command data',
    (0x6a, 0x81): 'Function not supported',
    (0x6a, 0x82): 'File not found',
    (0x6a, 0x83): 'Record not found',
    (0x6a, 0x84): 'Not enough memory space in file',
    (0x6a, 0x85): 'Nc inconsistent with TLV structure',
    (0x6a, 0x86): 'Incorrect P1-P2',
    (0x6a, 0x87): 'Nc inconsistent with P1-P2',
    (0x6a, 0x88): 'Referenced data not found',
    (0x6a, 0x89): 'File already exists',
    (0x6a, 0x8a): 'DF name already exists',
    (0x6b, 0x00): 'Wrong parameters P1-P2',
    (0x6d, 0x00): 'Instruction not supported or invalid',
    (0x6e, 0x00): 'Class not supported',
    (0x6f, 0x00): 'No precise diagnosis',
    (0x93, 0x00): 'SIM Application Toolkit busy',
    (0x98, 0x50): 'INCREASE cannot be performed, max value reached',
    (0x98, 0x62): 'Authentication error, application specific',
    (0x98, 0x63): 'Security session or association expired',
    (0x98, 0x64): 'Minimum UICC suspension time too long',
}


def _sw_name(sw1, sw2):
    key = (sw1, sw2)
    return SW_NAMES.get(key)

# pattern match: 91xx, 63cx, etc.
_SW_PATTERNS = [
    ((0x91,), lambda s1, s2: 'Proactive command pending (%d bytes)' % s2),
    ((0x92,), lambda s1, s2: 'Normal ending, TRANSACT DATA info (0x%02X)' % s2),
    ((0x61,), lambda s1, s2: 'Response: %d bytes available (use GET RESPONSE)' % s2),
    ((0x63,), lambda s1, s2: ('Verification failed, %d retries remaining' % (s2 & 0x0f)
                              if s2 & 0xc0 == 0xc0 else None)),
    ((0x6c,), lambda s1, s2: 'Wrong length (Le): correct length is 0x%02X (%d bytes)' % (s2, s2)),
    ((0x9e,), lambda s1, s2: 'Normal processing, %d bytes of response' % s2),
    ((0x9f,), lambda s1, s2: 'Normal processing, %d bytes of response' % s2),
]


def decode_sw(raw_sw):
    if len(raw_sw) < 2:
        return None
    sw1, sw2 = raw_sw[-2], raw_sw[-1]
    name = _sw_name(sw1, sw2)
    if name is None:
        for keys, fn in _SW_PATTERNS:
            if sw1 == keys[0]:
                name = fn(sw1, sw2)
                if name:
                    break
    return {
        'sw1': f'{sw1:02x}',
        'sw2': f'{sw2:02x}',
        'name': name,
    }


# ──────────────────── CLA byte ────────────────────

# ISO 7816-4 §5.1.1 (Tables 2/3) and TS 102 221 §10.1.1/§10.3: the logical
# channel number lives in the CLA byte in two codings —
#   * standard channels 0-3: the two least significant bits (CLA '0X',
#     '8X' (UICC class) and 'AX' (SIM class), TS 102 221 Table 10.3);
#   * extended channels 4-19: the four least significant bits plus four
#     (CLA '01x0 xxxx' further interindustry and '11x0 xxxx' ETSI-defined,
#     TS 102 221 Table 10.4a).
_SM_NAMES = {0: 'none', 1: 'proprietary', 2: 'SM header not authenticated',
             3: 'SM header authenticated'}
_CHAIN_NAMES = {0: 'last or only', 1: 'first or continuing'}


def cla_channel(cla):
    """The logical channel number a CLA byte addresses (0-19, TS 102 221 §10.3)."""
    if cla & 0x40:                     # b7: 01x0 xxxx / 11x0 xxxx codings
        return (cla & 0x0F) + 4        # b4-b1 + 4 = extended channels 4-19
    return cla & 0x03                  # b2-b1 = standard channels 0-3


def decode_cla(cla):
    if cla == 0xff:
        interclass = 'invalid (ISO 7816-4)'
    elif 0x80 <= cla <= 0x8f:
        interclass = 'ETSI-defined (UICC/USIM)'
    elif 0xa0 <= cla <= 0xaf:
        interclass = 'ETSI-defined (SIM/GSM)'
    elif 0xc0 <= cla <= 0xef:
        interclass = 'ETSI-defined (extended logical channels)'
    elif 0x40 <= cla <= 0x7f:
        interclass = 'inter-industry (further format)'
    elif 0x20 <= cla <= 0x3f:
        interclass = 'reserved (ISO 7816-4)'
    elif cla & 0x80:
        interclass = 'proprietary'
    else:
        interclass = 'inter-industry (ISO 7816-4)'

    result = {
        'hex': f'{cla:02x}',
        'interclass': interclass,
        'channel': cla_channel(cla),
        'secure_messaging': 'n/a',
        'chain': 'n/a',
    }
    if 0x00 <= cla <= 0x1f:
        # First interindustry values: b5 chaining, b4-b3 SM, b2-b1 channel.
        result['secure_messaging'] = _SM_NAMES[(cla >> 2) & 0x03]
        result['chain'] = _CHAIN_NAMES[(cla >> 4) & 0x01]
    elif 0x40 <= cla <= 0x7f:
        # Further interindustry values: b6 SM, b5 chaining, b4-b1 channel.
        result['secure_messaging'] = ('none' if not cla & 0x20
                                      else 'SM header not authenticated')
        result['chain'] = _CHAIN_NAMES[(cla >> 4) & 0x01]
    elif 0x80 <= cla <= 0x8f or 0xa0 <= cla <= 0xaf:
        # UICC/SIM classes (TS 102 221 Table 10.3/10.4): b4-b3 SM, b5 = 0.
        result['secure_messaging'] = _SM_NAMES[(cla >> 2) & 0x03]
        result['chain'] = 'last or only'
    elif 0xc0 <= cla <= 0xef:
        # Extended-channel classes (TS 102 221 Table 10.4a/10.4b): b6 SM,
        # b5 = 0.
        result['secure_messaging'] = ('none' if not cla & 0x20
                                      else 'SM header not authenticated')
        result['chain'] = 'last or only'
    return result


def looks_like_apdu(data):
    """Conservative sanity check for a captured TPDU byte string.

    Rejects only shapes that cannot be a command APDU: anything shorter than
    the 5-byte header, the invalid CLA 'FF' (ISO 7816-4 §5.1.1) and the
    reserved '001x xxxx' class range.  Used by the capture/import paths to
    drop non-APDU streams (mis-sampled or character-level GSMTAP capturers)
    instead of storing them as decodable exchanges.
    """
    if not data or len(data) < 5:
        return False
    return not (data[0] == 0xFF or 0x20 <= data[0] <= 0x3F)


# ──────────────────── Known FIDs ────────────────────
# The spec-sourced file/DF/SFI tables live in ef_tables.py (see its
# header for the sources); _file_name() resolves DF-first.


def _decode_select_path(body_hex):
    """Decode a SELECT path body into a human-readable path.

    Splits the body into 2-byte FIDs and names each component, tracking
    the parent DF so DF-specific children (e.g. '4Fxx') resolve against
    the correct DF.  '7fff' is the implicit FID for the current
    application's ADF; its children resolve against DF_CHILDREN['7fff']
    (the USIM ADF table — a message-level path has no AID context, so an
    AID-selected application resolves exactly only in file operations,
    where the tracker's DF identity carries the AID).
    """
    pairs = [body_hex[i:i + 4] for i in range(0, len(body_hex), 4)]
    parts = []
    parent = None
    for p in pairs:
        if p == '7fff':
            # The running application's ADF; its children resolve against the
            # USIM ADF table (an AID-selected application is tracked by its AID
            # in file operations, where the DF is known exactly).
            parts.append('current ADF')
            parent = '7fff'
            continue
        name = None
        if parent and parent in DF_CHILDREN:
            name = DF_CHILDREN[parent].get(p)
        if name is None:
            name = KNOWN_FIDS.get(p)
        parts.append(name if name else p.upper())
        parent = p if p in DF_CHILDREN else None
    return '/'.join(parts)


def select_target_fid(d):
    """Return the FID targeted by a decoded SELECT message, or None.

    Used by the server's selection tracking to know which file is
    currently selected (so READ/UPDATE bodies can be decoded).
    """
    p1 = (d.get('p1') or {}).get('raw')
    h = (d.get('body') or {}).get('hex') or ''
    if p1 in ('00', '01'):  # select by FID / child DF
        return h if len(h) == 4 else None
    if p1 in ('08', '09'):  # select by path
        if len(h) >= 4:
            last = h[-4:]
            return None if last == '7fff' else last
        return None
    return None


def _is_df_fid(fid):
    """True if *fid* (2-hex-byte string) denotes a DF/ADF (MF, 7Fxx, 5Fxx)."""
    return fid == '3f00' or fid.startswith('7f') or fid.startswith('5f')


def selected_df_fid(d, current_df=None):
    """Return the current DF after a SELECT, or None if it is unchanged.

    TS 102 221 §8.4.1: a DF/MF/ADF selection makes that file the current
    directory; selecting an EF leaves the *parent of that EF* as the current
    directory.  So a path selection that ends in an EF also (re)enters the
    DF the EF lives in (Table 8.2: ``'EF1'`` from MF, ``'7FFF||DF3||EF4'``,
    …).  ``current_df`` is used for "path from the current DF" paths.

    Handles SELECT by FID (P1 00/01), by path (P1 08/09), and by DF name/AID
    (P1 04; the special FID '7fff' always means the ADF of the current active
    application, §8.3).
    """
    if d.get('ins_hex') != 'a4':
        return None
    p1 = (d.get('p1') or {}).get('raw')
    h = (d.get('body') or {}).get('hex') or ''

    def resolve(fid):
        # '7FFF' is the running application's ADF: when that application was
        # selected by an unknown AID, keep the AID as the DF identity.
        if fid == '7fff' and (current_df or '').startswith('aid:'):
            return current_df
        return fid

    if p1 in ('00', '01'):
        return resolve(h) if len(h) == 4 and _is_df_fid(h) else None
    if p1 in ('08', '09'):
        comps = [h[i:i + 4] for i in range(0, len(h) - 3, 4)]
        if not comps:
            return None
        target = comps[-1]
        if _is_df_fid(target):
            return resolve(target)
        # The selected file is an EF: the current directory is its parent.
        for comp in reversed(comps[:-1]):
            if _is_df_fid(comp):
                return resolve(comp)
        if p1 == '08':
            return '3f00'                # path from MF: directly under MF
        return current_df or None        # path from the current DF
    if p1 == '04':  # select by DF name (AID) → map known application AIDs
        if h.startswith('a0000000871002'):   # USIM AID
            return '7fff'
        # Unknown application: keep the AID as the DF identity so files under
        # it stay distinguishable from the previous DF's (TS 102 221 §11.1.1).
        return f'aid:{h.lower()}' if h else None
    return None


def selected_df_state(d, current_df=None, current_path=None):
    """(current DF, DF path) after a SELECT, or ``(None, None)``.

    The path is the chain of DFs from the root (MF) or from the running
    application's ADF to the current DF: selecting ``7F10/5F3A/4FA1`` leaves
    ``('5f3a', ['7f10', '5f3a'])``.  It lets the Files view show a file's full
    path (``DF_TELECOM/DF_PHONEBOOK/4FA1``) instead of its parent alone.
    """
    df = selected_df_fid(d, current_df)
    if df is None:
        return None, None
    p1 = (d.get('p1') or {}).get('raw')
    h = (d.get('body') or {}).get('hex') or ''
    base = list(current_path or ([current_df] if current_df else []))
    if p1 in ('00', '01'):
        # A child DF of the current one; MF and an ADF start a fresh path.
        if df == '3f00' or df == '7fff' or df.startswith('aid:'):
            return df, [df]
        return df, base + [df] if base else ['3f00', df]
    if p1 in ('08', '09'):
        comps = [h[i:i + 4] for i in range(0, len(h) - 3, 4)]
        chain = [] if p1 == '08' else list(base)
        for comp in comps:
            if comp == '7fff':
                # The ADF: the path restarts there (an AID identity stays).
                chain = [df] if df.startswith('aid:') else ['7fff']
            elif _is_df_fid(comp):
                chain.append(comp)
        if not chain:
            chain = ['3f00'] if p1 == '08' else (list(base) or ['3f00'])
        if chain[-1] != df:
            chain.append(df)
        return df, chain
    if p1 == '04':                      # by AID: the ADF is the path root
        return df, [df]
    return df, (base or [df])


def sfi_table(df):
    """Return the SFI→FID table for a DF FID, or an empty dict."""
    return _SFI_BY_DF.get(df or '', {})


# ──────────────────── Per-INS specifications ────────────────────

# TS 102 221 Table 9.3 — PIN mapping into key references (P2 of the PIN commands)
PIN_KEY_REFS = {
    0x01: 'PIN Appl 1', 0x02: 'PIN Appl 2', 0x03: 'PIN Appl 3', 0x04: 'PIN Appl 4',
    0x05: 'PIN Appl 5', 0x06: 'PIN Appl 6', 0x07: 'PIN Appl 7', 0x08: 'PIN Appl 8',
    0x0A: 'ADM1', 0x0B: 'ADM2', 0x0C: 'ADM3', 0x0D: 'ADM4', 0x0E: 'ADM5',
    0x11: 'Universal PIN',
    0x81: 'Second PIN Appl 1', 0x82: 'Second PIN Appl 2', 0x83: 'Second PIN Appl 3',
    0x84: 'Second PIN Appl 4', 0x85: 'Second PIN Appl 5', 0x86: 'Second PIN Appl 6',
    0x87: 'Second PIN Appl 7', 0x88: 'Second PIN Appl 8',
    # TS 102 221 V18.4.0 Table 9.3 pp. 76-77: ADM6-ADM10.
    0x8A: 'ADM6', 0x8B: 'ADM7', 0x8C: 'ADM8', 0x8D: 'ADM9', 0x8E: 'ADM10',
}

APDU_SPEC = {
    0xA4: {
        'name': 'SELECT',
        'p1': {
            0x00: 'DF/EF/MF by file ID',
            0x01: 'Child DF',
            0x03: 'Parent DF',
            0x04: 'Application DF by name',
            0x08: 'Path from MF',
            0x09: 'Path from current DF',
        },
        'p2': {
            0x00: 'No indication',
            0x04: 'Return FCI template',
            0x08: 'Return FCP template',
            0x0c: 'No data returned',
        },
        'body': {'label': 'FID/AID', 'fids': KNOWN_FIDS},
    },
    0xB0: {
        'name': 'READ BINARY',
        'le': True,
        'p1p2': {'fmt': 'uint16be', 'label': 'Offset'},
        'body': None,
    },
    0xB2: {
        'name': 'READ RECORD',
        'le': True,
        'p1': {'fmt': 'uint8', 'label': 'Record number'},
        'p2': {
            'label': 'Mode',
            'bits': {
                0x02: 'next record',
                0x03: 'previous record',
                0x04: 'absolute mode (record number in P1)',
            },
        },
        'body': None,
    },
    0xB1: {
        'name': 'READ RECORD (B1)',
        'le': True,
        'p1': {'fmt': 'uint8', 'label': 'Record number'},
        'p2': {
            'label': 'Mode',
            'bits': {
                0x02: 'next record',
                0x03: 'previous record',
                0x04: 'absolute mode (record number in P1)',
            },
        },
        'body': None,
    },
    0xD6: {
        'name': 'UPDATE BINARY',
        'p1p2': {'fmt': 'uint16be', 'label': 'Offset'},
        'body': {'label': 'Data'},
    },
    0xD7: {
        'name': 'UPDATE BINARY (odd INS)',
        'p1p2': {'fmt': 'uint16be', 'label': 'Offset'},
        'body': {'label': 'BER-TLV data'},
    },
    0xDD: {
        'name': 'UPDATE RECORD (odd INS)',
        'p1': {'fmt': 'uint8', 'label': 'Record number'},
        'p2': {
            'label': 'Mode',
            'bits': {
                0x02: 'next record',
                0x03: 'previous record',
                0x04: 'absolute mode (record number in P1)',
            },
        },
        'body': {'label': 'BER-TLV data'},
    },
    0xD2: {
        'name': 'WRITE RECORD',
        'p1': {'fmt': 'uint8', 'label': 'Record number'},
        'p2': {
            'label': 'Mode',
            'bits': {
                0x02: 'next record',
                0x03: 'previous record',
                0x04: 'absolute mode (record number in P1)',
            },
        },
        'body': {'label': 'Data'},
    },
    0xDC: {
        'name': 'UPDATE RECORD',
        'p1': {'fmt': 'uint8', 'label': 'Record number'},
        'p2': {
            'label': 'Mode',
            'bits': {
                0x02: 'next record',
                0x03: 'previous record',
                0x04: 'absolute mode (record number in P1)',
            },
        },
        'body': {'label': 'Data'},
    },
    0x20: {
        'name': 'VERIFY PIN',
        'p1': {0x00: 'No indication'},
        'p2': PIN_KEY_REFS,
        'body': {'label': 'PIN value'},
    },
    0x21: {
        'name': 'VERIFY',
        'p1p2': {'unused': True},
        'body': {'label': 'Data'},
    },
    0x24: {
        'name': 'CHANGE PIN',
        'p1': {0x00: 'No indication'},
        'p2': PIN_KEY_REFS,
        'body': {'label': 'Old+new PIN'},
    },
    0x26: {
        'name': 'DISABLE PIN',
        'p1': {0x00: 'No indication'},
        'p2': PIN_KEY_REFS,
        'body': {'label': 'PIN value'},
    },
    0x28: {
        'name': 'ENABLE PIN',
        'p1': {0x00: 'No indication'},
        'p2': PIN_KEY_REFS,
        'body': {'label': 'PIN value'},
    },
    0x2C: {
        'name': 'UNBLOCK PIN',
        'p1': {0x00: 'No indication'},
        'p2': PIN_KEY_REFS,
        'body': {'label': 'PUK + new PIN'},
    },
    0x88: {
        'name': 'AUTHENTICATE',
        'p1': {0x00: 'No indication'},
        'p2': {'label': 'Auth context', 'bits': {
            0x00: 'GSM context',
            0x01: '3G/EPS/5G context',
            0x02: 'VGCS/VBS context',
            0x04: 'GBA context',
            0x80: 'Specific reference data',
        }},
        'body': {'label': 'Challenge/session key'},
    },
    0x89: {
        'name': 'AUTHENTICATE',
        'body': {'label': 'Response/resynchronisation data'},
    },
    0x82: {
        'name': 'EXTERNAL AUTHENTICATE',
        'p1': {'label': 'Security level'},
        'p2': {0x00: 'No indication'},
        'body': {'label': 'Cryptogram'},
    },
    0x86: {
        'name': 'GENERAL AUTHENTICATE',
        'p1p2': {'unused': True},
        'body': {'label': 'Auth data'},
    },
    0x87: {
        'name': 'GENERAL AUTHENTICATE (odd INS)',
        'p1p2': {'unused': True},
        'body': {'label': 'BER-TLV auth data'},
    },
    0x22: {
        'name': 'MANAGE SECURITY ENVIRONMENT',
        'p1': {0x00: 'No indication', 0x01: 'Set', 0x02: 'Verify', 0x03: 'Restore', 0xF3: 'Erase'},
        'p2': {'label': 'SE reference'},
        'body': {'label': 'SE parameters'},
    },
    0x84: {
        'name': 'GET CHALLENGE',
        'le': True,
        'p1p2': {'unused': True},
        'body': None,
    },
    0x70: {
        'name': 'MANAGE CHANNEL',
        'le': True,
        'p1': {0x00: 'Open channel', 0x80: 'Close channel'},
        'p2': {0x00: 'Auto-assign channel', **{n: f'Channel {n}' for n in range(1, 20)}},
        'body': None,
    },
    0xC0: {
        'name': 'GET RESPONSE',
        'le': True,
        'p1p2': {'unused': True},
        'body': None,
    },
    0xC2: {
        'name': 'ENVELOPE',
        'p1p2': {'unused': True},
        'body': {'label': 'TLV data'},
    },
    0x12: {
        'name': 'FETCH',
        'le': True,
        'p1p2': {'unused': True},
        'body': None,
    },
    0x14: {
        'name': 'TERMINAL RESPONSE',
        'p1p2': {'unused': True},
        'body': {'label': 'TLV data'},
    },
    0x32: {
        'name': 'INCREASE',
        'p1p2': {'unused': True},
        'body': {'label': 'Data'},
    },
    0x04: {
        'name': 'DEACTIVATE FILE',
        'p1': {0x00: 'EF by file ID', 0x08: 'Path from MF', 0x09: 'Path from current DF'},
        'p2': {0x00: 'No indication'},
        'body': {'label': 'File ID/path'},
    },
    0x44: {
        'name': 'ACTIVATE FILE',
        'p1': {0x00: 'EF by file ID', 0x08: 'Path from MF', 0x09: 'Path from current DF'},
        'p2': {0x00: 'No indication'},
        'body': {'label': 'File ID/path'},
    },
    0x0E: {
        'name': 'ERASE BINARY',
        'p1p2': {'fmt': 'uint16be', 'label': 'Offset'},
        'body': {'label': 'Erase data'},
    },
    0x0C: {
        'name': 'ERASE RECORDS',
        'p1': {'fmt': 'uint8', 'label': 'Record number'},
        'p2': {
            'label': 'Mode',
            'bits': {
                0x02: 'next record',
                0x03: 'previous record',
                0x04: 'absolute mode (record number in P1)',
            },
        },
        'body': None,
    },
    0x7C: {
        'name': 'MANAGE LSI',
        'p1p2': {'unused': True},
        'body': {'label': 'LSI parameters'},
    },
    0xF2: {
        'name': 'STATUS',
        'le': True,
        'p1': {0x00: 'No indication', 0x01: 'Current DF', 0x02: 'EF under current DF',
               0x04: 'DF name', 0x0d: 'Applet status'},
        'p2': {0x00: 'No indication'},
        'body': None,
    },
    0xE0: {
        'name': 'CREATE FILE',
        'p1p2': {'unused': True},
        'body': {'label': 'TLV data'},
    },
    0xE4: {
        'name': 'DELETE FILE',
        'p1': {0x00: 'Delete EF/DF', 0x0c: 'Delete EF', 0x0d: 'Delete DF'},
        'p2': {0x00: 'No indication'},
        'body': None,
    },
    0xAA: {
        'name': 'TERMINAL CAPABILITY',
        'p1p2': {'unused': True},
        'body': {'label': 'Terminal capability template (A9)'},
    },
    0x73: {
        'name': 'MANAGE SECURE CHANNEL',
        'body': {'label': 'TLV data'},
    },
    0x75: {
        'name': 'TRANSACT DATA',
        'body': {'label': 'TLV data'},
    },
    0x78: {
        'name': 'GET IDENTITY',
        'p1p2': {'unused': True},
        'body': {'label': 'TLV data'},
    },
    0xA2: {
        'name': 'SEARCH RECORD',
        'p1': {'fmt': 'uint8', 'label': 'Record number'},
        'p2': {
            'label': 'Mode',
            'bits': {
                0x04: 'Simple search (forward)',
                0x05: 'Simple search (backward)',
                0x06: 'Enhanced search',
                0x07: 'Proprietary search',
            },
        },
        'body': {'label': 'Search pattern'},
    },
    0xCB: {
        'name': 'RETRIEVE DATA',
        'le': True,
        'p1': {0x00: 'No indication'},
        'p2': {'label': 'Mode', 'bits': {
            0x80: 'First block',
            0x40: 'Retransmit previous block',
        }},
        'body': {'label': 'TLV data'},
    },
    0xDB: {
        'name': 'SET DATA',
        'p1': {0x00: 'No indication'},
        'p2': {'label': 'Mode', 'bits': {
            0x80: 'First block',
            0x40: 'Retransmit previous block',
        }},
        'body': {'label': 'TLV data'},
    },
    0x10: {
        'name': 'TERMINAL PROFILE',
        'p1p2': {'unused': True},
        'body': {'label': 'Profile'},
    },
    0x76: {
        'name': 'SUSPEND UICC',
        'p1p2': {'unused': True},
        'body': None,
    },
    0xCA: {
        'name': 'GET DATA',
        'le': True,
        'p1p2': {'fmt': 'uint16be', 'label': 'Tag'},
        'body': {'label': 'TLV data'},
    },
    0xDA: {
        'name': 'PUT DATA',
        'p1p2': {'fmt': 'uint16be', 'label': 'Tag'},
        'body': {'label': 'TLV data'},
    },
    0xE2: {
        'name': 'STORE DATA',
        'p1p2': {'unused': True},
        'body': {'label': 'TLV data'},
    },
    0xD0: {
        'name': 'WRITE BINARY',
        'p1p2': {'fmt': 'uint16be', 'label': 'Offset'},
        'body': {'label': 'Data'},
    },
    0xD1: {
        'name': 'WRITE BINARY (odd INS)',
        'p1p2': {'fmt': 'uint16be', 'label': 'Offset'},
        'body': {'label': 'BER-TLV data'},
    },
    0xA0: {
        'name': 'SEARCH BINARY',
        'p1p2': {'fmt': 'uint16be', 'label': 'Offset'},
        'body': {'label': 'Search parameters'},
    },
    0xB3: {
        'name': 'READ RECORD (odd INS)',
        'le': True,
        'p1': {'fmt': 'uint8', 'label': 'Record number'},
        'p2': {
            'label': 'Mode',
            'bits': {
                0x02: 'next record',
                0x03: 'previous record',
                0x04: 'absolute mode (record number in P1)',
            },
        },
    },
    0xC3: {
        'name': 'ENVELOPE (odd INS)',
        'body': {'label': 'BER-TLV data'},
    },
    0x7A: {
        'name': 'EXCHANGE CAPABILITIES',
        'p1p2': {'unused': True},
        'body': {'label': 'Capability list'},
    },
    0xD4: {
        'name': 'RESIZE FILE',
        'p1p2': {'unused': True},
        'body': {'label': 'BER-TLV data'},
    },
    0x0F: {
        'name': 'ERASE BINARY (odd INS)',
        'p1p2': {'fmt': 'uint16be', 'label': 'Offset'},
        'body': {'label': 'BER-TLV data'},
    },
    0x2A: {
        'name': 'PERFORM SECURITY OPERATION',
        'p1': {'label': 'Operation'},
        'p2': {'label': 'Operation'},
        'body': {'label': 'Command data'},
    },
    0x46: {
        'name': 'GENERATE ASYMMETRIC KEY PAIR',
        'p1': {0x00: 'new key', 0x80: 'generate/derive', 0x81: 'read public key'},
        'p2': {0x00: 'No indication'},
        'body': {'label': 'BER-TLV data'},
    },
}


# ──────────────────── CAT (TS 102 223) command types ────────────────────

CAT_COMMAND_TYPES = {
    0x01: 'REFRESH',
    0x02: 'MORE TIME',
    0x03: 'POLL INTERVAL',
    0x04: 'POLLING OFF',
    0x05: 'SET UP EVENT LIST',
    0x10: 'SET UP CALL',
    0x11: 'SEND SS',
    0x12: 'SEND USSD',
    0x13: 'SEND SHORT MESSAGE',
    0x14: 'SEND DTMF',
    0x15: 'LAUNCH BROWSER',
    0x16: 'GEOGRAPHICAL LOCATION REQUEST',
    0x20: 'PLAY TONE',
    0x21: 'DISPLAY TEXT',
    0x22: 'GET INKEY',
    0x23: 'GET INPUT',
    0x24: 'SELECT ITEM',
    0x25: 'SET UP MENU',
    0x26: 'PROVIDE LOCAL INFORMATION',
    0x27: 'TIMER MANAGEMENT',
    0x28: 'SET UP IDLE MODE TEXT',
    0x30: 'PERFORM CARD APDU',
    0x31: 'POWER ON CARD',
    0x32: 'POWER OFF CARD',
    0x33: 'GET READER STATUS',
    0x34: 'RUN AT COMMAND',
    0x35: 'LANGUAGE NOTIFICATION',
    0x40: 'OPEN CHANNEL',
    0x41: 'CLOSE CHANNEL',
    0x42: 'RECEIVE DATA',
    0x43: 'SEND DATA',
    0x44: 'GET CHANNEL STATUS',
    0x45: 'SERVICE SEARCH',
    0x46: 'GET SERVICE INFORMATION',
    0x47: 'DECLARE SERVICE',
    0x50: 'SET FRAMES',
    0x51: 'GET FRAMES STATUS',
    0x60: 'RETRIEVE MULTIMEDIA MESSAGE',
    0x61: 'SUBMIT MULTIMEDIA MESSAGE',
    0x62: 'DISPLAY MULTIMEDIA MESSAGE',
    0x70: 'ACTIVATE',
    0x71: 'CONTACTLESS STATE CHANGED',
    0x72: 'COMMAND CONTAINER',
    0x73: 'ENCAPSULATED SESSION CONTROL',
    0x79: 'LSI COMMAND',
    0x81: 'END OF PROACTIVE SESSION',
}

# TS 102 223 §8.6 — REFRESH command qualifier (mode)
REFRESH_MODES = {
    0x00: 'NAA Initialization and Full File Change Notification',
    0x01: 'File Change Notification',
    0x02: 'NAA Initialization and File Change Notification',
    0x03: 'NAA Initialization',
    0x04: 'UICC Reset',
    0x05: 'NAA Application Reset',
    0x06: 'NAA Session Reset',
    0x07: 'Steering of Roaming',
    0x08: 'Steering of Roaming for I-WLAN',
    0x09: 'eUICC Profile State Change',
    0x0A: 'Application Update',
}

ENVELOPE_TYPES = {
    0xD1: 'SMS-PP DOWNLOAD',
    0xD2: 'CELL BROADCAST DOWNLOAD',
    0xD3: 'MENU SELECTION',
    0xD4: 'CALL CONTROL',
    0xD5: 'MO SHORT MESSAGE CONTROL',
    0xD6: 'EVENT DOWNLOAD',
    0xD7: 'TIMER EXPIRATION',
    # TS 101 220 table 7.17 + TS 31.111 §9.1
    0xD9: 'USSD DOWNLOAD',
    0xDA: 'MMS TRANSFER STATUS',
    0xDB: 'MMS NOTIFICATION',
    0xDC: 'TERMINAL APPLICATIONS',
    0xDD: 'GEOGRAPHICAL LOCATION REPORTING',
    0xDE: 'ENVELOPE CONTAINER',
    0xDF: 'PROSE REPORT',
    0xE0: '5G PROSE REPORT',
    # 'E1'-'E3': reserved for 3GPP (for future usage) per TS 31.111 §9.1 —
    # no name assigned yet, so they decode as unknown.
    0xE4: 'GSMA',
}


def parse_tlv(data):
    """Parse a BER-TLV structure into a list of (tag, length, value) tuples.

    Handles single-byte tags and both short-form (< 128) and long-form
    BER-TLV lengths (0x81 NN, 0x82 NN NN).  Indefinite lengths (0x80)
    and truncated data cause parsing to stop at that point.
    """
    tlvs = []
    i = 0
    n = len(data)
    while i < n:
        if i + 2 > n:
            break
        tag = data[i]
        i += 1
        length = data[i]
        i += 1
        if length & 0x80:
            num_len = length & 0x7F
            if num_len == 0:  # indefinite length — not supported
                break
            if i + num_len > n:
                break
            length = int.from_bytes(data[i:i + num_len], 'big')
            i += num_len
        if i + length > n:
            break
        value = data[i:i + length]
        i += length
        tlvs.append((tag, length, value))
    return tlvs


# TS 102 223 — PROVIDE LOCAL INFORMATION command qualifier values
PLI_QUALIFIERS = {
    0x00: 'Location Info (MCC, MNC, LAC/TAC, Cell ID)',
    0x01: 'IMEI',
    0x02: 'Network Measurement results',
    0x03: 'Date, time and time zone',
    0x04: 'Language setting',
    # ETSI TS 102 223: "Reserved for GSM" — defined by TS 31.111 §8.6.
    0x05: 'Timing Advance',
    0x06: 'Access Technology (single)',
    0x07: 'ESN of the terminal',
    0x08: 'IMEISV',
    0x09: 'Search Mode',
    0x0A: 'Battery charge state',
    0x0B: 'MEID of the terminal',
    0x0C: 'Current WSID',
    0x0D: 'Broadcast Network info',
    0x0E: 'Multiple Access Technologies',
    0x0F: 'Location Info (multi-RAT)',
    0x10: 'NMR (multi-RAT)',
    0x11: 'CSG ID list + HNB name',
    0x12: 'H(e)NB IP address',
    0x13: 'H(e)NB surrounding macrocells',
    0x14: 'Current WLAN identifier',
    0x15: 'Slices information',
    0x16: 'CAG information list',
    0x17: 'Rejected slices information',
    0x1A: 'Supported Radio Access Technologies',
}


# TS 102 223 §8.6 — Command Qualifier tables per Type of Command.
# Only commands with a known qualifier coding are listed; others fall back
# to a raw '0xXX' in _command_qualifier.  An entry may also be a callable
# for bitmask-style qualifiers (returns the decoded string or None).
COMMAND_QUALIFIERS = {
    0x01: REFRESH_MODES,   # REFRESH
    0x26: PLI_QUALIFIERS,  # PROVIDE LOCAL INFORMATION
}
# NOTE: SET UP IDLE MODE TEXT ('28') has no entry — its Command Qualifier
# is RFU per TS 102 223 V18.3.0 §8.6 ("this byte is RFU"); the generic
# fallback (hidden at '00', raw hex otherwise) applies.


# ──────────────────── §8.6 bitmask qualifier decoders ────────────────────
# Each decoder lists the *deviations from default*; an all-default (0x00)
# qualifier stays hidden, a non-zero qualifier with only RFU bits set
# falls back to raw hex.

def _bitmask(fn):
    def decoder(q):
        val = fn(q)
        parts = [val] if isinstance(val, str) else [p for p in val if p]
        if parts:
            return ', '.join(parts)
        return None if q == 0 else f'0x{q:02X}'
    return decoder


def _alphabet_bit(q):
    return 'UCS2 alphabet requested' if q & 0x02 else None


def _help_bit(q):
    return 'help information available' if q & 0x80 else None


@_bitmask
def _send_sm_qualifier(q):
    return ['SMS packing by terminal required'] if q & 0x01 else []


@_bitmask
def _play_tone_qualifier(q):
    return ['vibrate alert if available'] if q & 0x01 else []


@_bitmask
def _display_text_qualifier(q):
    return [('high priority' if q & 0x01 else None),
            ('wait for user to clear message' if q & 0x80 else None)]


@_bitmask
def _get_inkey_qualifier(q):
    if q & 0x04:  # Yes/No mode disables the b1/b2 character-set coding
        return ['Yes/No response requested',
                'immediate digit response requested' if q & 0x08 else None,
                _help_bit(q)]
    return [
        'alphabet set requested' if q & 0x01 else None,
        _alphabet_bit(q),
        'Yes/No response requested' if q & 0x04 else None,
        'immediate digit response requested' if q & 0x08 else None,
        _help_bit(q),
    ]


@_bitmask
def _get_input_qualifier(q):
    return [
        'alphabet set requested' if q & 0x01 else None,
        _alphabet_bit(q),
        'input shall not be revealed' if q & 0x04 else None,
        'SMS packed format requested' if q & 0x08 else None,
        _help_bit(q),
    ]


@_bitmask
def _select_item_qualifier(q):
    pres = []
    if q & 0x01:
        pres.append('navigation options presentation'
                    if q & 0x02 else 'data values presentation')
    return pres + ['selection using soft key preferred' if q & 0x04 else None,
                   _help_bit(q)]


@_bitmask
def _set_up_menu_qualifier(q):
    return ['selection using soft key preferred' if q & 0x01 else None,
            _help_bit(q)]


@_bitmask
def _timer_mgmt_qualifier(q):
    # TS 102 223 §8.6: bits 1 to 2 — '00' start, '01' deactivate,
    # '10' get current value, '11' RFU.
    op = q & 0x03
    return {1: 'deactivate timer', 2: 'get current timer value'}.get(op, [])


@_bitmask
def _language_notification_qualifier(q):
    return ['specific language notification'] if q & 0x01 else []


@_bitmask
def _open_channel_qualifier(q):
    # Coding depends on the bearer; bits decoded per the packet-data /
    # local bearer definition (TS 102 223 §8.6).
    parts = [p for p in [
        'immediate link establishment' if q & 0x01 else None,
        'automatic reconnection' if q & 0x02 else None,
        'background mode link establishment' if q & 0x04 else None,
        'DNS server address(es) requested' if q & 0x08 else None] if p]
    return [p + ' (bearer-dependent)' for p in parts]


@_bitmask
def _close_channel_qualifier(q):
    # Packet data service: b1 = reuse Network Access Name indication;
    # other bearers code b1 differently — hence the note.
    if q & 0x01:
        return ['next OPEN CHANNEL reuses same NAA/bearer (bearer-dependent)']
    return []


@_bitmask
def _send_data_qualifier(q):
    return ['send data immediately'] if q & 0x01 else []


@_bitmask
def _declare_service_qualifier(q):
    return ['delete service from terminal database'] if q & 0x01 else []


@_bitmask
def _display_mms_qualifier(q):
    return [('high priority' if q & 0x01 else None),
            ('wait for user to clear message' if q & 0x80 else None)]


COMMAND_QUALIFIERS.update({
    0x10: {0x00: 'set up call, but only if not currently busy',
           0x01: 'set up call, not busy, with redial',
           0x02: 'set up call, holding all other calls',
           0x03: 'set up call, holding others, with redial',
           0x04: 'set up call, disconnecting all other calls (if any)',
           0x05: 'set up call, disconnecting others, with redial'},
    0x13: _send_sm_qualifier,               # SEND SHORT MESSAGE
    0x15: {0x00: 'launch browser if not already launched',
           0x02: 'use existing browser (no secured session)',
           0x03: 'close browser session and launch new'},   # LAUNCH BROWSER
    0x20: _play_tone_qualifier,             # PLAY TONE
    0x21: _display_text_qualifier,          # DISPLAY TEXT
    0x22: _get_inkey_qualifier,             # GET INKEY
    0x23: _get_input_qualifier,             # GET INPUT
    0x24: _select_item_qualifier,           # SELECT ITEM
    0x25: _set_up_menu_qualifier,           # SET UP MENU
    0x27: _timer_mgmt_qualifier,            # TIMER MANAGEMENT
    0x33: {0x00: 'Card reader status',
           0x01: 'Card reader identifier'},  # GET READER STATUS
    0x35: _language_notification_qualifier,  # LANGUAGE NOTIFICATION
    0x40: _open_channel_qualifier,          # OPEN CHANNEL
    0x41: _close_channel_qualifier,         # CLOSE CHANNEL
    0x43: _send_data_qualifier,             # SEND DATA
    0x47: _declare_service_qualifier,       # DECLARE SERVICE
    0x50: {0x00: 'draw separator between adjoining frames',
           0x01: 'no separator between frames'},            # SET FRAMES
    0x62: _display_mms_qualifier,           # DISPLAY MULTIMEDIA MESSAGE
    0x73: {0x00: 'end encapsulated command session',
           0x01: 'request Master SA setup',
           0x02: 'request Connection SA setup',
           0x03: 'request Secure Channel Start',
           0x04: 'close Master/Connection SA, keep session'},  # eCAT
    0x79: {0x00: 'Proactive Session Request',
           0x01: 'UICC Platform Reset'},     # LSI COMMAND
})


def _command_qualifier(cmd_type, qualifier):
    """Decode a Command Qualifier (Command Details byte 3) into a string.

    Returns None when no meaningful qualifier is present, the raw '0xXX'
    for a non-zero qualifier without a table, or '0xXX <name>' when a
    table entry exists.
    """
    if qualifier is None:
        return None
    table = COMMAND_QUALIFIERS.get(cmd_type)
    if callable(table):
        return table(qualifier)
    if table:
        name = table.get(qualifier)
        if name is None:
            return f'0x{qualifier:02X}'
        return f'0x{qualifier:02X} {name}'
    if qualifier == 0x00:
        return None
    return f'0x{qualifier:02X}'


def _command_details_name(value):
    """Decode a Command Details TLV value into the command type name."""
    if len(value) < 2:
        return None
    if 0xF0 <= value[1] <= 0xFE:  # TS 102 223 §9.4 — reserved for proprietary use
        return f'Proprietary (0x{value[1]:02X})'
    return CAT_COMMAND_TYPES.get(value[1])


def decode_cat(ins, body):
    """Decode a CAT (TS 102 223) payload, returning the command/event name.

    For FETCH (0x12) the body is a proactive UICC command (D0 TLV) whose
    Command Details (tag 81) second byte is the Type of Command.
    For ENVELOPE (0xC2) the first TLV tag is the envelope type.
    Returns a string name or None.
    """
    if not body:
        return None
    if ins == 0x12:  # FETCH → proactive command
        for tag, _length, value in parse_tlv(body):
            if tag != 0xD0:
                continue
            for t2, _l2, v2 in parse_tlv(value):
                if t2 == 0x81:
                    return _command_details_name(v2)
    elif ins == 0xC2:  # ENVELOPE → envelope type
        return ENVELOPE_TYPES.get(body[0])
    return None


def decode_tr_command(body):
    """Extract the proactive command type echoed in a TERMINAL RESPONSE body.

    Returns the CAT command name (context the TR is responding to), or None.
    """
    if not body:
        return None
    for tag, _length, value in parse_tlv(body):
        if tag == 0x81:
            return _command_details_name(value)
    return None


def decode_tr_qualifier(body):
    """Extract the Command Qualifier echoed in a TERMINAL RESPONSE body."""
    if not body:
        return None
    for tag, _length, value in parse_tlv(body):
        if tag == 0x81 and len(value) >= 3:
            return _command_qualifier(value[1], value[2])
    return None


# ──────────────────── Response decoders ────────────────────

# TS 102 223 Result (TERMINAL RESPONSE) — general result codes
TR_RESULTS = {
    0x00: 'Command performed successfully',
    0x01: 'Command performed with partial comprehension',
    0x02: 'Command performed, with missing information',
    0x03: 'REFRESH performed with additional EFs read',
    0x04: 'Command performed successfully, but requested icon could not be displayed',
    0x05: 'Command performed, but modified by call control by NAA',
    0x06: 'Command performed successfully, limited service',
    0x07: 'Command performed with modification',
    0x08: 'REFRESH performed but indicated NAA was not active',
    0x09: 'Command performed successfully, tone not played',
    0x10: 'Proactive UICC session terminated by the user',
    0x11: 'Backward move in the proactive UICC session requested by the user',
    0x12: 'No response from user',
    0x13: 'Help information required by the user',
    0x14: 'USSD or SS transaction terminated by the user',
    # TS 102 223 §8.12.1 / TS 31.111: '15'-'16' reserved for 3GPP;
    # per-cause "terminal unable" details are Additional information
    # bytes of result '20', not separate general results.
    0x20: 'ME currently unable to process command',
    0x21: 'Network currently unable to process command',
    0x22: 'User did not accept the proactive command',
    0x23: 'User cleared down call before connection or network release',
    0x24: 'Action in contradiction with the current timer state',
    0x25: 'Interaction with call control by NAA, temporary problem',
    0x26: 'Launch browser generic error',
    0x27: 'MMS temporary problem',
    0x28: 'Bearer Independent Protocol temporary error',
    # '29' reserved for 3GPP (for future usage)
    0x30: 'Command beyond ME capabilities',
    0x31: 'Command type not understood by ME',
    0x32: 'Command data not understood by ME',
    0x33: 'Command number not known by ME',
    0x34: 'SS Return Error',
    0x35: 'SMS RP-ERROR',
    0x36: 'Error, required values are missing',
    0x37: 'USSD return error',
    0x38: 'Multiple Card command error',
    0x39: 'Interaction with call/SM control by USIM, permanent problem',
    0x3A: 'Bearer Independent Protocol error',
    0x3B: 'Access Technology unable to process command',
    0x3C: 'Frames error',
    0x3D: 'MMS error',
    # '3E'-'3F' reserved for 3GPP
}


# Additional information for a Result of '20' (terminal/ME unable to process
# command).  TS 102 223 V18.3.0 §8.12.2 p. 160 defines 00/01/02/04/05/06/07/
# 09/0A; 3GPP TS 31.111 V18.12.0 §8.12.2 p. 97 adds 03 (SS transaction) and
# 08 (USSD transaction).  §8.12.3 pp. 160-161 gives network result '21'
# additional info: only '00' = no specific cause (others are network causes).
TR_RESULT_ADD_INFO = {
    0x00: 'No specific cause can be given',
    0x01: 'Screen is busy',
    0x02: 'Terminal currently busy on call',
    0x03: 'Terminal currently busy on SS transaction',
    0x04: 'No service',
    0x05: 'Access control class bar',
    0x06: 'Radio resource not granted',
    0x07: 'Not in speech call',
    0x08: 'Terminal currently busy on USSD transaction',
    0x09: 'Terminal currently busy on SEND DTMF command',
    0x0A: 'No NAA active',
}


def _swap_nibbles(h):
    """Swap the nibbles of each hex byte in a hex string."""
    return ''.join(b[1] + b[0] for b in (h[i:i + 2] for i in range(0, len(h), 2)))


def _decode_plmn(b):
    """Decode a 3-byte PLMN (TS 24.008) into {'mcc', 'mnc'}."""
    if len(b) < 3:
        return None
    h = b.hex()
    mcc = (h[1] + h[0] + h[3]).upper().strip('F') or '0'
    mnc = (h[5] + h[4] + h[2]).upper().strip('F') or '0'
    return {'mcc': mcc, 'mnc': mnc}


def _decode_imei(val):
    """Decode an 8-byte BCD IMEI (TS 24.008 Mobile Identity) into a string."""
    swapped = _swap_nibbles(val.hex())
    if not swapped:
        return None
    # First nibble is the odd/even indicator (0x8|…) with digit 1 following;
    # drop it and any trailing 'F' padding.
    digits = swapped[1:].rstrip('fF')
    return digits or None


# TS 102 223 §6.8.7 Local information — COMPREHENSION-TLV tags (base form)
PLI_LOCATION_INFO = 0x13
PLI_IMEI = 0x14
PLI_NMR = 0x16
PLI_DATETIME = 0x26
PLI_LANGUAGE = 0x2D
PLI_ACCESS_TECH = 0x3F
PLI_TIMING_ADVANCE = 0x46
PLI_BATTERY = 0x63
PLI_SEARCH_MODE = 0x65

# TS 102 223 V18.3.0 §8.61 pp. 182-183 — Access Technology values:
# '00' GSM, '01' TIA/EIA-553-A, '02' TIA/EIA-136-270, '03' UTRAN,
# '04' TETRA, '05' TIA-95-B, '06' cdma2000 1x, '07' cdma2000 HRPD,
# '08' E-UTRAN, '09' eHRPD, '0A' 3GPP NG-RAN, '0B' 3GPP Satellite NG-RAN,
# '0C' 3GPP Satellite E-UTRAN; others reserved.
_ACCESS_TECH_NAMES = {
    0x00: 'GSM',
    0x01: 'TIA/EIA-553-A',
    0x02: 'TIA/EIA-136-270',
    0x03: 'UTRAN',
    0x04: 'TETRA',
    0x05: 'TIA-95-B',
    0x06: 'cdma2000 1x',
    0x07: 'cdma2000 HRPD',
    0x08: 'E-UTRAN',
    0x09: 'eHRPD',
    0x0A: '3GPP NG-RAN',
    0x0B: '3GPP Satellite NG-RAN',
    0x0C: '3GPP Satellite E-UTRAN',
}


def _decode_access_technology(value):
    """Decode a list/string of Access Technology bytes (TS 102 223 §8.61)."""
    return ', '.join(_ACCESS_TECH_NAMES.get(b, f'0x{b:02X}') for b in value)

_BATTERY_NAMES = {
    0x00: 'very low', 0x01: 'low', 0x02: 'average', 0x03: 'good', 0x05: 'full',
}

_ME_STATUS_NAMES = {0x00: 'idle', 0x01: 'not idle'}

_SEARCH_MODE_NAMES = {0x00: 'manual', 0x01: 'automatic'}


def _decode_datetime(val):
    """Decode TS 23.040 Service-Centre-Time-Stamp (7 bytes) into a string."""
    if len(val) < 7:
        return None
    b = val[:7]
    if any((x >> 4) > 9 or (x & 0x0F) > 9 for x in b[:6]):
        return None
    bcd = lambda x: (x & 0x0F) * 10 + (x >> 4)
    yy, mm, dd, hh, mi, ss = (bcd(x) for x in b[:6])
    if not (1 <= mm <= 12 and 1 <= dd <= 31 and hh <= 23 and mi <= 59 and ss <= 59):
        return None
    tz_raw = b[6]
    if (tz_raw & 0x0F) == 0x0F:
        tz_str = 'unknown'
    else:
        tz_neg = bool(tz_raw & 0x08)
        tz_q = (tz_raw & 0x07) * 10 + (tz_raw >> 4)
        tz_str = f"{'-' if tz_neg else '+'}{tz_q // 4:02d}:{(tz_q % 4) * 15:02d}"
    return f'20{yy:02d}-{mm:02d}-{dd:02d} {hh:02d}:{mi:02d}:{ss:02d} (UTC{tz_str})'


def _decode_local_info(tag, value):
    """Decode a PLI local-information TLV value into a display dict."""
    if tag == PLI_LOCATION_INFO:
        if len(value) >= 7:
            plmn = _decode_plmn(value[:3]) or {}
            lac = value[3:5].hex().upper()
            cell = value[5:].hex().upper()
            loc = f"MCC {plmn.get('mcc', '?')} MNC {plmn.get('mnc', '?')} · LAC 0x{lac} · Cell 0x{cell}"
            return {'label': 'Location', 'value': loc}
    elif tag == PLI_IMEI:
        imei = _decode_imei(value)
        if imei:
            return {'label': 'IMEI', 'value': imei}
    elif tag == PLI_DATETIME:
        dt = _decode_datetime(value)
        if dt:
            return {'label': 'Date/time', 'value': dt}
    elif tag == PLI_LANGUAGE:
        lang = value.decode('ascii', 'replace').strip() or value.hex().upper()
        return {'label': 'Language', 'value': lang}
    elif tag == PLI_ACCESS_TECH:
        return {'label': 'Access technology',
                'value': _decode_access_technology(value)}
    elif tag == PLI_TIMING_ADVANCE:
        if len(value) >= 2:
            status = _ME_STATUS_NAMES.get(value[0], f'0x{value[0]:02X}')
            return {'label': 'Timing advance', 'value': f'{status}, TA {value[1]}'}
    elif tag == PLI_BATTERY:
        if value:
            return {'label': 'Battery', 'value': _BATTERY_NAMES.get(value[0], f'0x{value[0]:02X}')}
    elif tag == PLI_SEARCH_MODE:
        if value:
            return {'label': 'Search mode', 'value': _SEARCH_MODE_NAMES.get(value[0], f'0x{value[0]:02X}')}
    elif tag == PLI_NMR:
        return {'label': 'Network measurement results', 'value': value.hex().upper()}
    return None


# TS 102 223 §8.8 — Duration data object: [time unit][time interval]
_TIME_UNITS = {0x00: 'minutes', 0x01: 'seconds', 0x02: 'tenths of seconds'}


def _decode_duration(value):
    """Decode a Duration data object value (time unit + time interval)."""
    if len(value) < 2:
        return None
    return {'value': value[1], 'unit': _TIME_UNITS.get(value[0], f'unit 0x{value[0]:02X}')}


def _decode_tr_response(body):
    """Decode the TLVs of a TERMINAL RESPONSE body.

    Returns a dict with the Result (code/name, and Additional information
    for results '20'/'21' per TS 102 223 V18.3.0 §8.12.0 pp. 158-160 /
    §8.12.2 p. 160 / §8.12.3 pp. 160-161 and TS 31.111 V18.12.0 §8.12
    pp. 96-97 / §8.12.2 p. 97), and any additional information: Duration
    (0x04, §6.8.4 p. 102 / §8.8 p. 157), Item Identifier (0x05), timer
    identifier/value (0x24/0xA4, 0x25/0xA5, §6.8.0 pp. 101-102, §8.37/
    §8.38 pp. 173-174) and the PROVIDE LOCAL INFORMATION data objects.
    """
    result = {}
    local = {}
    for tag, _length, value in parse_tlv(body):
        if tag in (0x03, 0x83) and value:
            code = value[0]
            result['code'] = f'0x{code:02X}'
            result['name'] = TR_RESULTS.get(code)
            result['raw'] = value.hex().upper()
            if len(value) > 1:
                add = value[1]
                result['additional_info'] = f'0x{add:02X}'
                if code == 0x20:
                    name = TR_RESULT_ADD_INFO.get(add)
                elif code == 0x21:
                    name = ('No specific cause can be given'
                            if add == 0x00 else None)
                else:
                    name = None
                if name:
                    result['additional_info_name'] = name
        elif tag == 0x04:  # Duration (POLL INTERVAL)
            result['duration'] = _decode_duration(value)
        elif tag == 0x05 and value:  # Item Identifier (SELECT ITEM)
            result['item_identifier'] = value[0]
        elif tag in (0x24, 0xA4) and value:  # Timer identifier (8.37)
            result['timer_id'] = value[0]
        elif tag in (0x25, 0xA5):  # Timer value (8.38, 3 bytes hh:mm:ss)
            if len(value) == 3:
                tv = _decode_timer_value(value)
                if tv:
                    result['timer_value'] = tv
        else:
            info = _decode_local_info(tag, value)
            if info:
                local[info['label']] = info['value']
    if local:
        result['local_info'] = local
    return result or None


def _decode_tr_result(body):
    """Back-compat wrapper returning the Result TLV of a TERMINAL RESPONSE."""
    return _decode_tr_response(body)


# TS 102 221 Table 11.5 — file descriptor byte
_FILE_TYPES = {
    0b000: 'Working EF',
    0b001: 'Internal EF',
    # b6-b4 = 111 is not unconditional: TS 102 221 Table 11.5 gives
    # 'DF or ADF' only for b3-b1 = 000 and 'BER-TLV structure' for
    # b3-b1 = 001 (handled in _decode_file_descriptor).
}
_EF_STRUCTURES = {
    # TS 102 221 V18.4.0 Table 11.5 (p. 91), structure bits b3-b1 under
    # "Not all set to 1" in b6-b4: 001 transparent, 010 linear fixed,
    # 110 cyclic, 100 and 111 RFU.  011 and 101 are blank rows — the table
    # defines no meaning for them, so they are omitted here (no 'structure'
    # key) rather than presented as RFU.  BER-TLV is a separate row
    # (b6-b4 = 111 with b3-b1 = 001, bytes 0x39/0x79), not a structure code.
    # ISO 7816-4:2005 Table 14 differs (110 = cyclic fixed, 111 = cyclic
    # fixed TLV plus separate b6-b4 = 111 rows for BER-TLV/SIMPLE-TLV);
    # the ETSI/3GPP table wins for UICC.
    0b000: 'no information',
    0b001: 'transparent',
    0b010: 'linear fixed',
    0b100: 'RFU',
    0b110: 'cyclic',
    0b111: 'RFU',
}
# EF structures whose READ/UPDATE RECORD bodies are decoded.
_RECORD_STRUCTURES = ('linear fixed', 'cyclic')
_LIFE_CYCLE = {
    0x00: 'no information given',
    0x01: 'creation state',
    0x03: 'initialization state',
    0x05: 'operational state (activated)',
    0x07: 'operational state (deactivated)',
    0x0C: 'termination state',
    0x0D: 'termination state (permanently)',
}


def _decode_file_descriptor(value):
    """Decode a file descriptor byte string (TS 102 221 Table 11.5, p. 91).

    Layout per clause 11.1.1.4.3 (p. 90): descriptor byte, then a mandatory
    data-coding byte, then record length (2 bytes) and number of records
    (1 byte).  The record fields are mandatory for linear-fixed/cyclic files
    and "otherwise they are not applicable".

    b8 = 1 is an RFU row for the whole byte (Table 11.5, p. 91); no b7/b6/b3
    field is interpreted.  With b8 = 0: b7 = shareable; b6-b4 = file type;
    b3-b1 = EF structure (or, for b6-b4 = 111, the DF/ADF vs BER-TLV
    distinction per Table 11.5).  The file-type rows 010/011/101/110 are
    blank in the table (no meaning defined), so neither 'file_type' nor
    'structure' is emitted for them.
    """
    if not value:
        return {}
    b = value[0]
    result = {'descriptor_byte': f'{b:02X}'}
    if b & 0x80:
        # Table 11.5: the b8=1 row is RFU for the whole byte; the b7/b6/b3
        # fields are not applicable.
        result['file_type'] = 'RFU'
        if len(value) >= 2:
            result['data_coding'] = f'0x{value[1]:02X}'
        return result
    ft = (b >> 3) & 0x07  # bits b6-b4 = file type (1-based; 0-based 5..3)
    structure = b & 0x07  # bits b3-b1
    result['shareable'] = 'shareable' if (b & 0x40) else 'not shareable'
    # Table 11.5 file-type rows: 000 Working EF, 001 Internal EF, 100 RFU,
    # 111 special rows; 010/011/101/110 are blank (no meaning defined).
    if ft in _FILE_TYPES:
        result['file_type'] = _FILE_TYPES[ft]
    if ft == 0b111:
        # Table 11.5's dedicated rows: b3-b1 = 000 -> DF or ADF,
        # b3-b1 = 001 -> BER-TLV structure (0x39 non-shareable / 0x79
        # shareable); every other b3-b1 value stays RFU.
        if structure == 0b000:
            result['file_type'] = 'DF or ADF'
        elif structure == 0b001:
            result['file_type'] = 'Working EF'
            result['structure'] = 'BER-TLV'
        else:
            result['file_type'] = 'RFU'
    elif ft == 0b100:
        result['file_type'] = 'RFU'
    elif ft in (0b000, 0b001):  # Working EF / Internal EF
        # A blank structure row (011/101) leaves 'structure' unset.
        if structure in _EF_STRUCTURES:
            result['structure'] = _EF_STRUCTURES[structure]
    # Clause 11.1.1.4.3: the data-coding byte follows the descriptor byte for
    # every file type; there is no "number of DFs/EFs" field in the descriptor
    # (the 0x82 DO's second byte is the data-coding byte, ISO 7816-4 T12).
    if len(value) >= 2:
        result['data_coding'] = f'0x{value[1]:02X}'
    # Record length and number of records exist only for record-based EFs.
    if result.get('structure') in _RECORD_STRUCTURES and len(value) >= 4:
        result['record_length'] = int.from_bytes(value[2:4], 'big')
        if len(value) >= 5:
            result['num_records'] = value[4]
    return result


def _decode_ps_template(value):
    """Decode a PS template DO (tag C6) value into pin entries.

    TS 102 221 V18.4.0 §11.1.1.4.10 p. 99 / §9.5.2 p. 77: the first '90'
    is the PS_DO bitmap, followed by repeatable '83' key references, each
    possibly preceded by a '95' usage qualifier applying to the next
    reference.  Bit b8 of the PS_DO's first byte is the first reference
    (MSB-first over the bytes); a reference with no PS_DO or whose bit lies
    past the PS_DO bytes has enabled=None (the specs define no error case).
    """
    ps_do = None
    pins = []
    pending_usage = None
    index = -1
    for tag, _length, v in parse_tlv(value):
        if tag == 0x90:
            if ps_do is None:
                ps_do = bytes(v)
            continue
        if tag == 0x95:
            pending_usage = v[0] if v else None
            continue
        if tag != 0x83 or not v:
            continue
        index += 1
        ref = v[0]
        if pending_usage is None:
            usage = 'always verified'
        elif pending_usage == 0x00:
            usage = 'verification not used'
        elif pending_usage & 0x08:
            usage = 'verify'
        else:
            usage = f'usage 0x{pending_usage:02X}'
        pending_usage = None
        if ps_do is None:
            enabled = None
        else:
            byte_index = index >> 3
            if byte_index >= len(ps_do):
                enabled = None
            else:
                bit = 7 - (index & 7)
                enabled = bool((ps_do[byte_index] >> bit) & 1)
        pins.append({
            'key_ref': f'{ref:02X}',
            'name': PIN_KEY_REFS.get(ref, f'key ref 0x{ref:02X}'),
            'enabled': enabled,
            'usage': usage,
        })
    return pins


def _scan_tlv(data):
    """Tolerant BER-TLV walk with a structural diagnostic.

    Returns ``(tlvs, partial, error)``: *tlvs* are the complete
    ``(tag, length, value)`` entries, *partial* is ``(tag, declared_length,
    available_value)`` when the first incomplete TLV had a readable header
    (otherwise None), and *error* describes the first structural problem
    (truncated header/value, trailing bytes, indefinite length) or is None.
    On a clean buffer this is identical to ``parse_tlv``.
    """
    tlvs = []
    i = 0
    n = len(data)
    while i < n:
        tag = data[i]
        if i + 1 >= n:
            return tlvs, None, f'trailing incomplete bytes: {data[i:].hex().upper()}'
        length = data[i + 1]
        pos = i + 2
        if length & 0x80:
            num_len = length & 0x7F
            if num_len == 0:
                return tlvs, None, f'TLV {tag:02X} has indefinite length'
            if pos + num_len > n:
                return tlvs, None, f'TLV {tag:02X} truncated length field'
            declared = int.from_bytes(data[pos:pos + num_len], 'big')
            pos += num_len
        else:
            declared = length
        avail = n - pos
        if declared > avail:
            return tlvs, (tag, declared, data[pos:n]), \
                f'TLV {tag:02X} declares {declared} bytes, only {avail} available'
        tlvs.append((tag, declared, data[pos:pos + declared]))
        i = pos + declared
    return tlvs, None, None


def _decode_fcp(data):
    """Decode an FCP/FCI/FMD template.

    TS 102 221 V18.4.0 §11.1.1.3.0 p. 89 uses the FCP template '62'; the
    generic ISO/IEC 7816-4:2005 §5.3.3 Table 11 / §5.2.4 item 10 FCI
    template '6F' may wrap a nested '62'/'64' or carry the data objects
    directly.  A proprietary 'A5' wrapper is tolerated only when the level
    has no known FCP DO (80/82/83/84) and the A5 contains them.

    SFI (tag 0x88) is resolved per TS 102 221 §11.1.2 / §11.1.1.4.8 p. 98:
    - length 1 → SFI = value >> 3 (bits b8..b4);
    - length 0 → file does not support SFI;
    - absent   → SFI = 5 LSBs of the FID (only if in range 1..30).

    ``objects`` maps every top-level data object tag (uppercase hex) to its
    value hex (first occurrence wins; unknown/ISO-only tags preserved).
    ``error`` is only present when the TLV structure is malformed/truncated;
    the decode still fills whatever fields are available.
    """
    result = {}
    fid = None
    sfi_seen = False
    error = None

    def note_error(err):
        nonlocal error
        if err and error is None:
            error = err

    def flatten(raw, depth=0):
        flat = []
        template = None
        if depth > 8:  # guard against pathological nesting
            note_error('template nesting too deep')
            return flat, template
        items, partial, err = _scan_tlv(raw)
        note_error(err)
        entries = list(items)
        if partial and partial[0] in (0x62, 0x64, 0x6F):
            # Outer template declares more than is present: decode the
            # available bytes as a partial template body.
            entries.append(partial)
        for tag, _length, value in entries:
            if tag in (0x62, 0x64, 0x6F):
                sub, _sub_template = flatten(value, depth + 1)
                flat.extend(sub)
                if tag == 0x6F:
                    template = 'FCI'
                elif template is None:
                    template = 'FCP' if tag == 0x62 else 'FMD'
            else:
                flat.append((tag, value))
        return flat, template

    flat, template = flatten(data)
    # Tolerate an A5 proprietary wrapper when the top level has no known FCP
    # data object and A5 contains them.
    if not any(t in (0x80, 0x82, 0x83, 0x84) for t, _v in flat):
        for t, v in flat:
            if t == 0xA5:
                inner, _partial, err = _scan_tlv(v)
                note_error(err)
                if any(tt in (0x80, 0x82, 0x83, 0x84)
                       for tt, _ll, _vv in inner):
                    flat = [(tt, vv) for tt, _ll, vv in inner]
                    result['wrapper'] = 'A5'
                break
    if template:
        result['template'] = template
    objects = {}
    for tag, value in flat:
        key = f'{tag:02X}'
        if key not in objects:
            objects[key] = value.hex().upper()
    result['objects'] = objects

    seen = set()
    for tag, value in flat:
        key = f'{tag:02X}'
        if key in seen:
            continue  # first occurrence wins, matching the objects map
        seen.add(key)
        if tag == 0x82:
            result['file_descriptor'] = _decode_file_descriptor(value)
        elif tag == 0x83:
            fid = value.hex().upper()
            result['file_id'] = fid
            if fid.lower() in KNOWN_FIDS:
                result['file_id_name'] = KNOWN_FIDS[fid.lower()]
        elif tag == 0x84:
            result['df_name'] = value.hex().upper()
        elif tag == 0x80:
            result['file_size'] = int.from_bytes(value, 'big')
        elif tag == 0x81:
            result['total_file_size'] = int.from_bytes(value, 'big')
        elif tag == 0x88:
            sfi_seen = True
            result['sfi'] = value[0] >> 3 if value else None
        elif tag == 0x8A:
            result['life_cycle'] = _LIFE_CYCLE.get(value[0] if value else 0, f'0x{(value[0] if value else 0):02X}')
        elif tag == 0x86:
            result['security_attr_proprietary'] = value.hex().upper()
        elif tag == 0x87:
            result['extending_ef_id'] = value.hex().upper()
        elif tag == 0x8B:
            result['security_attr_expanded'] = value.hex().upper()
        elif tag == 0x8C:
            result['security_attr_compact'] = value.hex().upper()
        elif tag == 0xAB:
            result['security_attr_template'] = value.hex().upper()
        elif tag == 0xC6:
            result['ps_template'] = value.hex().upper()
            result['ps_pins'] = _decode_ps_template(value)
    if not sfi_seen and fid:
        # TS 102 221 §11.1.1.4.8: without the '88' DO the SFI is the file
        # identifier's five least-significant bits — an EF rule; a DF/ADF's
        # FCP has no SFI at all.
        ft = (result.get('file_descriptor') or {}).get('file_type')
        if ft != 'DF or ADF':
            sfi = int(fid, 16) & 0x1F
            result['sfi'] = sfi if 1 <= sfi <= 30 else None
    if error:
        result['error'] = error
    return result


# TS 51.011 V4.15.0 §9.3 p. 30 — 2G SIM file type and EF structure codes.
_GSM_FILE_TYPES = {0x01: 'MF', 0x02: 'DF', 0x04: 'EF'}
_GSM_STRUCTURES = {
    0x00: 'transparent',
    0x01: 'linear fixed',
    0x03: 'cyclic',
}


def _looks_like_gsm_select(data):
    """True for a TS 51.011 §9.2.1 SELECT response (bytes 1-2 RFU=00 00,
    byte 7 Type of File 01 MF / 02 DF / 04 EF)."""
    return bool(data) and len(data) >= 14 and data[0] == 0x00 and data[1] == 0x00 \
        and data[6] in _GSM_FILE_TYPES


def _decode_gsm_select(data):
    """Decode a 2G SIM SELECT response (TS 51.011 V4.15.0 §9.2.1 pp. 23-26,
    §9.3 p. 30).

    Byte 7 is the type of file: 01 MF, 02 DF, 04 EF.  MF/DF responses carry
    the unallocated directory memory in bytes 3-4, file characteristics in
    byte 14 (GSM specific data) and the number of child DFs in byte 15 —
    they have no EF structure or record length.  EF responses carry file
    size in bytes 3-4, structure in byte 14 and record length in byte 15.
    """
    result = {'form': 'gsm'}
    if not data or len(data) < 14:
        return result
    type_code = data[6]
    result['type_of_file'] = _GSM_FILE_TYPES.get(
        type_code, f'0x{type_code:02X}')
    fid = data[4:6].hex().upper()
    result['file_id'] = fid
    if fid.lower() in KNOWN_FIDS:
        result['file_id_name'] = KNOWN_FIDS[fid.lower()]
    if type_code in (0x01, 0x02):  # MF / DF
        result['free_directory_memory'] = int.from_bytes(data[2:4], 'big')
        result['file_characteristics'] = f'0x{data[13]:02X}'
        if len(data) >= 15:
            result['number_of_child_dfs'] = data[14]
        return result
    if type_code != 0x04:  # 00 RFU / unknown — keep only the header facts
        return result
    size = int.from_bytes(data[2:4], 'big')
    result['file_size'] = size
    structure = _GSM_STRUCTURES.get(data[13])
    if structure:
        result['structure'] = structure
    if structure in ('linear fixed', 'cyclic') and len(data) >= 15:
        record_len = data[14]
        if record_len > 0:
            result['record_length'] = record_len
            if size % record_len == 0:
                result['num_records'] = size // record_len
    return result


def _decode_auth_3g(data):
    """Decode a 3G AUTHENTICATE response (tag DB success / DC sync-fail)."""
    tag = data[0]
    if tag == 0xDC:  # synchronisation failure → length byte + AUTS
        if len(data) >= 2:
            auts_len = data[1]
            auts = data[2:2 + auts_len]
        else:
            auts = data[1:]
        result = {'type': '3G/EPS/5G', 'status': 'sync fail', 'auts': auts.hex().upper()}
        # AUTS = SQN_MS⊕AK (6) || MAC-S (8)  (TS 33.102)
        if len(auts) >= 14:
            result['sqn_ak'] = auts[0:6].hex().upper()
            result['mac_s'] = auts[6:14].hex().upper()
        return result
    # tag 0xDB: success → length-prefixed RES, CK, IK, (KC)
    result = {'type': '3G/EPS/5G', 'status': 'success'}
    i = 1
    for name in ('res', 'ck', 'ik', 'kc'):
        if i >= len(data):
            break
        ln = data[i]
        i += 1
        result[name] = data[i:i + ln].hex().upper()
        i += ln
    return result


def _decode_auth(data):
    """Decode an AUTHENTICATE response (GSM SRES+Kc, or 3G tag DB/DC)."""
    if not data:
        return {}
    if data[0] in (0xDB, 0xDC):
        return _decode_auth_3g(data)
    # GSM: SRES (4 bytes) + Kc (8 bytes)
    if len(data) >= 12:
        return {
            'type': 'GSM',
            'sres': data[:4].hex().upper(),
            'kc': data[4:12].hex().upper(),
        }
    return {'type': 'GSM', 'raw': data.hex().upper()}


def _decode_response_for(ins, data):
    """Decode response data using the command identified by INS."""
    if ins == 0xA4:  # SELECT → FCP/FCI template, or 2G SIM file information
        # A 2G response starts 00 00 (RFU) + type-of-file byte 7; check it
        # before _decode_fcp, whose bare-DO path can otherwise match
        # coincidental tag bytes inside the fixed layout.
        if _looks_like_gsm_select(data):
            return _decode_gsm_select(data)
        return _decode_fcp(data)
    if ins in (0x88, 0x89):  # AUTHENTICATE → SRES/Kc or RES/CK/IK
        return _decode_auth(data)
    return None


# ──────────────────── Command-body decoders ────────────────────

def _decode_auth_cmd(data, p2):
    """Decode an AUTHENTICATE command body (RAND / RAND+AUTN)."""
    ctx = p2 & 0x07
    result = {}
    if p2 & 0x80:
        result['specific_key'] = True
    if ctx in (0, 1) and data:
        i = 0
        if i < len(data):
            rlen = data[i]
            i += 1
            result['rand'] = data[i:i + rlen].hex().upper()
            i += rlen
        if ctx == 1 and i < len(data):  # 3G/EPS/5G → AUTN
            alen = data[i]
            i += 1
            autn = data[i:i + alen]
            result['autn'] = autn.hex().upper()
            # AUTN = SQN⊕AK (6) || AMF (2) || MAC-A (8)  (TS 33.102)
            if len(autn) >= 16:
                result['sqn_ak'] = autn[0:6].hex().upper()
                result['amf'] = autn[6:8].hex().upper()
                result['mac'] = autn[8:16].hex().upper()
    return result


# TS 102 223 §8.25 — Event list values
EVENT_TYPES = {
    0x00: 'MT call', 0x01: 'Call connected', 0x02: 'Call disconnected',
    0x03: 'Location status', 0x04: 'User activity', 0x05: 'Idle screen available',
    0x06: 'Card reader status', 0x07: 'Language selection',
    0x08: 'Browser termination', 0x09: 'Data available',
    0x0A: 'Channel status', 0x0B: 'Access Technology Change (single)',
    0x0C: 'Display parameters changed', 0x0D: 'Local connection',
    0x0E: 'Network Search Mode Change', 0x0F: 'Browsing status',
    0x10: 'Frames Information Change', 0x11: '(I-)WLAN Access Status',
    0x12: 'Network Rejection', 0x13: 'HCI connectivity event',
    0x14: 'Access Technology Change (multiple)', 0x15: 'CSG cell selection',
    0x16: 'Contactless state request', 0x17: 'IMS Registration',
    0x18: 'IMS Incoming data', 0x19: 'Profile Container',
    0x1A: 'Void', 0x1B: 'Secured Profile Container',
    0x1C: 'Poll Interval Negotiation', 0x1D: 'Data Connection Status Change',
    0x1E: 'CAG cell selection', 0x1F: 'Slices Status Change',
    # TS 102 223 §8.25: '20'-'22' reserved for 3GPP (future usage)
}

LOCATION_STATUS = {
    0x00: 'Normal service',
    0x01: 'Limited service',
    0x02: 'No service',
}


# TS 102 223 V18.3.0 §8.97 p. 200 — Poll Interval Negotiation result.
POLL_NEGOTIATION_RESULTS = {
    0x00: 'accepted',
    0x01: 'rejected',
    0x02: 'modified',
}


# TS 102 223 §8.7 device identity coding (summary per UICC_SPECS.md §6.2)
_DEVICE_ID_RANGES = [
    (0x10, 0x17, lambda v: f'Card reader {v - 0x10}'),
    # TS 102 223 V18.3.0 §8.7 p. 156: values 21-27 mean channel 1-7.
    (0x21, 0x27, lambda v: f'Channel {v - 0x20}'),
    (0x31, 0x3F, lambda v: f'eCAT client {v - 0x30}'),
]
_DEVICE_IDS = {
    0x01: 'Keypad', 0x02: 'Display', 0x03: 'Earpiece',
    0x81: 'UICC', 0x82: 'Terminal', 0x83: 'Network',
}


def _device_id_name(value):
    """Decode one Device Identity byte (TS 102 223 §8.7)."""
    if value in _DEVICE_IDS:
        return _DEVICE_IDS[value]
    for lo, hi, fmt in _DEVICE_ID_RANGES:
        if lo <= value <= hi:
            return fmt(value)
    return f'0x{value:02X}'


def _decode_device_ids(value):
    """Decode a Device Identities TLV value into {src, dst} names."""
    if len(value) < 2:
        return None
    return {'src': _device_id_name(value[0]), 'dst': _device_id_name(value[1])}


def _decode_timer_value(b):
    """Decode a 3-byte Timer Value (TS 102 223 §8.38): TP-SCTS-style
    semi-octets (first digit in the low nibble) for hour/minute/second."""
    if len(b) != 3:
        return None
    def so(x):
        # TS 23.040 semi-octet representation: digit 1 in bits 1-4
        return '%d%d' % (x & 0x0F, (x >> 4) & 0x0F)
    return f'{so(b[0])}:{so(b[1])}:{so(b[2])}'


def _decode_bcd_address(data):
    """Decode a [TON/NPI + BCD digits] address into a string."""
    if not data:
        return ''
    ton = (data[0] >> 4) & 0x07  # bits 6-4 (bit 7 is the extension bit)
    digits = []
    for b in data[1:]:
        lo, hi = b & 0x0F, (b >> 4) & 0x0F
        if lo <= 9:
            digits.append(str(lo))
        elif lo == 0x0F:
            break
        if hi <= 9:
            digits.append(str(hi))
        elif hi == 0x0F:
            break
    num = ''.join(digits)
    if ton == 1:  # international
        num = '+' + num
    return num


# TS 23.038 — GSM 7-bit default alphabet
GSM7_ALPHABET = (
    '@\u00a3$\u00a5\u00e8\u00e9\u00f9\u00ec\u00f2\u00c7\n\u00d8\u00f8\r\u00c5\u00e5'
    '\u0394_\u03a6\u0393\u039b\u03a9\u03a0\u03a8\u03a3\u0398\u039e\u001b\u00c6\u00e6\u00df\u00c9'
    ' !"#\u00a4%&\'()*+,-./'
    '0123456789:;<=>?'
    '\u00a1ABCDEFGHIJKLMNO'
    'PQRSTUVWXYZ\u00c4\u00d6\u00d1\u00dc\u00a7'
    '\u00bfabcdefghijklmno'
    'pqrstuvwxyz\u00e4\u00f6\u00f1\u00fc\u00e0'
)

GSM7_EXTENSION = {
    0x0A: '\n', 0x14: '^', 0x28: '{', 0x29: '}', 0x2F: '\\',
    0x3C: '[', 0x3D: '~', 0x3E: ']', 0x40: '|', 0x65: '\u20ac',
}


def _decode_gsm7(data, num_chars, skip_bits=0):
    """Unpack GSM 7-bit packed septets and decode to text.

    *skip_bits* skips fill bits before the data septets.  TS 23.040 V19.0.0
    §9.2.3.24 Figure 9.2.3.24(a) p. 73 + p. 75: "If 7 bit data is used and
    the TP-UD-Header does not finish on a septet boundary then fill bits are
    inserted after the last Information Element Data octet up to the next
    septet boundary..."; §9.2.3.16 p. 69: TP-UDL counts the header septets
    including padding plus the data septets.  Non-UDHI callers keep the
    default 0.
    """
    septets = []
    bitbuf = 0
    bitcount = 0
    skip = skip_bits
    for byte in data:
        bitbuf |= byte << bitcount
        bitcount += 8
        if skip:
            if bitcount <= skip:
                skip -= bitcount
                bitbuf = 0
                bitcount = 0
                continue
            bitbuf >>= skip
            bitcount -= skip
            skip = 0
        while bitcount >= 7:
            septets.append(bitbuf & 0x7F)
            bitbuf >>= 7
            bitcount -= 7
    if num_chars is not None:
        septets = septets[:num_chars]
    text = []
    i = 0
    while i < len(septets):
        s = septets[i]
        if s == 0x1B and i + 1 < len(septets):
            text.append(GSM7_EXTENSION.get(septets[i + 1], ' '))
            i += 2
        else:
            text.append(GSM7_ALPHABET[s] if s < len(GSM7_ALPHABET) else '?')
            i += 1
    # A trailing <CR> is real data here: the padding-CR removal rule is
    # TS 23.038 V18.0.0 §6.1.2.3.1 (USSD), not §6.1.2.1.1 (SMS packing).
    return ''.join(text)


def _decode_dcs(dcs):
    """Decode TP-DCS into (encoding, message_class).

    Alphabet is selected by DCS bits 3-2: 0=GSM 7-bit, 1=8-bit data, 2=UCS2.
    """
    group = dcs & 0xC0
    if group in (0x00, 0xC0):
        alpha = (dcs >> 2) & 0x03
        encoding = {0: 'GSM 7-bit', 1: '8-bit data', 2: 'UCS2'}.get(alpha, 'reserved')
    else:
        encoding = '8-bit data'
    return encoding, (dcs & 0x03)


def _decode_dcs_full(dcs):
    """Decode TP-DCS into a rich dict (TS 23.038 §4).

    Returns encoding/msg_class (same as _decode_dcs) plus the coding
    group name and group-specific flags: compression, message class
    presence, and Message Waiting Indication details.
    """
    encoding, msg_class = _decode_dcs(dcs)
    result = {'hex': f'{dcs:02x}', 'encoding': encoding, 'msg_class': msg_class}
    group = dcs >> 4
    if group in (0x0, 0x1):
        result['group'] = ('General Data Coding indication'
                           if group == 0 else 'Message Marked for Automatic Deletion')
        result['compressed'] = bool(dcs & 0x20)
        result['has_class'] = bool(dcs & 0x10)
    elif group in (0xC, 0xD, 0xE):
        result['group'] = 'Message Waiting Indication'
        result['action'] = 'discard' if group == 0xC else 'store'
        result['sense'] = 'active' if (dcs & 0x08) else 'inactive'
        result['indication'] = {0: 'voicemail', 1: 'fax', 2: 'email', 3: 'other'}.get(dcs & 0x03)
    elif group == 0xF:
        result['group'] = 'Data coding / message class'
    else:  # 0x8..0xB reserved
        result['group'] = 'reserved'
    return result


# TS 23.040 §9.2.3.9 — TP-Protocol-Identifier values (SMS-DELIVER / SMS-SUBMIT)
PID_NAMES = {
    0x00: 'SME-to-SME (implicit)',
    0x20: 'Telematic: implicit',
    0x21: 'Telematic: telex',
    0x22: 'Telematic: group 3 telefax',
    0x23: 'Telematic: group 4 telefax',
    0x24: 'Telematic: voice telephone',
    0x25: 'Telematic: ERMES',
    0x26: 'Telematic: national paging',
    0x27: 'Telematic: videotex',
    0x28: 'Telematic: teletex (unspecified)',
    0x2A: 'Telematic: teletex (CSPDN)',
    0x2D: 'Telematic: teletex (ISDN)',
    0x30: 'Message handling facility',
    0x31: 'X.400-based MHS',
    0x32: 'Internet Electronic Mail',
    0x3F: 'GSM/UMTS mobile station',
    0x40: 'Short Message Type 0',
    0x41: 'Replace Short Message Type 1',
    0x42: 'Replace Short Message Type 2',
    0x43: 'Replace Short Message Type 3',
    0x44: 'Replace Short Message Type 4',
    0x45: 'Replace Short Message Type 5',
    0x46: 'Replace Short Message Type 6',
    0x47: 'Replace Short Message Type 7',
    0x48: 'Device Triggering Short Message',
    0x5F: 'Return Call Message',
    0x7C: 'ANSI-136 R-DATA',
    0x7D: 'ME Data download',
    0x7E: 'ME De-personalization Short Message',
    0x7F: '(U)SIM Data download',
}


def _decode_pid(pid):
    return PID_NAMES.get(pid)


# TS 23.040 §9.2.3.24 — User Data Header Information Element Identifiers
IEI_NAMES = {
    0x00: 'Concatenated short messages, 8-bit reference number',
    0x01: 'Special SMS Message Indication',
    0x04: 'Application port addressing scheme, 8 bit address',
    0x05: 'Application port addressing scheme, 16 bit address',
    0x06: 'SMSC Control Parameters',
    0x07: 'UDH Source Indicator',
    0x08: 'Concatenated short message, 16-bit reference number',
    0x09: 'Wireless Control Message Protocol',
    0x0A: 'Text Formatting',
    0x0B: 'Predefined Sound',
    0x0C: 'User Defined Sound',
    0x0D: 'Predefined Animation',
    0x0E: 'Large Animation',
    0x0F: 'Small Animation',
    0x10: 'Large Picture',
    0x11: 'Small Picture',
    0x12: 'Variable Picture',
    0x13: 'User prompt indicator',
    0x14: 'Extended Object',
    0x15: 'Reused Extended Object',
    0x16: 'Compression Control',
    0x17: 'Object Distribution Indicator',
    0x18: 'Standard WVG object',
    0x19: 'Character Size WVG object',
    0x1A: 'Extended Object Data Request Command',
    0x20: 'RFC 5322 E-Mail Header',
    0x21: 'Hyperlink format element',
    0x22: 'Reply Address Element',
    0x23: 'Enhanced Voice Mail Information',
    0x24: 'National Language Single Shift',
    0x25: 'National Language Locking Shift',
    0x26: 'Filler',
    0x70: 'Command Packet Identifier (CPI)',
    0x71: 'Response Packet Identifier (RPI)',
}

_SPECIAL_SMS_TYPES = {0: 'voice', 1: 'fax', 2: 'email', 3: 'other'}


def _decode_udh(udh):
    """Parse a TP-User-Data-Header byte string into a list of IEI dicts.

    Each element is ``{'iei', 'name', 'length', 'hex'}`` plus an IE-specific
    ``'data'`` dict for the common cases (concatenation, application port,
    special SMS indication).
    """
    elements = []
    i = 0
    while i + 2 <= len(udh):
        iei = udh[i]
        length = udh[i + 1]
        data = udh[i + 2:i + 2 + length]
        if len(data) < length:
            break  # truncated UDH
        i += 2 + length
        el = {'iei': f'0x{iei:02X}', 'name': IEI_NAMES.get(iei),
              'length': length, 'hex': data.hex().upper()}
        if iei == 0x00 and length >= 3:  # concatenated, 8-bit reference
            el['data'] = {'reference': data[0], 'max': data[1], 'seq': data[2]}
        elif iei == 0x08 and length >= 4:  # concatenated, 16-bit reference
            el['data'] = {'reference': int.from_bytes(data[:2], 'big'),
                          'max': data[2], 'seq': data[3]}
        elif iei == 0x01 and length >= 2:  # special SMS message indication
            el['data'] = {'store': bool(data[0] & 0x80),
                          'indication': _SPECIAL_SMS_TYPES.get(data[0] & 0x03),
                          'count': data[1]}
        elif iei == 0x04 and length >= 2:  # application port, 8-bit
            el['data'] = {'dest_port': data[0], 'orig_port': data[1]}
        elif iei == 0x05 and length >= 4:  # application port, 16-bit
            el['data'] = {'dest_port': int.from_bytes(data[:2], 'big'),
                          'orig_port': int.from_bytes(data[2:4], 'big')}
        elif iei == 0x06 and length >= 1:  # SMSC control parameters
            # TS 23.040 V19.0.0 §9.2.3.24.5 pp. 80-81 (1 octet).
            b = data[0]
            el['data'] = {
                'raw': data.hex().upper(),
                'selective_status_report': bool(b & 0x01),
                'permanent_error_no_more_retries': bool(b & 0x02),
                'temporary_error_no_more_retries': bool(b & 0x04),
                'temporary_error_sc_still_retrying': bool(b & 0x08),
                'cancel_srr_for_concatenated': bool(b & 0x40),
                'include_original_udh_in_status_report': bool(b & 0x80),
            }
        elif iei == 0x07 and length >= 1:  # UDH source indicator
            # TS 23.040 V19.0.0 §9.2.3.24.6 p. 81 (1 octet).
            v = data[0]
            el['data'] = {
                'raw': data.hex().upper(),
                'indicator': v,
                'source': {0x01: 'original sender',
                           0x02: 'original receiver',
                           0x03: 'SMSC'}.get(v, f'reserved (0x{v:02X})'),
            }
        elements.append(el)
    return elements


def _extract_concat(udh):
    """Return concatenation metadata from a decoded UDH list, or None.

    TS 23.040 V19.0.0 §9.2.3.24.1 p. 77 (8-bit reference, IEI 0x00) and
    §9.2.3.24.8 p. 82 (16-bit reference, IEI 0x08): max = 0 means "receiving
    entity shall ignore the whole Information Element"; seq = 0 or seq > max
    likewise ignores the whole IE.  An invalid IE is skipped while later
    concatenation IEs are still considered.
    """
    for el in udh or []:
        d = el.get('data')
        if not isinstance(d, dict):
            continue
        if 'reference' not in d or 'max' not in d or 'seq' not in d:
            continue
        try:
            iei = int(str(el.get('iei', '')).lower().replace('0x', ''), 16)
        except ValueError:
            continue
        ref, mx, seq = d['reference'], d['max'], d['seq']
        if not (isinstance(ref, int) and isinstance(mx, int)
                and isinstance(seq, int)):
            continue
        if not (1 <= mx <= 255 and 1 <= seq <= mx):
            continue
        length = el.get('length')
        if iei == 0x00 and isinstance(length, int) and length >= 3:
            if not (0 <= ref <= 255):
                continue
            return {'reference': ref, 'max': mx, 'seq': seq, 'kind': '8-bit'}
        if iei == 0x08 and isinstance(length, int) and length >= 4:
            if not (0 <= ref <= 65535):
                continue
            return {'reference': ref, 'max': mx, 'seq': seq, 'kind': '16-bit'}
    return None


def _decode_vp_relative(v):
    """Decode a 1-octet TP-Validity-Period (relative format, TS 23.040 §9.2.3.12.1)."""
    if 0 <= v <= 143:
        return f'{(v + 1) * 5} min'
    if 144 <= v <= 167:
        hours = 12 + (v - 143) // 2
        mins = ((v - 143) % 2) * 30
        return f'{hours}h{mins:02d}m'
    if 168 <= v <= 196:
        return f'{v - 166} d'
    if 197 <= v <= 255:
        return f'{v - 192} wk'
    return None


def _decode_vp_enhanced(vp):
    """Decode a 7-octet enhanced TP-Validity-Period (TS 23.040 §9.2.3.12.3).

    TS 23.040 V19.0.0 §9.2.3.12.3 pp. 67-68: octet 1 is the functionality
    indicator - bit7 extension, bit6 single-shot SM, bits5-3 reserved,
    bits2-0 format: 000 no validity period, 001 relative format (following
    octet as §9.2.3.12.1), 010 relative integer seconds (zero reserved),
    011 relative semi-octet Hours/Minutes/Seconds, 100-111 reserved.
    Extension/reserved/malformed fields stay raw hex.
    """
    raw = vp.hex().upper()
    if len(vp) < 7:
        return raw
    b = vp[0]
    if b & 0x80:  # extended functionality indicator - keep raw (guarded)
        return raw
    if b & 0x38:  # reserved bits must be set to zero
        return raw
    fmt = b & 0x07
    single = bool(b & 0x40)
    if fmt == 0:
        text = 'enhanced: no validity period'
    elif fmt == 1:
        rel = _decode_vp_relative(vp[1])
        if not rel:
            return raw
        text = f'enhanced: relative {rel}'
    elif fmt == 2:
        secs = vp[1]
        if secs == 0:  # undefined and reserved for future use
            return raw
        text = f'enhanced: relative {secs} s'
    elif fmt == 3:
        if any((x >> 4) > 9 or (x & 0x0F) > 9 for x in vp[1:4]):
            return raw
        hh = (vp[1] & 0x0F) * 10 + (vp[1] >> 4)
        mi = (vp[2] & 0x0F) * 10 + (vp[2] >> 4)
        ss = (vp[3] & 0x0F) * 10 + (vp[3] >> 4)
        if hh > 23 or mi > 59 or ss > 59:
            return raw
        text = f'enhanced: relative {_decode_timer_value(vp[1:4])}'
    else:
        return raw
    if single:
        text += ', single shot'
    return text


def _decode_8bit_text(data):
    """Best-effort printable text for 8-bit TP-UD data.

    If every byte is ASCII (<= 0x7F) or every byte has the high bit set
    (>= 0x80, latin-1), decode to a printable string with non-printable
    characters replaced by '·'.  Mixed ranges are treated as binary and
    return None.
    """
    if not data:
        return None
    if all(b <= 0x7F for b in data):
        return ''.join(chr(b) if 0x20 <= b < 0x7F else '\u00b7' for b in data)
    if all(b >= 0x80 for b in data):
        return ''.join(chr(b) if b >= 0xA0 else '\u00b7' for b in data)
    return None


def _decode_gsm7_octets(data):
    """Decode 8-bit-per-octet GSM 7-bit default alphabet text (TS 102 221)."""
    out = []
    i = 0
    while i < len(data):
        b = data[i]
        if b == 0x1B and i + 1 < len(data):
            out.append(GSM7_EXTENSION.get(data[i + 1], ' '))
            i += 2
        else:
            out.append(GSM7_ALPHABET[b] if b < len(GSM7_ALPHABET) else '?')
            i += 1
    return ''.join(out)


def _decode_annex_a(raw):
    """Decode a TS 102 221 Annex A / TS 24.008 text string (GsmOrUcs2).

    Magic prefix 0x80/0x81/0x82 → UCS-2 variants (Annex A); 0x90 → UCS-2;
    0x83-0x87 → GSM 7-bit packed; 0x88-0x8F → UCS-2 with the high bit of
    the first octet cleared; otherwise GSM 7-bit default alphabet, packed
    when any octet has the high bit set, else one octet per character.
    """
    if not raw:
        return ''
    if raw == b'\xff' * len(raw):
        return ''
    if raw[0] == 0x80:
        return raw[1:].decode('utf_16_be', 'replace')
    if raw[0] == 0x90:
        data = raw[1:]
        null = data.find(b'\x00\x00')
        if null != -1:
            data = data[:null]
        return data.decode('utf-16-be', 'replace')
    if raw[0] == 0x81 and len(raw) >= 3:
        num_chars = raw[1]
        base_ptr = raw[2] << 7
        out = []
        for ch in raw[3:3 + num_chars]:
            if ch & 0x80:
                out.append(chr((ch & 0x7F) + base_ptr))
            else:
                out.append(GSM7_ALPHABET[ch] if ch < len(GSM7_ALPHABET) else '?')
        return ''.join(out)
    if raw[0] == 0x82 and len(raw) >= 4:
        num_chars = raw[1]
        base_ptr = (raw[2] << 8) | raw[3]
        out = []
        for ch in raw[4:4 + num_chars]:
            if ch & 0x80:
                out.append(chr((ch & 0x7F) + base_ptr))
            else:
                out.append(GSM7_ALPHABET[ch] if ch < len(GSM7_ALPHABET) else '?')
        return ''.join(out)
    if 0x83 <= raw[0] <= 0x87:
        data = raw[1:].rstrip(b'\xff')
        return _decode_gsm7(data, None) if data else ''
    if raw[0] & 0x80:
        ucs2 = bytearray(raw)
        ucs2[0] &= 0x7F
        while len(ucs2) >= 2 and ucs2[-1] == 0xFF and ucs2[-2] == 0xFF:
            ucs2 = ucs2[:-2]
        null = ucs2.find(b'\x00\x00')
        if null != -1:
            ucs2 = ucs2[:null]
        return bytes(ucs2).decode('utf-16-be', 'replace')
    data = raw.rstrip(b'\xff')
    if all(b < 0x80 for b in data):
        return _decode_gsm7_octets(data)
    return _decode_gsm7(data, None)


def _decode_dcs_text(raw):
    """Decode a Text String (TS 102 223 §8.15): DCS byte + text."""
    if not raw or len(raw) < 2:
        return raw.hex() if raw else ''
    dcs = raw[0]
    data = raw[1:]
    if (dcs & 0x0C) == 0x08:
        return data.decode('utf_16_be', 'replace')
    if (dcs & 0x0C) == 0x04:
        return data.decode('latin-1', 'replace')
    return _decode_gsm7_octets(data)


# TS 23.040 V19.0.0 §9.2.3.15 pp. 68-69 — TP-ST values in SMS-STATUS-REPORT.
_STATUS_REPORT_NAMES = {
    0: 'received by SME',
    1: 'forwarded by SC to SME, unable to confirm delivery',
    2: 'replaced by SC',
    32: 'Congestion',
    33: 'SME busy',
    34: 'No response from SME',
    35: 'Service rejected',
    36: 'Quality of service not available',
    37: 'Error in SME',
    64: 'Remote procedure error',
    65: 'Incompatible destination',
    66: 'Connection rejected by SME',
    67: 'Not obtainable',
    68: 'Quality of service not available',
    69: 'No interworking available',
    70: 'SM Validity Period Expired',
    71: 'SM Deleted by originating SME',
    72: 'SM Deleted by SC Administration',
    73: 'SM does not exist',
    96: 'Congestion',
    97: 'SME busy',
    98: 'No response from SME',
    99: 'Service rejected',
    100: 'Quality of service not available',
    101: 'Error in SME',
}


def _decode_status_report_status(code):
    """Name for an SMS-STATUS-REPORT TP-ST octet (TS 23.040 §9.2.3.15)."""
    name = _STATUS_REPORT_NAMES.get(code)
    if name:
        return name
    if code >= 128:
        return 'reserved'
    if 3 <= code <= 15 or 38 <= code <= 47 or 74 <= code <= 79 \
            or 102 <= code <= 111:
        return 'reserved'
    if 16 <= code <= 31 or 48 <= code <= 63 or 80 <= code <= 95 \
            or 112 <= code <= 127:
        return 'SC-specific'
    return 'reserved'


# TS 23.040 V19.0.0 §9.2.3.19 p. 70 — TP-CT values in SMS-COMMAND.
_COMMAND_TYPE_NAMES = {
    0: 'Enquiry relating to previously submitted short message',
    1: 'Cancel Status Report Request',
    2: 'Delete previously submitted Short Message',
    3: 'Enable Status Report Request',
}


def _decode_command_type(ct):
    """Name for an SMS-COMMAND TP-CT octet (TS 23.040 §9.2.3.19 p. 70)."""
    if ct in _COMMAND_TYPE_NAMES:
        return _COMMAND_TYPE_NAMES[ct]
    if 4 <= ct <= 31:
        return 'reserved'
    if 0x20 <= ct <= 0xDF:
        return 'unknown'
    if 0xE0 <= ct <= 0xFF:
        return 'SC-specific'
    return 'unknown'


def _decode_sm_tpdu(data, direction=None):
    """Decode a GSM 03.40 (TS 23.040) SM TPDU.

    *direction* is 'mt' (SC to MS) or 'mo' (MS to SC), case-insensitive.
    TS 23.040 V19.0.0 §9.2.3.1 pp. 62-63: TP-MTI is direction-dependent -
    '10' is SMS-STATUS-REPORT (SC to MS) or SMS-COMMAND (MS to SC), and
    '11' is Reserved (an MS receiving it processes the message as if it
    were an SMS-DELIVER but stores it exactly as received).  With no
    direction (None), MTI 2 keeps the historical SMS-STATUS-REPORT reading.
    """
    if not data:
        return {}
    dir_norm = None
    if isinstance(direction, str):
        d = direction.strip().lower()
        if d in ('mt', 'mo'):
            dir_norm = d
    mti = data[0] & 0x03
    if mti == 0:
        mti_name = 'SMS-DELIVER'
    elif mti == 1:
        mti_name = 'SMS-SUBMIT'
    elif mti == 2:
        mti_name = 'SMS-COMMAND' if dir_norm == 'mo' else 'SMS-STATUS-REPORT'
    else:
        mti_name = 'Reserved'
    udhi = bool(data[0] & 0x40)
    result = {'mti': mti_name, 'udhi': udhi}

    if mti in (0, 3):  # SMS-DELIVER; MTI 3 Reserved uses the same layout
        i = 1
        if i < len(data):
            oa_len = data[i]
            i += 1
            oa_bytes = 1 + (oa_len + 1) // 2  # TON/NPI + BCD digits
            result['oa'] = _decode_bcd_address(data[i:i + oa_bytes])
            i += oa_bytes
        if i + 1 < len(data):
            result['pid'] = data[i]
            result['dcs'] = data[i + 1]
            i += 2
            pid_name = _decode_pid(result['pid'])
            if pid_name:
                result['pid_name'] = pid_name
            result['dcs_info'] = _decode_dcs_full(result['dcs'])
            result['encoding'] = result['dcs_info']['encoding']
            result['msg_class'] = result['dcs_info']['msg_class']
        scts = _decode_datetime(data[i:i + 7])  # TP-SCTS (service centre time stamp)
        if scts:
            result['scts'] = scts
        i += 7
        if i < len(data):
            udl = data[i]
            i += 1
            result = _decode_ud(data[i:], udl, result.get('dcs', 0), udhi, result)
    elif mti == 1:  # SMS-SUBMIT
        vpf = (data[0] >> 3) & 0x03
        i = 1
        if i < len(data):
            result['mr'] = data[i]  # TP-MR
            i += 1
        if i < len(data):
            da_len = data[i]
            i += 1
            da_bytes = 1 + (da_len + 1) // 2
            result['da'] = _decode_bcd_address(data[i:i + da_bytes])
            i += da_bytes
        if i + 1 < len(data):
            result['pid'] = data[i]
            result['dcs'] = data[i + 1]
            i += 2
            pid_name = _decode_pid(result['pid'])
            if pid_name:
                result['pid_name'] = pid_name
            result['dcs_info'] = _decode_dcs_full(result['dcs'])
            result['encoding'] = result['dcs_info']['encoding']
            result['msg_class'] = result['dcs_info']['msg_class']
        # TS 23.040 V19.0.0 §9.2.3.3 p. 63 (bits 4-3 of the first octet):
        # 00 absent, 01 enhanced, 10 relative, 11 absolute.
        if vpf == 2:  # relative: 1-octet validity period
            if i < len(data):
                vp = _decode_vp_relative(data[i])
                if vp:
                    result['vp'] = vp
            i += 1
        elif vpf == 3:  # absolute: 7-octet validity period (semi-octet time)
            vp = _decode_datetime(data[i:i + 7])
            result['vp'] = vp if vp else data[i:i + 7].hex().upper()
            i += 7
        elif vpf == 1:  # enhanced: 7-octet validity period (§9.2.3.12.3)
            result['vp'] = _decode_vp_enhanced(data[i:i + 7])
            i += 7
        if i < len(data):
            udl = data[i]
            i += 1
            result = _decode_ud(data[i:], udl, result.get('dcs', 0), udhi, result)
    elif mti == 2 and dir_norm != 'mo':  # SMS-STATUS-REPORT (SC to MS)
        try:
            b0 = data[0]
            result['mm'] = bool(b0 & 0x04)   # bit2 TP-MMS
            result['lp'] = bool(b0 & 0x08)   # bit3 TP-LP
            result['srq'] = bool(b0 & 0x20)  # bit5 TP-SRQ
            i = 1
            if i < len(data):
                result['mr'] = data[i]
                i += 1
            if i < len(data):
                ra_len = data[i]
                i += 1
                ra_bytes = 1 + (ra_len + 1) // 2
                result['ra'] = _decode_bcd_address(data[i:i + ra_bytes])
                i += ra_bytes
            if i + 7 <= len(data):
                scts = _decode_datetime(data[i:i + 7])
                if scts:
                    result['scts'] = scts
            i += 7
            if i + 7 <= len(data):
                dt = _decode_datetime(data[i:i + 7])
                if dt:
                    result['dt'] = dt
            i += 7
            if i < len(data):
                st = data[i]
                i += 1
                result['status_code'] = st
                result['status_name'] = _decode_status_report_status(st)
            if i < len(data):
                # Optional TP-PI + TP-PID/TP-DCS/TP-UDL/TP-UD
                # (TS 23.040 §9.2.3.27 p. 109).
                pi = data[i]
                i += 1
                pi_bytes = [pi]
                pid_present = bool(pi & 0x01)
                dcs_present = bool(pi & 0x02)
                udl_present = bool(pi & 0x04)
                ext = pi & 0x80
                while ext and i < len(data):
                    more = data[i]
                    i += 1
                    pi_bytes.append(more)
                    pid_present = pid_present or bool(more & 0x01)
                    dcs_present = dcs_present or bool(more & 0x02)
                    udl_present = udl_present or bool(more & 0x04)
                    ext = more & 0x80
                result['pi'] = ' '.join(f'{p:02X}' for p in pi_bytes)
                dcs_val = None
                if pid_present and i < len(data):
                    result['pid'] = data[i]
                    i += 1
                    pid_name = _decode_pid(result['pid'])
                    if pid_name:
                        result['pid_name'] = pid_name
                if dcs_present and i < len(data):
                    dcs_val = data[i]
                    i += 1
                if udl_present and i < len(data):
                    if dcs_val is None:
                        dcs_val = 0x00  # DCS defaults to 7-bit default alphabet
                    result['dcs'] = dcs_val
                    result['dcs_info'] = _decode_dcs_full(dcs_val)
                    result['encoding'] = result['dcs_info']['encoding']
                    result['msg_class'] = result['dcs_info']['msg_class']
                    udl = data[i]
                    i += 1
                    result = _decode_ud(data[i:], udl, dcs_val, udhi, result)
                elif dcs_val is not None:
                    result['dcs'] = dcs_val
                    result['dcs_info'] = _decode_dcs_full(dcs_val)
                    result['encoding'] = result['dcs_info']['encoding']
                    result['msg_class'] = result['dcs_info']['msg_class']
        except Exception:
            pass
    elif mti == 2:  # SMS-COMMAND (MS to SC, TS 23.040 §9.2.2.4 pp. 61-62)
        try:
            result['srr'] = bool(data[0] & 0x20)  # bit5 TP-SRR
            i = 1
            if i < len(data):
                result['mr'] = data[i]
                i += 1
            if i < len(data):
                result['pid'] = data[i]
                pid_name = _decode_pid(result['pid'])
                if pid_name:
                    result['pid_name'] = pid_name
                i += 1
            if i < len(data):
                ct = data[i]
                i += 1
                result['ct'] = ct
                result['ct_name'] = _decode_command_type(ct)
            if i < len(data):
                result['mn'] = data[i]
                i += 1
            if i < len(data):
                da_len = data[i]
                i += 1
                da_bytes = 1 + (da_len + 1) // 2
                result['da'] = _decode_bcd_address(data[i:i + da_bytes])
                i += da_bytes
            if i < len(data):
                cdl = data[i]
                i += 1
                result['cdl'] = cdl
                cd = data[i:i + cdl]
                result['cd'] = cd.hex().upper()
                if udhi and cd:
                    udhl = cd[0]
                    result['udhl'] = udhl
                    udh = _decode_udh(cd[1:1 + udhl])
                    result['udh'] = udh
                    concat = _extract_concat(udh)
                    if concat:
                        result['concat'] = concat
        except Exception:
            pass

    return result


# TS 102 225 §5.1.1 — SPI bit-field names
_OTA_COUNTER = {0: 'no counter', 1: 'counter (no replay/seq check)',
                2: 'counter must be higher', 3: 'counter must be one higher'}
_OTA_RC_CC_DS = {0: 'none', 1: 'RC', 2: 'CC', 3: 'DS'}
_OTA_POR = {0: 'no PoR', 1: 'PoR required', 2: 'PoR only on error'}

# TS 102 225 §5.1.2 / §5.1.3 — KIc / KID algorithms (low nibble)
_KIC_ALGO = {0: 'implicit', 1: 'DES', 2: 'AES-CBC', 5: '3DES-CBC (2 keys)', 9: '3DES-CBC (3 keys)'}
_KID_CC_ALGO = {0: 'implicit', 1: 'DES', 5: '3DES-CBC (2 keys)', 9: '3DES-CBC (3 keys)', 2: 'AES-CMAC'}
_KID_RC_ALGO = {0: 'implicit', 1: 'CRC16', 5: 'CRC32', 3: 'proprietary'}

# TS 102 225 §5.2 Table 5 + TS 31.115 §7 — Response status codes
RESPONSE_STATUS = {
    0x00: 'PoR OK',
    0x01: 'RC/CC/DS failed',
    0x02: 'CNTR low',
    0x03: 'CNTR high',
    0x04: 'CNTR blocked',
    0x05: 'Ciphering error',
    0x06: 'Unidentified security error',
    0x07: 'Insufficient memory',
    0x08: 'More time needed',
    0x09: 'TAR unknown',
    0x0A: 'Insufficient security level',
    0x0B: 'Actual response data to be sent using SMS-SUBMIT',
    0x0C: 'Actual response data to be sent using USSD',
}


def _udh_ieis(udh):
    """Extract the numeric IEI values from a raw UDH byte string."""
    ieis = set()
    i = 0
    while i + 2 <= len(udh):
        ieis.add(udh[i])
        i += 2 + udh[i + 1]
    return ieis


def _decode_secured_packet(body):
    """Decode a secured Command Packet (TS 102 225 §5.1 / TS 31.115 §4.2).

    *body* is the TP-UD remainder after the UDH (CPI IEI 0x70).  Returns a
    dict of the decoded header fields; ``{'raw': hex}`` when unparseable.

    When SPI indicates ciphering, the on-wire CNTR, PCNTR and RC/CC/DS are
    CIPHERTEXT (TS 102 225 Table 2, note 1 — the whole block from CNTR
    through the secured data is encrypted); ``'ciphered'`` is set so
    callers do not present those bytes as the real values.
    """
    if not body or len(body) < 16:
        return {'raw': body.hex().upper()} if body else {}
    cpl = int.from_bytes(body[:2], 'big')
    chl = body[2]
    spi = body[3:5]
    kic = body[5]
    kid = body[6]
    tar = body[7:10]
    cntr = body[10:15]
    pcntr = body[15]
    spi1, spi2 = spi[0], spi[1]
    ciphered = bool(spi1 & 0x04)
    rc_cc_ds_kind = spi1 & 0x03
    rc_cc_ds_len = max(0, chl - 13)  # 13 = SPI+KIc+KID+TAR+CNTR+PCNTR
    rc_cc_ds = body[16:16 + rc_cc_ds_len]
    data = body[16 + rc_cc_ds_len:]

    result = {
        'cpl': cpl,
        'chl': chl,
        'ciphered': ciphered,
        'spi': {
            'hex': spi.hex().upper(),
            'counter': _OTA_COUNTER.get((spi1 >> 4) & 0x03, 'reserved'),
            'ciphering': bool(spi1 & 0x04),
            'rc_cc_ds': _OTA_RC_CC_DS.get(rc_cc_ds_kind, 'reserved'),
            'por': _OTA_POR.get(spi2 & 0x03, 'reserved'),
            'por_rc_cc_ds': _OTA_RC_CC_DS.get((spi2 >> 2) & 0x03, 'reserved'),
            'por_ciphered': bool(spi2 & 0x10),
            'por_transport': 'SMS-DELIVER-REPORT' if not (spi2 & 0x20) else 'SMS-SUBMIT',
        },
        'kic': {'key': kic >> 4, 'algo': _KIC_ALGO.get(kic & 0x0F, 'reserved')},
        'tar': tar.hex().upper(),
        'cntr': cntr.hex().upper(),
        'pcntr': pcntr,
        'data': data.hex().upper(),
        # Contiguous ciphered on-wire octets (CNTR ‖ PCNTR ‖ RC/CC/DS ‖
        # secured data + padding) — the block a client-side decryptor
        # feeds to 3DES/AES-CBC with a zero IV (TS 102 225 Table 2 n.1).
        'cipher_block': body[10:].hex().upper(),
        'kic_raw': kic,
        'kid_raw': kid,
    }
    kic_algo = _KIC_ALGO.get(kic & 0x0F, 'reserved')
    if not (spi1 & 0x04):  # SPI says no ciphering → KIc unused
        kic_algo += ' (unused)'
    result['kic'] = {'key': kic >> 4, 'algo': kic_algo}
    if rc_cc_ds_kind == 2:  # CC
        kid_algo = _KID_CC_ALGO.get(kid & 0x0F, 'reserved')
    elif rc_cc_ds_kind == 1:  # RC
        kid_algo = _KID_RC_ALGO.get(kid & 0x0F, 'reserved')
    elif rc_cc_ds_kind == 3:  # DS — no simple nibble table
        kid_algo = 'DS'
    else:  # none — decode the nibble anyway (CC interpretation)
        kid_algo = _KID_CC_ALGO.get(kid & 0x0F, 'reserved')
    if rc_cc_ds_kind == 0:
        kid_algo += ' (unused)'
    result['kid'] = {'key': kid >> 4, 'algo': kid_algo}
    if rc_cc_ds:
        result['rc_cc_ds'] = rc_cc_ds.hex().upper()
    if not ciphered and data:
        # The secured data is plaintext only when SPI1.b3 = 0; when ciphered
        # it is ciphertext (TS 102 225 Table 2 note 1), so never attempt to
        # interpret it here.  Recognized payloads: GP RAM-over-HTTP admin
        # trigger (GP v2.2-B §4.7) and TS 102 226 PUSH commands.
        command_data = decode_scp80_command_data(data)
        if command_data is not None:
            result['command_data'] = command_data
    return result


def _decode_response_packet(body, ciphered=False):
    """Decode a Response Packet (TS 102 225 §5.2 / TS 31.115 §4.4).

    *body* is the TP-UD remainder after the UDH (RPI IEI 0x71).  Returns a
    dict of the decoded header fields; ``{'raw': hex}`` when unparseable.

    *ciphered* reflects the command's SPI2.b5 (PoR ciphering): when set,
    the on-wire CNTR, PCNTR and RC/CC/DS are ciphertext (Table 4, note 1)
    and ``'ciphered'`` is set in the result.  A standalone Response Packet
    (e.g. inside an SMS-SUBMIT) carries no SPI, so the state is unknowable
    there and defaults to False.
    """
    if not body or len(body) < 13:
        return {'raw': body.hex().upper()} if body else {}
    rpl = int.from_bytes(body[:2], 'big')
    rhl = body[2]
    tar = body[3:6]
    cntr = body[6:11]
    pcntr = body[11]
    status = body[12]
    rc_cc_ds_len = max(0, rhl - 10)  # 10 = TAR+CNTR+PCNTR+Status
    rc_cc_ds = body[13:13 + rc_cc_ds_len]
    data = body[13 + rc_cc_ds_len:]

    result = {
        'rpl': rpl,
        'rhl': rhl,
        'ciphered': bool(ciphered),
        'tar': tar.hex().upper(),
        'cntr': cntr.hex().upper(),
        'pcntr': pcntr,
        'status': {'code': f'{status:02X}', 'name': RESPONSE_STATUS.get(status)},
        'data': data.hex().upper(),
    }
    if rc_cc_ds:
        result['rc_cc_ds'] = rc_cc_ds.hex().upper()
    return result


def _decode_ud(ud, udl, dcs, udhi, result):
    encoding, msg_class = _decode_dcs(dcs)
    result['encoding'] = encoding
    result['msg_class'] = msg_class

    pid = result.get('pid')
    ud_data = ud[:udl]

    # Parse UDH first — the presence of a CPI/RPI IEI identifies a secured
    # command/response packet (TS 31.115) regardless of the PID.
    udh_ieis = set()
    body = ud_data
    if udhi and ud_data:
        udhl = ud_data[0]
        result['udhl'] = udhl
        result['udh'] = _decode_udh(ud_data[1:1 + udhl])
        udh_ieis = _udh_ieis(ud_data[1:1 + udhl])
        body = ud_data[1 + udhl:]
        # Raw post-UDH message-data bytes (used by concatenated-SMS reassembly).
        result['segment'] = body.hex().upper()
        concat = _extract_concat(result['udh'])
        if concat:
            result['concat'] = concat

    secured_cmd = pid == 0x7F or 0x70 in udh_ieis
    secured_resp = 0x71 in udh_ieis
    if 'concat' in result and (secured_cmd or secured_resp):
        # TS 31.115 V18.0.0 §4.3 pp. 9-10: a concatenated Command Packet is
        # split into component parts; the first carries the CPI/CPL/command
        # header and the continuation parts only the concatenation header.
        # Do not parse a fragment as a secured packet — keep its raw bytes
        # for reassembly (re-parsing continuation bytes produces bogus
        # CPL/CHL/TAR values).
        result['secured_hint'] = 'response' if secured_resp else 'command'
        result['payload'] = body.hex().upper()
        if pid == 0x7F:
            result['pid_name'] = 'SIM data download (secured packet)'
        return result

    if secured_cmd:  # secured Command Packet
        if pid == 0x7F:
            result['pid_name'] = 'SIM data download (secured packet)'
        secured = _decode_secured_packet(body)
        result['secured'] = secured
        if 'raw' in secured:
            result['payload'] = secured['raw']
        return result

    if secured_resp:  # secured Response Packet (PoR)
        rp = _decode_response_packet(body)
        result['response_packet'] = rp
        if 'raw' in rp:
            result['payload'] = rp['raw']
        return result

    if udhi and ud_data:
        if encoding == 'GSM 7-bit':
            fill_bits = (udhl + 1) * 8
            n = udl - ((fill_bits + 6) // 7)
            # TS 23.040 V19.0.0 §9.2.3.24 Figure 9.2.3.24(a) p. 73 + p. 75:
            # fill bits pad the header to the next septet boundary.
            skip = (7 - fill_bits % 7) % 7
            result['text'] = _decode_gsm7(body, n, skip_bits=skip)
            result['payload'] = body.hex().upper()
        elif encoding == 'UCS2':
            result['text'] = body[:udl].decode('utf-16-be', errors='replace')
        else:
            result['payload'] = body[:udl].hex().upper()
            text = _decode_8bit_text(body[:udl])
            if text is not None:
                result['text'] = text
    else:
        if encoding == 'GSM 7-bit':
            result['text'] = _decode_gsm7(ud_data, udl)
            result['payload'] = ud_data.hex().upper()
        elif encoding == 'UCS2':
            result['text'] = ud_data[:udl].decode('utf-16-be', errors='replace')
        else:
            result['payload'] = ud_data[:udl].hex().upper()
            text = _decode_8bit_text(ud_data[:udl])
            if text is not None:
                result['text'] = text

    return result


def _sms_tpdu_candidates(decoded):
    """Return SMS TPDU dicts carried in a decoded message."""
    if not isinstance(decoded, dict):
        return []
    out = []
    for key in ('cmd', 'file'):
        sub = decoded.get(key)
        if not isinstance(sub, dict):
            continue
        tpdu = sub.get('tpdu')
        if isinstance(tpdu, dict):
            out.append(tpdu)
        enc = sub.get('encapsulated')
        if isinstance(enc, dict) and isinstance(enc.get('tpdu'), dict):
            out.append(enc['tpdu'])
    if isinstance(decoded.get('tpdu'), dict):
        out.append(decoded['tpdu'])
    return out


def _sms_part_bytes(part):
    """Raw post-UDH segment bytes of one stored part (or None)."""
    h = part.get('segment')
    if h is None:
        h = part.get('payload')
    if not isinstance(h, str):
        return None
    try:
        return bytes.fromhex(h)
    except ValueError:
        return None


def update_sms_reassembly(decoded, state):
    """Feed a decoded message's SMS TPDUs into concatenated-SMS reassembly.

    *state* is a mutable pending-parts dict (per channel, cleared on a state
    reset).  Returns True when a completing part was annotated (so the caller
    recomputes the summary).

    Concatenation rules: TS 23.040 V19.0.0 §9.2.3.24.1 pp. 76-77 and
    §9.2.3.24.8 pp. 81-82 (concatenation IEs), §9.2.3.24 p. 72/74 (UDH is a
    per-segment header; reassembly combines the message data, not the UDH),
    TS 23.040 TP-UDL p. 69 (UDL counts septets/octets per DCS).
    TS 31.115 V18.0.0 §4.3 pp. 9-10: a concatenated Command Packet's first
    part carries the CPI/CPL/command header and continuation parts only the
    concatenation header; ciphering is applied before segmentation.
    """
    if not isinstance(decoded, dict) or not isinstance(state, dict):
        return False
    changed = False
    for tpdu in _sms_tpdu_candidates(decoded):
        try:
            if _reassemble_one_sms(tpdu, state):
                changed = True
        except Exception:
            continue
    return changed


def _reassemble_one_sms(tpdu, state):
    concat = tpdu.get('concat')
    if not isinstance(concat, dict):
        return False
    ref = concat.get('reference')
    mx = concat.get('max')
    seq = concat.get('seq')
    if not isinstance(ref, int) or not isinstance(mx, int) \
            or not isinstance(seq, int):
        return False
    if mx < 1 or mx > 255 or seq < 1 or seq > mx:
        return False
    mti = tpdu.get('mti')
    if mti == 'SMS-DELIVER':
        peer = tpdu.get('oa')
    elif mti == 'SMS-SUBMIT':
        peer = tpdu.get('da')
    else:
        peer = tpdu.get('oa') or tpdu.get('da') or tpdu.get('ra') or ''
    key = (mti, peer, ref, mx, concat.get('kind'))
    part_text = tpdu['text'] if 'text' in tpdu else None
    part = {
        'text': part_text,
        'bytes': _sms_part_bytes(tpdu),
        'secured_hint': tpdu.get('secured_hint'),
    }
    group = state.setdefault(key, {})
    group[seq] = part  # repeated parts replace the stored seq
    if not all(s in group for s in range(1, mx + 1)):
        return False
    parts = [group[s] for s in range(1, mx + 1)]
    info = {'reference': ref, 'max': mx, 'parts': mx, 'complete': True}
    texts = [p.get('text') for p in parts]
    if all(isinstance(t, str) for t in texts):
        info['text'] = ''.join(texts)
    raw_parts = [p.get('bytes') for p in parts]
    raw_ok = all(isinstance(b, (bytes, bytearray)) for b in raw_parts)
    joined = b''.join(raw_parts) if raw_ok else None
    if joined is not None and 'text' not in info:
        info['payload'] = joined.hex().upper()
    hints = [p.get('secured_hint') for p in parts]
    if joined is not None:
        if 'response' in hints:
            tpdu['response_packet'] = _decode_response_packet(joined)
        elif 'command' in hints:
            tpdu['secured'] = _decode_secured_packet(joined)
    tpdu['reassembled'] = info
    state.pop(key, None)
    return True


def _decode_cb_page(value):
    """Decode a CELL BROADCAST DOWNLOAD CB page (TS 31.111 §8.5 / TS 23.041).

    Layout: serial number (2), message identifier (2), DCS (1), page
    parameter (1), content (up to 82 octets).  Content is returned as raw
    hex (no text decode).
    """
    if len(value) < 6:
        return {'content': value.hex().upper()}
    serial = value[0:2].hex().upper()
    message_id = value[2:4].hex().upper()
    dcs = value[4]
    page_byte = value[5]
    total_pages = (page_byte >> 4) & 0x0F
    page_num = page_byte & 0x0F
    encoding, msg_class = _decode_dcs(dcs)
    dcs_str = f'0x{dcs:02X} — {encoding}' + (f' (class {msg_class})' if msg_class else '')
    return {
        'serial': serial,
        'message_id': '0x' + message_id,
        'dcs': dcs_str,
        'page': f'{page_num}/{total_pages}',
        'content': value[6:].hex().upper(),
    }


# ─────────── EVENT DOWNLOAD event-specific data objects ───────────
# TS 102 223 V18.3.0: Channel status §8.56 pp. 179-180; Channel data length
# §8.54 p. 179 / §7.5.10.2 p. 130; Call cause §7.5.3.2 p. 125 / §8.26 p. 169;
# Access technology §7.5.12.2 p. 132 / §8.61 pp. 182-183; Date-Time and Time
# zone §8.39 pp. 174-175.
# TS 31.111 V18.12.0: §7.5.2.2 pp. 77-78 / §9.3 pp. 146-147 (Network
# Rejection: Update/Attach §8.92 pp. 120-121, Rejection cause §8.93
# pp. 121-122, Routing area §8.91 p. 120, Tracking area §8.99 p. 125,
# Extended rejection cause §8.136 p. 133, Extended information §8.155
# pp. 142-143); §7.5.25.2 pp. 85-86 + §8.137/§8.138/§8.142 pp. 133-136
# (Data Connection Status Change); §7.5.27.2 pp. 87-88 / §8.150 pp. 139-140
# and §8.154 p. 142 (Slices Status Change).

# TS 102 223 V18.3.0 §8.56 pp. 179-180 — Channel status additional info.
_CHANNEL_STATUS_INFO = {
    0x00: 'No further info can be given',
    0x01: 'Not used',
    0x02: 'Not used',
    0x03: 'Not used',
    0x04: 'Not used',
    0x05: 'Link dropped (network failure or user cancellation)',
}

# TS 102 223 V18.3.0 §7.5.3.2 p. 125 / §8.26 p. 169; TS 24.008 V18.8.0
# §10.5.4.11 / Table 10.5.122 pp. 579-580 and Table 10.5.123 p. 581.  Only
# the well-supported sample value is named; unknown codes stay numeric.
_CALL_CAUSE_NAMES = {17: 'User busy'}

# TS 31.111 V18.12.0 §8.92 pp. 120-121 — Update/Attach/Registration type.
_UPDATE_ATTACH_TYPES = {
    0x00: 'normal Location Updating',
    0x01: 'periodic Location Updating',
    0x02: 'IMSI Attach',
    0x03: 'GPRS Attach',
    0x04: 'combined GPRS/IMSI Attach',
    0x05: 'RA Updating',
    0x06: 'combined RA/LA Updating',
    0x07: 'combined RA/LA Updating with IMSI Attach',
    0x08: 'periodic RA Updating',
    0x09: 'EPS Attach',
    0x0A: 'combined EPS/IMSI Attach',
    0x0B: 'TA updating',
    0x0C: 'combined TA/LA updating',
    0x0D: 'combined TA/LA updating with IMSI attach',
    0x0E: 'periodic updating',
    0x0F: 'Initial Registration',
    0x10: 'Mobility Registration updating',
    0x11: 'Periodic Registration updating',
}

# TS 31.111 V18.12.0 §7.5.25.2 pp. 85-86 + §8.137/§8.138/§8.142 pp. 133-136
# — Data Connection Status Change values.
_DATA_CONNECTION_STATUS = {
    0x00: 'successful',
    0x01: 'rejected',
    0x02: 'dropped/deactivated',
}
_DATA_CONNECTION_TYPES = {0x00: 'PDP', 0x01: 'PDN', 0x02: 'PDU'}
# Generic labels chosen because the spec name depends on the connection
# type (PDP/PDN vs PDU); TS 31.111 V18.12.0 §7.5.25.2 pp. 85-86 /
# §8.142 pp. 133-136.
_PDU_TYPES = {
    0x00: 'IPv4',
    0x01: 'IPv6',
    0x03: 'IPv4v6',
    0x04: 'Unstructured/PPP',
    0x05: 'Non-IP/Ethernet',
}

# TS 31.111 V18.12.0 §7.5.27.2 pp. 87-88 / §8.150 pp. 139-140.
_SLICES_STATUS = {
    0x01: 'Allowed',
    0x02: 'Rejected',
    0x04: 'Served',
    0x81: 'Partially Allowed',
    0x82: 'Partially Rejected',
}


def _decode_channel_status(value):
    """Decode a Channel status data object (TS 102 223 V18.3.0 §8.56).

    Two bytes: byte 1 bits 1-3 channel identifier (1..7; 0 = no channel
    available), bits 4-7 RFU, bit 8 = 0 link not established / packet
    service not activated, 1 link established / activated; byte 2
    additional info ('00' no further info, '01'-'04' not used, '05' link
    dropped, others reserved — raw code shown for reserved values).
    Shared by the Channel status (0x0A) and Data available (0x09) events.
    """
    if len(value) < 2:
        return None
    b1, b2 = value[0], value[1]
    return {
        'channel': b1 & 0x07,
        'established': bool(b1 & 0x80),
        'info': _CHANNEL_STATUS_INFO.get(b2, f'0x{b2:02X}'),
        'info_code': b2,
        'raw': value.hex().upper(),
    }


def _decode_call_cause(value):
    """Decode a Call cause value (TS 102 223 V18.3.0 §8.26 p. 169).

    Zero-length value: "Radio Link Timeout is indicated by the Cause data
    object having a value part of zero length (only the Tag and Length
    components are sent)."  Otherwise the value is a TS 24.008 Cause IE
    without IEI/length: e.g. E0 91 is the coding/location octet E0 and
    cause octet 0x91 (bits 1-7 = 17 = 'User busy', Table 10.5.123 p. 581).
    No multi-octet Call cause layout is defined in §8.26, so a non-final
    first cause octet (b8 clear) or an unknown/short value stays raw only.
    """
    if not value:
        return {'raw': '', 'name': 'Radio Link Timeout'}
    result = {'raw': value.hex().upper()}
    if len(value) >= 2 and (value[1] & 0x80):
        code = value[1] & 0x7F
        result['code'] = code
        name = _CALL_CAUSE_NAMES.get(code)
        if name:
            result['name'] = name
    return result


def _decode_tracking_area(value):
    """Decode Tracking Area Identification (TS 31.111 V18.12.0 §8.99 p. 125).

    Length is exactly 5 bytes (PLMN + 2-byte TAC for E-UTRAN / Satellite
    E-UTRAN) or 6 bytes (PLMN + 3-byte TAC for NG-RAN / Satellite NG-RAN).
    """
    if len(value) not in (5, 6):
        return None
    plmn = _decode_plmn(value[:3]) or {}
    return {'mcc': plmn.get('mcc'), 'mnc': plmn.get('mnc'),
            'tac': value[3:].hex().upper()}


def _decode_routing_area(value):
    """Decode Routing Area Identification (TS 31.111 V18.12.0 §8.91 p. 120).

    Exactly PLMN (3) + LAC (2) + RAC (1) = 6 bytes.
    """
    if len(value) != 6:
        return None
    plmn = _decode_plmn(value[:3]) or {}
    return {'mcc': plmn.get('mcc'), 'mnc': plmn.get('mnc'),
            'lac': value[3:5].hex().upper(),
            'rac': value[5:6].hex().upper()}


def _decode_event_download_object(base, value, event_codes, result, raw_tlv):
    """Decode one EVENT DOWNLOAD data object (TS 102 223 / TS 31.111)."""
    v = value

    def keep_raw():
        raw_tlv.append({'tag': f'{base:02X}', 'value': v.hex().upper()})

    net_rejection = 0x12 in event_codes
    data_connection = 0x1D in event_codes
    slices = 0x1F in event_codes

    if base == _P_EVENT_LIST and v:
        result['events'] = [EVENT_TYPES.get(e, f'0x{e:02X}') for e in v]
        result['event_codes'] = list(v)
    elif base == _P_DURATION:
        d = _decode_duration(v)
        if d:
            result['duration'] = d
        else:
            keep_raw()
    elif base == _P_LOCATION_STATUS:
        if len(v) == 1:
            result['location_status'] = LOCATION_STATUS.get(v[0], f'0x{v[0]:02X}')
        else:
            keep_raw()
    elif base == _P_LOCAL_INFO:
        li = _decode_local_info(PLI_LOCATION_INFO, v)
        result['location_info'] = li['value'] if li else v.hex().upper()
    elif base == _P_ADDRESS and v:  # caller's number (MT call)
        result['caller'] = _decode_bcd_address(v)
    elif base == _P_TRANSACTION_ID:
        if v:
            result['transaction_id'] = v[0]
    elif base == _P_SUBADDRESS:
        result['subaddress'] = v.hex().upper()
    elif base == _P_CHANNEL_STATUS:
        # TS 102 223 §8.56 pp. 179-180 — Channel status (also the Channel
        # status 0x0A / Data available 0x09 event object).
        cs = _decode_channel_status(v)
        if cs is not None:
            result['channel_status'] = cs
        else:
            keep_raw()
    elif base == _P_CHANNEL_DATA_LENGTH:
        # TS 102 223 §8.54 p. 179 / §7.5.10.2 p. 130 — one byte; 'FF'
        # means more than 255 bytes available.
        if len(v) == 1:
            result['channel_data_length'] = v[0]
            if v[0] == 0xFF:
                result['channel_data_length_more'] = True
        else:
            keep_raw()
    elif base == 0x1A:
        # TS 102 223 §8.26 p. 169 — Call cause (Call disconnected).
        result['call_cause'] = _decode_call_cause(v)
    elif base == PLI_ACCESS_TECH:
        # TS 102 223 §7.5.12.2 p. 132 + §8.61 pp. 182-183: one or more
        # access technology bytes.
        if v:
            result['access_technology'] = _decode_access_technology(v)
        else:
            keep_raw()
    elif net_rejection and base == 0x7D:
        ta = _decode_tracking_area(v)
        if ta is not None:
            result['tracking_area'] = ta
        else:
            keep_raw()
    elif net_rejection and base == 0x74:
        # TS 31.111 V18.12.0 §8.92 pp. 120-121 — Update/Attach type.
        if len(v) == 1:
            code = v[0]
            result['update_attach_type'] = _UPDATE_ATTACH_TYPES.get(
                code, f'0x{code:02X}')
        else:
            keep_raw()
    elif net_rejection and base == 0x75:
        # TS 31.111 V18.12.0 §8.93 pp. 121-122 — Rejection cause code, one
        # byte interpreted by the applicable NAS specification; keep '0xXX'.
        if len(v) == 1:
            result['rejection_cause'] = f'0x{v[0]:02X}'
        else:
            keep_raw()
    elif net_rejection and base == 0x73:
        ra = _decode_routing_area(v)
        if ra is not None:
            result['routing_area'] = ra
        else:
            keep_raw()
    elif net_rejection and base == 0x57:
        # TS 31.111 V18.12.0 §8.136 p. 133 — Extended rejection cause code
        # (Network Rejection context only; in Slices events 57/D7 is an
        # opaque slice-info container and stays in raw_tlv).
        if len(v) == 1:
            result['extended_rejection_cause'] = f'0x{v[0]:02X}'
        else:
            keep_raw()
    elif net_rejection and base == 0x72:
        # TS 31.111 V18.12.0 §8.155 pp. 142-143 — Extended information.
        result['extended_info'] = v.hex().upper()
    elif data_connection and base == 0x1D:
        # TS 31.111 V18.12.0 §8.137 pp. 133-136 (Data connection status).
        if len(v) == 1:
            code = v[0]
            result['data_connection_status'] = _DATA_CONNECTION_STATUS.get(
                code, f'0x{code:02X}')
        else:
            keep_raw()
    elif data_connection and base == 0x2A:
        # TS 31.111 V18.12.0 §8.138 pp. 133-136 (Data connection type).
        if len(v) == 1:
            code = v[0]
            result['data_connection_type'] = _DATA_CONNECTION_TYPES.get(
                code, f'0x{code:02X}')
        else:
            keep_raw()
    elif data_connection and base == 0x2E:
        if len(v) == 1:
            result['sm_cause'] = f'0x{v[0]:02X}'
        else:
            keep_raw()
    elif base == 0x26:
        # TS 102 223 §8.39 pp. 174-175 — Date-Time and Time zone (7 bytes,
        # same TP-SCTS coding as _decode_datetime); unknown bytes raw hex.
        if v:
            dt = _decode_datetime(v)
            result['datetime'] = dt if dt else v.hex().upper()
        else:
            keep_raw()
    elif base == 0x47:
        apn = _decode_bip_apn(v)
        if apn is not None:
            result['apn'] = apn
        else:
            keep_raw()
    elif data_connection and base == 0x0B:
        # TS 31.111 V18.12.0 §8.142 pp. 133-136: Data Connection status
        # change context — PDP/PDN/PDU type, not an SMS TPDU.  Generic labels
        # because the spec name depends on the connection type.
        if len(v) == 1:
            code = v[0]
            result['pdu_type'] = _PDU_TYPES.get(code, f'0x{code:02X}')
        else:
            keep_raw()
    elif slices and base == 0x55:
        # TS 31.111 V18.12.0 §8.150 pp. 139-140 — Slices status.
        if len(v) == 1:
            code = v[0]
            result['slices_status'] = _SLICES_STATUS.get(code, f'0x{code:02X}')
        else:
            keep_raw()
    elif slices and base == 0x79:  # tag F9 / 79 (base 0x79)
        # TS 31.111 V18.12.0 §8.154 p. 142 — Partial NSSAI; value coding is
        # delegated to TS 24.501 (not in the pinned corpus) → raw hex.
        result['partial_nssai'] = v.hex().upper()
    elif base == 0x70:  # tag F0 / 70 — Last Envelope
        result['last_envelope'] = True
    else:
        keep_raw()


def _decode_envelope(body):
    """Decode an ENVELOPE command body (TS 102 223 / TS 31.111)."""
    tlvs = parse_tlv(body)
    if not tlvs:
        return {}
    tag, _length, value = tlvs[0]
    result = {'type': ENVELOPE_TYPES.get(tag, f'0x{tag:02X}')}

    if tag == 0xDE:  # ENVELOPE CONTAINER — wraps another complete envelope
        for t, _l, v in parse_tlv(value):
            if t in ENVELOPE_TYPES:
                sub = _decode_envelope(bytes([t, len(v)]) + v)
                sub['encapsulated'] = True
                result['encapsulated'] = sub
            elif (t & 0x7F) == _P_DEVICE_IDS:
                d = _decode_device_ids(v)
                if d:
                    result['device_ids'] = d
        return result

    inner = parse_tlv(value)
    event_codes = []
    if tag == 0xD6:  # EVENT DOWNLOAD — event codes are needed for context
        for t, _l, v in inner:
            if (t & 0x7F) == _P_EVENT_LIST and v:
                event_codes = list(v)
                break
    raw_tlv = []
    for t, _l, v in inner:
        base = t & 0x7F
        if base == _P_DEVICE_IDS:  # common to every envelope type
            d = _decode_device_ids(v)
            if d:
                result['device_ids'] = d
            continue
        if tag == 0xD6:  # EVENT DOWNLOAD
            _decode_event_download_object(base, v, event_codes, result, raw_tlv)
        elif tag == 0xD5:  # MO SHORT MESSAGE CONTROL
            if base == _P_ADDRESS and v:
                if 'smsc' not in result:
                    result['smsc'] = _decode_bcd_address(v)
                else:
                    result['tp_da'] = _decode_bcd_address(v)
            elif base == _P_LOCAL_INFO:
                result['location_info'] = v.hex().upper()
            else:
                raw_tlv.append({'tag': f'{base:02X}', 'value': v.hex().upper()})
        elif tag == 0xD1:  # SMS-PP DOWNLOAD
            if base == _P_ADDRESS and v:
                result['smsc'] = _decode_bcd_address(v)
            elif base == _P_SMS_TPDU and v:
                result['tpdu'] = _decode_sm_tpdu(v, direction='mt')
            else:
                raw_tlv.append({'tag': f'{base:02X}', 'value': v.hex().upper()})
        elif tag == 0xD2:  # CELL BROADCAST DOWNLOAD
            if base == _P_CB_PAGE and v:
                result['cb_page'] = _decode_cb_page(v)
            else:
                raw_tlv.append({'tag': f'{base:02X}', 'value': v.hex().upper()})
        elif tag == 0xD3:  # MENU SELECTION
            if base == _P_ITEM_ID and v:
                result['item_id'] = v[0]
            elif base == _P_HELP_REQUEST:  # TS 101 220: '15'/'95', length 00
                result['help'] = True
            else:
                raw_tlv.append({'tag': f'{base:02X}', 'value': v.hex().upper()})
        elif tag == 0xD4:  # CALL CONTROL
            if base == _P_ADDRESS and v:
                result['address'] = _decode_bcd_address(v)
            elif base == _P_CCP and v:
                result['ccp'] = v.hex().upper()
            elif base == _P_SUBADDRESS and v:
                result['subaddress'] = v.hex().upper()
            else:
                raw_tlv.append({'tag': f'{base:02X}', 'value': v.hex().upper()})
        elif tag == 0xD7:  # TIMER EXPIRATION
            if base == _P_TIMER_ID and v:
                result['timer_id'] = v[0] if len(v) == 1 else v.hex().upper()
            elif base == _P_TIMER_VALUE:
                tv = _decode_timer_value(v)
                if tv:
                    result['timer_value'] = tv
            else:
                raw_tlv.append({'tag': f'{base:02X}', 'value': v.hex().upper()})
        elif tag == 0xD9:  # USSD DOWNLOAD
            if base == _P_USSD_STRING and v:
                result['ussd'] = _decode_dcs_text(v)
            else:
                raw_tlv.append({'tag': f'{base:02X}', 'value': v.hex().upper()})
        elif tag == 0xDD:  # GEOGRAPHICAL LOCATION REPORTING
            if base == _P_LOCAL_INFO and v:
                li = _decode_local_info(PLI_LOCATION_INFO, v)
                result['location_info'] = li['value'] if li else v.hex().upper()
            else:
                raw_tlv.append({'tag': f'{base:02X}', 'value': v.hex().upper()})
        else:  # DA/DB/DC/DF/E0/… — keep objects visible as hex
            raw_tlv.append({'tag': f'{base:02X}', 'value': v.hex().upper()})

    if raw_tlv:
        result['raw_tlv'] = raw_tlv
    return result


def _decode_poll_negotiation(data):
    """Decode the Poll Interval Negotiation ENVELOPE response data.

    TS 102 223 V18.3.0 §7.5.22.1 p. 140 / §7.5.22.2 p. 141: the terminal
    proposes a poll interval (event 0x1C, §8.25 pp. 168-169) and the UICC
    answers with the Poll Interval Negotiation result (§8.97 p. 200:
    '00' accepted, '01' rejected, '02' modified) plus an optional Duration
    (§8.8 p. 157, tag 04/84).  An empty response means "accepted"
    (§7.5.22.2 p. 141).  Tags per TS 101 220 V18.3.0 Table 7.23 p. 19
    (result 11/91, duration 04/84); CR-set and plain forms are both accepted.
    """
    if not data:
        return {'result': 0x00, 'result_name': 'accepted',
                'unit': None, 'interval': None, 'seconds': None}
    try:
        tlvs = parse_tlv(data)
    except Exception:
        return None
    if not tlvs:
        return None
    result_code = None
    duration = None
    for tag, length, value in tlvs:
        base = tag & 0x7F
        if base == 0x11:  # Result tag 11/91
            if length < 1 or not value:
                return None
            result_code = value[0]
        elif base == 0x04:  # Duration tag 04/84
            if length < 2 or len(value) < 2:
                return None
            duration = value[:2]
    if result_code is None:
        return None
    out = {
        'result': result_code,
        'result_name': POLL_NEGOTIATION_RESULTS.get(result_code, 'unknown'),
        'unit': None,
        'interval': None,
        'seconds': None,
    }
    if duration is not None:
        unit, interval = duration[0], duration[1]
        out['unit'] = unit
        out['interval'] = interval
        out['unit_name'] = _TIME_UNITS.get(unit, f'unit 0x{unit:02X}')
        if unit == 0x00:  # minutes
            out['seconds'] = interval * 60
        elif unit == 0x01:  # seconds
            out['seconds'] = interval
        elif unit == 0x02:  # tenths of seconds
            out['seconds'] = (interval // 10 if interval % 10 == 0
                              else interval / 10)
    return out


# ──────────────────── Proactive command-body decoder ────────────────────

# TS 102 223 §6.6 data-object tags (base value; comprehension bit masked off)
_P_CMD_DETAILS = 0x01
_P_DEVICE_IDS = 0x02
_P_DURATION = 0x04
_P_ALPHA_ID = 0x05
_P_ADDRESS = 0x06
_P_SMS_TPDU = 0x0B
_P_TEXT_STRING = 0x0D
_P_ITEM = 0x0F
_P_FILE_LIST = 0x12
_P_RESPONSE_LEN = 0x11
_P_NEXT_ACTION = 0x18
_P_EVENT_LIST = 0x19
_P_ICON_ID = 0x1E
_P_AID = 0x2F
# TS 101 220 table (COMPREHENSION-TLV tags, base values; CR form = +0x80)
_P_CCP = 0x07
_P_SUBADDRESS = 0x08
_P_USSD_STRING = 0x0A
_P_CB_PAGE = 0x0C
_P_LOCAL_INFO = 0x13
_P_HELP_REQUEST = 0x15
_P_ITEM_ID = 0x10
_P_LOCATION_STATUS = 0x1B
_P_TRANSACTION_ID = 0x1C
_P_TIMER_ID = 0x24
_P_TIMER_VALUE = 0x25
# TS 101 220 V18.3.0 Table 7.23 pp. 19-20: Default Text is 17/97.
# 1D/9D (and so 9D) is a different, reserved-for-3GPP object, NOT Default Text.
_P_DEFAULT_TEXT = 0x17
# TS 102 223 V18.3.0 BIP data objects (§8.52-8.59 pp. 178-182, §8.70 p. 189;
# TS 31.111 V18.12.0 §8.61 p. 116) and TS 101 220 V18.3.0 Table 7.23
# pp. 19-22 tags (base values; CR form = +0x80).
_P_BEARER_DESC = 0x35
_P_CHANNEL_DATA = 0x36
_P_CHANNEL_DATA_LENGTH = 0x37
_P_CHANNEL_STATUS = 0x38
_P_BUFFER_SIZE = 0x39
_P_TRANSPORT_LEVEL = 0x3C
_P_OTHER_ADDRESS = 0x3E
_P_NETWORK_ACCESS_NAME = 0x47

# TS 102 223 V18.3.0 §6.6.27-6.6.31 pp. 90-95 — the five BIP commands.
_BIP_COMMAND_TYPES = {0x40, 0x41, 0x42, 0x43, 0x44}

# TS 102 223 V18.3.0 §8.59 pp. 181-182 — transport protocol type.
_BIP_TRANSPORT_PROTOCOLS = {
    0x01: 'UDP client, remote',
    0x02: 'TCP client, remote',
    0x03: 'TCP server',
    0x04: 'UDP client, local',
    0x05: 'TCP client, local',
    0x06: 'direct communication channel',
}

# Commands whose payload is defined as a Text String (GSM 11.14 / TS 102 223):
# DISPLAY TEXT, GET INKEY, GET INPUT, SET UP IDLE MODE TEXT.  Used for a
# guarded fallback against non-compliant cards that send the Text String
# with the next object's tag ('10', Item identifier).
_TEXT_STRING_COMMANDS = {0x21, 0x22, 0x23, 0x28}


def _decode_bip_apn(value):
    """Tolerant Network Access Name (0x47) decode.

    TS 102 223 V18.3.0 §8.70 p. 189 leaves the coding to the access
    technologies and TS 31.111 V18.12.0 §8.61 p. 116 defers to TS 23.003.
    That clause is not in the pinned corpus, so this is a guarded fallback:
    a reference trace carries a leading non-printable byte (0x07) before the
    printable ASCII APN; accept that prefix or all-printable ASCII.  Any
    other value returns None so the caller keeps tag 0x47 in raw_tlv.
    """
    if not value:
        return None

    def printable(b):
        return 0x20 <= b <= 0x7E

    if len(value) >= 2 and value[0] < 0x20 and all(printable(b) for b in value[1:]):
        return value[1:].decode('ascii')
    if all(printable(b) for b in value):
        return value.decode('ascii')
    return None


def _decode_bip_other_address(value):
    """Decode an Other Address (0x3E) value.

    TS 102 223 V18.3.0 §8.58 p. 181 defines only type 0x21 = IPv4 address
    (4 octets) and 0x57 = IPv6 address (16 octets); other type values are
    reserved, so e.g. 0xF0 is not decoded (no pinned clause defines it).
    IPv6 groups are emitted as colon-separated lowercase hex without
    compression, matching the reference format (e.g. 2001:db8:0:0:0:0:0:1).
    A truncated/unknown value returns None so the caller keeps tag 0x3E.
    """
    if not value:
        return None
    typ = value[0]
    if typ == 0x21 and len(value) >= 5:
        return '.'.join(str(b) for b in value[1:5])
    if typ == 0x57 and len(value) >= 17:
        return ':'.join('%x' % int.from_bytes(value[i:i + 2], 'big')
                        for i in range(1, 17, 2))
    return None


def _decode_bip_transport(value):
    """Decode a UICC/terminal interface transport level (0x3C) value.

    TS 102 223 V18.3.0 §8.59 pp. 181-182: protocol type byte + 2-octet
    big-endian port number.
    """
    if len(value) < 3:
        return None
    proto = value[0]
    return {
        'protocol': proto,
        'name': _BIP_TRANSPORT_PROTOCOLS.get(proto, f'protocol 0x{proto:02X}'),
        'port': int.from_bytes(value[1:3], 'big'),
    }


# ───── SCP80 secured-data payloads: GP admin trigger / TS 102 226 PUSH ─────

# GP v2.2 Amendment B (RAM over HTTP) version 1.1 §4.7 p. 16 / Table 4-3
# p. 17: trigger TLV '81' (admin session triggering parameters) contains an
# optional '83' (Security Domain parameters) with optional '84' connection,
# '85' security, '86' retry policy and '89' HTTP POST parameters; '89'
# contains optional '8A' host, '8B' agent ID (X-Admin-From) and '8C' URI.
_PUSH_P2_NAMES = {
    1: 'BIP channel opening',
    2: 'CAT_TP link establishment',
    3: 'TCP connection',
    4: 'Identification Packet',
}


def _gp_text(value):
    """Render a GP string field: ASCII when all printable, else hex."""
    if all(0x20 <= b <= 0x7E for b in value):
        return value.decode('ascii')
    return value.hex().upper()


def _decode_open_channel_objects(data):
    """Decode COMPREHENSION-TLV objects of OPEN CHANNEL / PUSH data.

    GP v2.2-B §4.7 / Table 4-5 p. 17: trigger '84' Connection parameters are
    the direct set of COMPREHENSION-TLV objects needed to open the TCP
    connection (the TS 102 223 OPEN CHANNEL objects, no nested GP wrapper).
    TS 102 226 V18.5.0 §9.2.0-9.2.4 pp. 37-39: PUSH data objects reuse the
    same coding (P2=01 OPEN CHANNEL objects; P2=02 transport level '3C/BC'
    + optional buffer size '39/B9' + optional channel data '36/B6'; P2=03
    bearer '35/B5', transport '3C/BC', destination address '3E/BE', optional
    NAA '47/C7', optional text login/password '0D/8D'; P2=04 optional
    channel data '36/B6').  Tags are matched with the CR bit masked off.
    Malformed object data is preserved as {'raw': hex}.
    """
    tlvs, _partial, error = _scan_tlv(data) if data else ([], None, None)
    if error is not None:
        return {'raw': data.hex().upper()}
    result = {}
    text_strings = []
    raw_tlv = []
    for tag, _length, value in tlvs:
        base = tag & 0x7F
        if base == 0x01:
            if len(value) >= 2:
                result['command_number'] = value[0]
                cmd_type = value[1]
                result['command_type'] = cmd_type
                result['command_name'] = CAT_COMMAND_TYPES.get(
                    cmd_type, f'0x{cmd_type:02X}')
                if len(value) >= 3:
                    qualifier = value[2]
                    result['qualifier'] = qualifier
                    qname = _command_qualifier(cmd_type, qualifier)
                    if qname:
                        result['qualifier_name'] = qname
            else:
                raw_tlv.append({'tag': f'{base:02X}', 'value': value.hex().upper()})
        elif base == 0x02:
            d = _decode_device_ids(value)
            if d:
                result['device_ids'] = d
            else:
                raw_tlv.append({'tag': f'{base:02X}', 'value': value.hex().upper()})
        elif base == 0x05:
            result['alpha'] = _decode_annex_a(value)
        elif base == 0x0D:
            text_strings.append(_decode_dcs_text(value))
        elif base == 0x1E:
            if value:
                result['icon_id'] = value[0]
            else:
                raw_tlv.append({'tag': f'{base:02X}', 'value': value.hex().upper()})
        elif base == 0x35:
            if value:
                result['bearer'] = f'0x{value[0]:02X}'
                if len(value) > 1:
                    result['bearer_raw'] = value.hex().upper()
            else:
                raw_tlv.append({'tag': f'{base:02X}', 'value': value.hex().upper()})
        elif base == 0x39:
            if len(value) >= 2:
                result['buffer_size'] = int.from_bytes(value[:2], 'big')
            else:
                raw_tlv.append({'tag': f'{base:02X}', 'value': value.hex().upper()})
        elif base == 0x47:
            apn = _decode_bip_apn(value)
            if apn is not None:
                result['apn'] = apn
            else:
                raw_tlv.append({'tag': f'{base:02X}', 'value': value.hex().upper()})
        elif base == 0x3C:
            transport = _decode_bip_transport(value)
            if transport is not None:
                result['transport'] = transport
            else:
                raw_tlv.append({'tag': f'{base:02X}', 'value': value.hex().upper()})
        elif base == 0x3E:
            addr = _decode_bip_other_address(value)
            if addr is not None:
                result['other_address'] = addr
            else:
                raw_tlv.append({'tag': f'{base:02X}', 'value': value.hex().upper()})
        elif base == 0x36:
            result['channel_data'] = value.hex().upper()
        else:
            raw_tlv.append({'tag': f'{base:02X}', 'value': value.hex().upper()})
    if text_strings:
        result['text_strings'] = text_strings
    if raw_tlv:
        result['raw_tlv'] = raw_tlv
    return result


def _decode_gp_security(value):
    """Decode GP '85' Security parameters (GP v2.2-B §4.7, Tables 4-5..4-10
    pp. 17-19).

    Value: Length of PSK Identity (1) + PSK Identity (n, RFC 4279 string,
    at least 32 bytes supported) + Length of Key version/Key identifier (1,
    value 2) + Key version (1) + Key identifier (1), e.g.
    85 18 14 <20-byte identity> 02 40 01.
    """
    if len(value) < 2:
        return {'raw': value.hex().upper()}
    id_len = value[0]
    pos = 1
    if pos + id_len > len(value):
        return {'raw': value.hex().upper()}
    ident = value[pos:pos + id_len]
    pos += id_len
    if pos >= len(value):
        return {'raw': value.hex().upper()}
    kv_len = value[pos]
    pos += 1
    if kv_len != 2 or pos + kv_len != len(value):
        return {'raw': value.hex().upper()}
    kv = value[pos:pos + kv_len]
    return {
        'psk_identity': _gp_text(ident),
        'psk_identity_hex': ident.hex().upper(),
        'key_version': kv[0:1].hex().upper(),
        'key_id': kv[1:2].hex().upper(),
    }


def _decode_gp_retry(value):
    """Decode GP '86' Retry policy (GP v2.2-B §4.7, Tables 4-5..4-10
    pp. 17-19).

    2-byte retry counter; conditional 5-byte retry waiting delay = TS 102 223
    §8.38 pp. 174-175 Timer value TLV 25 03 hh mm ss (semi-octet BCD, same as
    TP-SCTS); optional retry report failure tail (GP defines no internal
    format — raw hex kept, printable text added only when every byte is
    printable).
    """
    if len(value) < 2:
        return {'raw': value.hex().upper()}
    result = {'counter': int.from_bytes(value[:2], 'big')}
    rest = value[2:]
    if len(rest) >= 5 and (rest[0] & 0x7F) == 0x25 and rest[1] == 0x03:
        tv = _decode_timer_value(rest[2:5])
        if tv:
            result['delay'] = tv
        rest = rest[5:]
    if rest:
        result['failure_raw'] = rest.hex().upper()
        if all(0x20 <= b <= 0x7E for b in rest):
            result['failure_text'] = rest.decode('ascii')
    return result


def _decode_gp_http(value, raw_tlv):
    """Decode GP '89' HTTP POST parameters (GP v2.2-B §4.7, Tables 4-5..4-10
    pp. 17-19).

    Literal one-byte GP tags: '8A' host, '8B' agent ID (X-Admin-From),
    '8C' URI (no CR-bit semantics).  Values are strings with no prescribed
    encoding, shown as ASCII when printable else hex.  Unknown exact-tag
    TLVs go to the shared raw_tlv list.
    """
    tlvs, _partial, error = _scan_tlv(value) if value else ([], None, None)
    if error is not None:
        return {'raw': value.hex().upper()}
    out = {}
    for tag, _length, v in tlvs:
        if tag == 0x8A:
            out['host'] = _gp_text(v)
        elif tag == 0x8B:
            out['agent'] = _gp_text(v)
        elif tag == 0x8C:
            out['uri'] = _gp_text(v)
        else:
            raw_tlv.append({'tag': f'{tag:02X}', 'value': v.hex().upper()})
    return out


def _decode_admin_trigger(data):
    """Decode a GP RAM-over-HTTP administration trigger (GP v2.2-B §4.7).

    Strict tree per Table 4-3 p. 17 / §4.7.1 p. 17: top-level literal tag
    '81' → literal '83' Security Domain parameters → optional literal '84'
    connection, '85' security, '86' retry policy, '89' HTTP POST.  These are
    literal one-byte GP tags (no CR-bit semantics/unknown-critical flags).
    Trailing top-level TLVs and unknown TLVs keep their exact tags in
    raw_tlv.  Returns None when '81' or '83' is absent or no recognised
    sub-object is present.
    """
    tlvs, partial, error = _scan_tlv(data) if data else ([], None, None)
    if not tlvs or tlvs[0][0] != 0x81:
        return None
    body = tlvs[0][2]
    inner, inner_partial, _inner_err = _scan_tlv(body) if body else ([], None, None)
    if not inner:
        return None
    connection = None
    security = None
    retry = None
    http = None
    raw_tlv = []
    for tag, _length, value in tlvs[1:]:
        raw_tlv.append({'tag': f'{tag:02X}', 'value': value.hex().upper()})
    if partial is not None:
        raw_tlv.append({'tag': f'{partial[0]:02X}',
                        'value': partial[2].hex().upper()})
    if inner_partial is not None:
        raw_tlv.append({'tag': f'{inner_partial[0]:02X}',
                        'value': inner_partial[2].hex().upper()})
    recognized = False
    for tag, _length, value in inner:
        if tag != 0x83:
            raw_tlv.append({'tag': f'{tag:02X}', 'value': value.hex().upper()})
            continue
        sub_tlvs, sub_partial, _sub_err = _scan_tlv(value) if value else ([], None, None)
        for st, _sl, sv in sub_tlvs:
            if st == 0x84:
                connection = _decode_open_channel_objects(sv)
                recognized = True
            elif st == 0x85:
                security = _decode_gp_security(sv)
                recognized = True
            elif st == 0x86:
                retry = _decode_gp_retry(sv)
                recognized = True
            elif st == 0x89:
                http = _decode_gp_http(sv, raw_tlv)
                recognized = True
            else:
                raw_tlv.append({'tag': f'{st:02X}', 'value': sv.hex().upper()})
        if sub_partial is not None:
            ptag, _declared, pavail = sub_partial
            raw_field = {'raw': pavail.hex().upper()}
            if ptag == 0x84:
                connection = raw_field
                recognized = True
            elif ptag == 0x85:
                security = raw_field
                recognized = True
            elif ptag == 0x86:
                retry = raw_field
                recognized = True
            elif ptag == 0x89:
                http = raw_field
                recognized = True
            else:
                raw_tlv.append({'tag': f'{ptag:02X}',
                                'value': pavail.hex().upper()})
    if not recognized:
        return None
    result = {'kind': 'admin_trigger'}
    if connection is not None:
        result['connection'] = connection
    if security is not None:
        result['security'] = security
    if retry is not None:
        result['retry'] = retry
    if http is not None:
        result['http'] = http
    if raw_tlv:
        result['raw_tlv'] = raw_tlv
    return result


def _decode_push_apdu(apdu):
    """Decode a PUSH command APDU (TS 102 226 V18.5.0 §5.2.1.0 p. 12-13,
    §9.2.0-9.2.4 pp. 37-39).

    PUSH APDU: CLA 80, INS EC, P1 01, P2 01 BIP channel opening / 02
    CAT_TP link establishment / 03 TCP connection / 04 Identification
    Packet, Lc + data objects decoded by _decode_open_channel_objects.
    """
    if len(apdu) < 5:
        return None
    if apdu[0] != 0x80 or apdu[1] != 0xEC or apdu[2] != 0x01:
        return None
    p2 = apdu[3]
    if p2 not in _PUSH_P2_NAMES:
        return None
    lc = apdu[4]
    if len(apdu) < 5 + lc:
        return None
    data = apdu[5:5 + lc]
    return {
        'kind': 'push',
        'p2': p2,
        'p2_name': _PUSH_P2_NAMES[p2],
        'objects': _decode_open_channel_objects(data),
        'raw': apdu.hex().upper(),
    }


def _decode_push_template(data):
    """Unwrap a Command Scripting template and decode a PUSH C-APDU.

    TS 102 226 V18.5.0 §5.2.1.0 p. 12-13 and TS 101 220 V18.3.0 Tables 7.18 /
    7.19 p. 18: expanded format = 'AA' definite or 'AE 80' ... '00 00'
    indefinite template containing the C-APDU TLV tag '22'; "When used in
    this template, the CR flag for this tag shall be set to 0" (so 'A2' is
    reserved for GSMA RSP and is not accepted here).
    """
    if not data:
        return None
    if data[0] == 0xAA:
        tlvs, _partial, error = _scan_tlv(data)
        if error is not None or not tlvs or tlvs[0][0] != 0xAA:
            return None
        content = tlvs[0][2]
    elif data[0] == 0xAE and len(data) >= 2 and data[1] == 0x80:
        content = data[2:]
        if content.endswith(b'\x00\x00'):
            content = content[:-2]
    else:
        return None
    for tag, _length, value in parse_tlv(content):
        if tag != 0x22:
            continue
        if len(value) >= 3 and value[:3] == b'\x80\xEC\x01':
            push = _decode_push_apdu(value)
            if push is not None:
                push['framing'] = 'expanded'
                return push
    return None


def decode_scp80_command_data(data):
    """Recognize and decode plaintext SCP80 secured command data.

    *data* is the secured-data byte string (TS 102 225 Command Packet
    secured data).  Returns a dict for:
      - a GP RAM-over-HTTP administration trigger ('81' tree, GP v2.2-B
        §4.7 pp. 16-19) → {'kind': 'admin_trigger', ...};
      - a PUSH command APDU (compact '80 EC 01 P2 ...' or expanded inside
        an 'AA'/'AE 80' Command Scripting template with C-APDU tag '22',
        TS 102 226 V18.5.0 §5.2.1.0 / §9.2 and TS 101 220 V18.3.0
        Tables 7.18/7.19 p. 18) → {'kind': 'push', ...,
        'framing': 'compact'|'expanded'}.
    Returns None for any other payload.
    """
    if not isinstance(data, (bytes, bytearray)) or not data:
        return None
    data = bytes(data)
    if data[0] == 0x81:
        trigger = _decode_admin_trigger(data)
        if trigger is not None:
            return trigger
    if len(data) >= 3 and data[:3] == b'\x80\xEC\x01':
        push = _decode_push_apdu(data)
        if push is not None:
            push['framing'] = 'compact'
            return push
    if data[0] in (0xAA, 0xAE):
        return _decode_push_template(data)
    return None


def _proactive_inner(body):
    """Return the TLV list inside a D0 proactive-command template.

    The walk is not clipped to the D0 declared length (the same guarded
    tolerance simple uses): a trace whose template length is off by a couple
    of bytes still delivers all its objects, and parse_tlv stops at a
    truncated TLV.  A D0 embedded after another TLV keeps the old lookup.
    """
    if not body:
        return None
    if body[0] != 0xD0:
        for tag, _length, value in parse_tlv(body):
            if tag == 0xD0:
                return parse_tlv(value)
        return None
    if len(body) < 2:
        return None
    i = 1
    length = body[i]
    i += 1
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or i + n > len(body):
            return None
        i += n
    return parse_tlv(body[i:])


def _decode_proactive(body):
    """Decode a FETCH proactive command body (D0 TLV) into a dict.

    Unwraps the D0 BER-TLV and decodes the command's data objects,
    dispatching on the Type of Command from the Command Details (0x81).
    The command type/qualifier are resolved first so BIP objects
    (TS 102 223 V18.3.0 §6.6.27-6.6.31 pp. 90-95; object tags per
    TS 101 220 V18.3.0 Table 7.23 pp. 19-22) decode regardless of TLV order.
    """
    inner = _proactive_inner(body)
    if inner is None:
        return None

    cmd_type = None
    qualifier = None
    for tag, _length, value in inner:
        if (tag & 0x7F) == _P_CMD_DETAILS and len(value) >= 2:
            cmd_type = value[1]
            if len(value) >= 3:
                qualifier = value[2]
    if cmd_type is None:
        return None

    bip_cmd = cmd_type in _BIP_COMMAND_TYPES
    bip = {}
    result = {}
    items = []
    file_list = []
    aid = None
    raw_tlv = []
    next_actions = None
    next_actions_hex = None
    text_seen = False
    for tag, _length, value in inner:
        base = tag & 0x7F
        if base == _P_CMD_DETAILS and len(value) >= 2:
            continue
        if base == _P_ALPHA_ID and value:
            result['title'] = _decode_annex_a(value)
        elif base == _P_TEXT_STRING:
            result['text'] = _decode_dcs_text(value)
            result.pop('text_note', None)  # compliant TLV wins over quirk note
            text_seen = True
        elif base == _P_DEFAULT_TEXT:
            # TS 102 223 V18.3.0 §8.23 p. 167: same coding as Text String
            # (§8.15 pp. 163-164).
            result['default_text'] = _decode_dcs_text(value)
        elif base == _P_ITEM and len(value) >= 2:
            items.append({'id': value[0], 'text': _decode_annex_a(value[1:])})
        elif base == _P_SMS_TPDU and value:
            result['tpdu'] = _decode_sm_tpdu(value, direction='mo')
        elif base == _P_DURATION:
            result['duration'] = _decode_duration(value)
        elif base == _P_RESPONSE_LEN and len(value) >= 2:
            result['response_length'] = {'min': value[0], 'max': value[1]}
        elif base == _P_EVENT_LIST and value:
            result['events'] = [EVENT_TYPES.get(e, f'0x{e:02X}') for e in value]
        elif base == _P_ADDRESS and value:
            result['address'] = _decode_bcd_address(value)
        elif base == _P_ICON_ID and value:
            result['icon_id'] = value[0]
        elif base == _P_ITEM_ID and len(value) == 1:
            result['item_id'] = value[0]
        elif base == _P_ITEM_ID and len(value) >= 2 and cmd_type in _TEXT_STRING_COMMANDS \
                and not text_seen:
            # Non-compliant card quirk (observed on a real SAT SIM): the
            # Text String carries the Item identifier tag '10' instead of
            # '8D'.  A genuine Item identifier is one byte, so length plus
            # command context disambiguate the two.
            result['text'] = _decode_dcs_text(value)
            result['text_note'] = "text string with non-standard tag '10'"
            text_seen = True
        elif base == _P_NEXT_ACTION and value:
            # TS 102 223 §8.24 — one byte per item (§9.4 coding); '00' and
            # reserved values mean "no next action" and decode to None.
            next_actions = [CAT_COMMAND_TYPES.get(b) for b in value]
            next_actions_hex = value.hex().upper()
        elif base == _P_FILE_LIST and value:
            file_list = [value[i:i + 2].hex().upper() for i in range(0, len(value), 2)]
        elif base == _P_AID and value:
            aid = value.hex().upper()
        elif base == _P_DEVICE_IDS and len(value) >= 2:
            result['device_ids'] = _decode_device_ids(value)
            # TS 102 223 V18.3.0 §8.7 p. 156: destination '21'-'27' is
            # channel 1..7; dst & 0x07 yields the channel identifier.
            if bip_cmd and 0x21 <= value[1] <= 0x27:
                bip['channel'] = value[1] & 0x07
        elif bip_cmd and base == _P_BEARER_DESC:
            # §8.52 p. 178 — first octet is the bearer type; remaining
            # octets are bearer parameters (kept raw when present).
            if value:
                bip['bearer'] = f'0x{value[0]:02X}'
                if len(value) > 1:
                    bip['bearer_raw'] = value.hex().upper()
            else:
                raw_tlv.append({'tag': f'{base:02X}', 'value': value.hex().upper()})
        elif bip_cmd and base == _P_BUFFER_SIZE:
            # §8.55 p. 179 — 2-octet buffer size.
            if len(value) >= 2:
                bip['buffer_size'] = int.from_bytes(value[:2], 'big')
            else:
                raw_tlv.append({'tag': f'{base:02X}', 'value': value.hex().upper()})
        elif bip_cmd and base == _P_NETWORK_ACCESS_NAME:
            apn = _decode_bip_apn(value)
            if apn is not None:
                bip['apn'] = apn
            else:
                raw_tlv.append({'tag': f'{base:02X}', 'value': value.hex().upper()})
        elif bip_cmd and base == _P_OTHER_ADDRESS:
            addr = _decode_bip_other_address(value)
            if addr is not None:
                bip['other_address'] = addr
            else:
                raw_tlv.append({'tag': f'{base:02X}', 'value': value.hex().upper()})
        elif bip_cmd and base == _P_TRANSPORT_LEVEL:
            transport = _decode_bip_transport(value)
            if transport is not None:
                bip['transport'] = transport
            else:
                raw_tlv.append({'tag': f'{base:02X}', 'value': value.hex().upper()})
        elif bip_cmd and base == _P_CHANNEL_DATA:
            # §8.53 p. 179 — binary channel data string.
            bip['channel_data'] = value.hex().upper()
        elif bip_cmd and base == _P_CHANNEL_DATA_LENGTH:
            # §8.54 p. 179 — one octet.
            if len(value) >= 1:
                bip['channel_data_length'] = value[0]
            else:
                raw_tlv.append({'tag': f'{base:02X}', 'value': value.hex().upper()})
        elif bip_cmd and base == _P_CHANNEL_STATUS:
            # §8.56 pp. 179-180 — binary channel status, kept visible.
            raw_tlv.append({'tag': f'{base:02X}', 'value': value.hex().upper()})
        else:
            raw_tlv.append({'tag': f'{base:02X}', 'value': value.hex().upper()})

    if next_actions is not None:
        if len(next_actions) == len(items):
            for item, action in zip(items, next_actions):
                if action:
                    item['next_action'] = action
        else:
            # §8.24 requires X = number of items; keep unexpected lists raw.
            raw_tlv.append({'tag': '18', 'value': next_actions_hex})

    if qualifier is not None:
        q = qualifier
        if cmd_type == 0x22:
            # GET INKEY (TS 102 223 V18.3.0 §6.6.2 p. 81; qualifier bits
            # §8.6 pp. 151-152): b3=1 disables the b1/b2 character-set bits
            # and requests Yes/No; b4 immediate digit response; b8 help.
            result['input'] = {
                'kind': 'get_inkey',
                'alphabet': bool(q & 0x01) and not bool(q & 0x04),
                'digits_only': (not (q & 0x01)) and not bool(q & 0x04),
                'ucs2': bool(q & 0x02) and not bool(q & 0x04),
                'yes_no': bool(q & 0x04),
                'immediate': bool(q & 0x08),
                'help': bool(q & 0x80),
            }
        elif cmd_type == 0x23:
            # GET INPUT (TS 102 223 V18.3.0 §6.6.3 pp. 82-83; qualifier
            # bits §8.6 pp. 151-152): b3 hidden input, b4 SMS packed.
            result['input'] = {
                'kind': 'get_input',
                'alphabet': bool(q & 0x01),
                'digits_only': not bool(q & 0x01),
                'ucs2': bool(q & 0x02),
                'hidden': bool(q & 0x04),
                'packed': bool(q & 0x08),
                'help': bool(q & 0x80),
            }

    if 0xF0 <= cmd_type <= 0xFE:  # TS 102 223 §9.4 — reserved for proprietary use
        result['type'] = f'Proprietary (0x{cmd_type:02X})'
    else:
        result['type'] = CAT_COMMAND_TYPES.get(cmd_type, f'0x{cmd_type:02X}')
    qualifier_desc = _command_qualifier(cmd_type, qualifier)
    if qualifier_desc:
        result['qualifier'] = qualifier_desc
    if file_list:
        result['file_list'] = file_list
    if aid:
        result['aid'] = aid
    if items:
        result['items'] = items
    if bip_cmd:
        result['bip'] = bip
    if raw_tlv:
        result['raw_tlv'] = raw_tlv
    return result


# ──────────────────── TERMINAL PROFILE device characteristics ────────────────────

def _decode_terminal_profile(data):
    """Decode a TERMINAL PROFILE (TS 102 223 §5.2) into device facts.

    Bit numbering per the spec tables: b1 = LSB = first row, so a facility
    at bit b(n) has mask ``1 << (n - 1)``.  Only *declared* capabilities are
    reported — a clear bit is never proof of absence (real 3G devices such
    as the Huawei E173 and Nokia E52 leave the HSDPA bit clear), so no
    "2G" claim is derived from a zero byte 17.

    Inference rules and their caveats: projects/docs/TERMINAL_PROFILE.md.
    """
    if not data:
        return None
    n = len(data)

    def byte(num):
        return data[num - 1] if n >= num else None

    b4, b11, b12, b13 = byte(4), byte(11), byte(12), byte(13)
    b14, b15, b17, b18 = byte(14), byte(15), byte(17), byte(18)
    b21, b22 = byte(21), byte(22)

    result = {'length': n}

    # --- BIP: byte 12 b1 OPEN CHANNEL; byte 13 bearers + channel count ---
    if b12 is not None:
        result['bip'] = bool(b12 & 0x01)
    if b13 is not None:
        result['bip_channels'] = (b13 >> 5) & 0x07
        result['bip_bearers'] = [name for mask, name in (
            (0x01, 'CSD'), (0x02, 'GPRS'), (0x04, 'Bluetooth'),
            (0x08, 'IrDA'), (0x10, 'RS232')) if b13 & mask]

    # --- Radio generation: byte 17 b8 HSDPA (3G), b7 E-UTRAN (4G) ---
    if b17 is not None:
        hsdpa = bool(b17 & 0x80)
        eutran = bool(b17 & 0x40)
        result['hsdpa'] = hsdpa
        result['eutran'] = eutran
        if hsdpa and eutran:
            result['generation'] = '3G/4G'
        elif eutran:
            result['generation'] = '4G'
        elif hsdpa:
            result['generation'] = '3G'
        result['bip_transports'] = [name for mask, name in (
            (0x01, 'TCP client, remote'), (0x02, 'UDP client, remote'),
            (0x04, 'TCP server'), (0x08, 'TCP client, local'),
            (0x10, 'UDP client, local'), (0x20, 'direct channel'))
            if b17 & mask]
    if b22 is not None:
        result['utran_ps'] = bool(b22 & 0x01)

    # --- Standards family: byte 18 b7 IMEISV (3GPP), b5 ESN (CDMA) ---
    if b18 is not None:
        imeisv = bool(b18 & 0x40)
        esn = bool(b18 & 0x10)
        result['imeisv'] = imeisv
        result['esn'] = esn
        if imeisv and esn:
            result['standards'] = '3GPP + CDMA'
        elif imeisv:
            result['standards'] = '3GPP'
        elif esn:
            result['standards'] = 'CDMA (3GPP2)'

    # --- UI facts: byte 11 soft keys; bytes 14/15 screen; byte 21 markup ---
    if b11 is not None:
        result['soft_keys'] = b11
    if b14 is not None:
        result['screen_h'] = b14 & 0x1F
    if b15 is not None:
        result['screen_w'] = b15 & 0x7F
    if b21 is not None:
        result['markup'] = [name for mask, name in (
            (0x01, 'WML'), (0x02, 'XHTML'), (0x04, 'HTML'), (0x08, 'CHTML'))
            if b21 & mask]

    # --- Device class (strict rules, TERMINAL_PROFILE.md §4) ---
    no_display = bool(b14 & 0x20) if b14 is not None else False   # byte 14 b6
    no_keypad = bool(b14 & 0x40) if b14 is not None else False    # byte 14 b7
    if no_display or no_keypad:
        result['device_class'] = 'modem'
        reasons = [name for name, set_ in (
            ('no display', no_display), ('no keypad', no_keypad)) if set_]
        result['class_reason'] = 'declared: ' + ', '.join(reasons)
    else:
        screen_present = bool((result.get('screen_h') or 0)
                              or (result.get('screen_w') or 0))
        soft_keys = result.get('soft_keys')
        menus = True
        if b4 is not None:
            menus = bool(b4 & 0x01) or bool(b4 & 0x20)  # SELECT ITEM / SET UP MENU
        if soft_keys == 0 and not screen_present and not menus:
            result['device_class'] = 'modem'
            result['class_reason'] = 'likely: no soft keys, no screen size, no menus'
        elif screen_present and soft_keys not in (None, 0):
            result['device_class'] = 'handset'
            result['class_reason'] = (f"screen {result.get('screen_h') or 0}"
                                      f"\u00d7{result.get('screen_w') or 0}"
                                      f", soft keys {soft_keys}")

    # --- Era from the profile length (soft signal, TERMINAL_PROFILE.md §3) ---
    if n <= 9:
        result['era'] = 'early/minimal profile'
    elif n <= 20:
        result['era'] = 'classic 2G/3G-era profile'
    elif n <= 28:
        result['era'] = 'transitional-era profile'
    elif n <= 32:
        result['era'] = 'smartphone/BIP-era profile'
    else:
        result['era'] = 'modern LTE/5G-era profile'

    # --- Concise APDU-list description (replaces the raw hex) ---
    parts = []
    if result.get('device_class'):
        parts.append(result['device_class'])
    if result.get('generation'):
        parts.append(result['generation'])
    if result.get('bip') is True:
        parts.append('BIP')
    elif result.get('bip') is False:
        parts.append('no BIP')
    result['summary'] = ' \u00b7 '.join(parts) if parts else f'{n}-byte profile'
    return result


# ──────────────────── TERMINAL CAPABILITY (TS 102 221 §11.1.19) ────────────────────

# The command data is the constructed terminal capability template (tag 'A9').
# Supply voltage class coding per Table 6.1 (same as the ATR class indication);
# the eUICC tag '83' bit meanings per GSMA SGP.22 v2.6 §3.4.2 Table 7.
_TC_SUPPLY_CLASSES = (
    (0x01, 'A'),
    (0x02, 'B'),
    (0x04, 'C'),
    (0x08, 'D'),
    (0x10, 'E'),
)

_TC_EUICC_SGP22_BITS = (
    (0x01, 'LUId'),
    (0x02, 'LPDd'),
    (0x04, 'LDSd'),
    (0x08, 'LUIe (SCWS)'),
)


def _decode_terminal_capability(data):
    """Decode a TERMINAL CAPABILITY command body (TS 102 221 §11.1.19).

    TLV objects inside the template (tag 'A9'):
    '80' terminal power supply, '81' extended logical channels terminal
    support, '82' additional interfaces support, '83'/'84' eUICC-related
    device capabilities (GSMA SGP.22 / SGP.32).  Unknown and private TLV
    objects are preserved as ``raw_tlv``.
    """
    inner = None
    for tag, _length, value in parse_tlv(data):
        if tag == 0xA9:
            inner = value
            break
    if inner is None:
        return None

    result = {}
    raw_tlv = []
    for tag, _length, value in parse_tlv(inner):
        if tag == 0x80:  # terminal power supply (§11.1.19.2.1)
            supply = {
                'class_raw': value[0] if value else None,
                'classes': [name for bit, name in _TC_SUPPLY_CLASSES
                            if value and value[0] & bit],
            }
            if len(value) >= 2:
                supply['max_current_ma'] = value[1]
            if len(value) >= 3:
                supply['clock_raw'] = value[2]
                supply['clock_mhz'] = (None if value[2] == 0xFF
                                       else round(value[2] / 10, 1))
            result['power_supply'] = supply
        elif tag == 0x81:  # extended logical channels (§11.1.19.2.2)
            # Only zero length is defined; a UICC treats any length as zero.
            result['extended_channels'] = True
            if value:
                result['extended_channels_raw'] = value.hex().upper()
        elif tag == 0x82:  # additional interfaces support (§11.1.19.2.3)
            if value:
                result['interfaces'] = ['UICC-CLF'] if value[0] & 0x01 else []
                if len(value) > 1:  # extra bytes are ignored by the UICC
                    result['interfaces_raw'] = value.hex().upper()
        elif tag == 0x83:  # eUICC indications — GSMA SGP.22 (§11.1.19.2.4)
            caps = {'raw': value.hex().upper() if value else ''}
            if value:
                caps['functions'] = [name for bit, name in _TC_EUICC_SGP22_BITS
                                     if value[0] & bit]
            result['euicc_sgp22'] = caps
        elif tag == 0x84:  # eUICC indications — GSMA SGP.32 (raw, no pinned spec)
            result['euicc_sgp32'] = {'raw': value.hex().upper() if value else ''}
        else:
            raw_tlv.append({'tag': f'{tag:02X}', 'value': value.hex().upper()})

    if raw_tlv:
        result['raw_tlv'] = raw_tlv
    return result or None


# ──────────────────── Decode entry point ────────────────────

# ──────────────────── File data decoders (READ/UPDATE) ────────────────────
# These decode the *body* of READ BINARY/RECORD and UPDATE BINARY/RECORD
# commands using the currently selected file (see select_target_fid and the
# server's selection tracking).  Sourced from pySim (TS 51.011 SIM, TS 31.102
# USIM, TS 31.103 ISIM).

# USIM Service Table (TS 31.102 V18.10.0 §4.2.8 pp. 32-36) — service n ↔
# bit (n-1)
UST_SERVICES = {
    1: 'Local Phone Book', 2: 'Fixed Dialling Numbers (FDN)', 3: 'Extension 2',
    4: 'Service Dialling Numbers (SDN)', 5: 'Extension3', 6: 'Barred Dialling Numbers (BDN)',
    7: 'Extension4', 8: 'Outgoing Call Information (OCI and OCT)',
    9: 'Incoming Call Information (ICI and ICT)', 10: 'Short Message Storage (SMS)',
    11: 'Short Message Status Reports (SMSR)', 12: 'Short Message Service Parameters (SMSP)',
    13: 'Advice of Charge (AoC)', 14: 'Capability Configuration Parameters 2 (CCP2)',
    15: 'Cell Broadcast Message Identifier', 16: 'Cell Broadcast Message Identifier Ranges',
    17: 'Group Identifier Level 1', 18: 'Group Identifier Level 2', 19: 'Service Provider Name',
    20: 'User controlled PLMN selector with Access Technology', 21: 'MSISDN', 22: 'Image (IMG)',
    23: 'Support of Localised Service Areas (SoLSA)', 24: 'Enhanced Multi-Level Precedence and Pre-emption Service',
    25: 'Automatic Answer for eMLPP', 26: 'RFU', 27: 'GSM Access', 28: 'Data download via SMS-PP',
    29: 'Data download via SMS-CB', 30: 'Call Control by USIM', 31: 'MO-SMS Control by USIM',
    32: 'RUN AT COMMAND command', 33: 'shall be set to 1', 34: 'Enabled Services Table',
    35: 'APN Control List (ACL)', 36: 'Depersonalisation Control Keys', 37: 'Co-operative Network List',
    38: 'GSM security context', 39: 'CPBCCH Information', 40: 'Investigation Scan', 41: 'MexE',
    42: 'Operator controlled PLMN selector with Access Technology', 43: 'HPLMN selector with Access Technology',
    44: 'Extension 5', 45: 'PLMN Network Name', 46: 'Operator PLMN List', 47: 'Mailbox Dialling Numbers',
    48: 'Message Waiting Indication Status', 49: 'Call Forwarding Indication Status', 50: 'Reserved and shall be ignored',
    51: 'Service Provider Display Information', 52: 'Multimedia Messaging Service (MMS)', 53: 'Extension 8',
    54: 'Call control on GPRS by USIM', 55: 'MMS User Connectivity Parameters',
    56: "Network's indication of alerting in the MS (NIA)", 57: 'VGCS Group Identifier List (EFVGCS and EFVGCSS)',
    58: 'VBS Group Identifier List (EFVBS and EFVBSS)', 59: 'Pseudonym',
    60: 'User Controlled PLMN selector for I-WLAN access', 61: 'Operator Controlled PLMN selector for I-WLAN access',
    62: 'User controlled WSID list', 63: 'Operator controlled WSID list', 64: 'VGCS security', 65: 'VBS security',
    66: 'WLAN Reauthentication Identity', 67: 'Multimedia Messages Storage',
    68: 'Generic Bootstrapping Architecture (GBA)', 69: 'MBMS security',
    70: 'Data download via USSD and USSD application mode', 71: 'Equivalent HPLMN',
    72: 'Additional TERMINAL PROFILE after UICC activation', 73: 'Equivalent HPLMN Presentation Indication',
    74: 'Last RPLMN Selection Indication', 75: 'OMA BCAST Smart Card Profile',
    76: 'GBA-based Local Key Establishment Mechanism', 77: 'Terminal Applications', 78: 'Service Provider Name Icon',
    79: 'PLMN Network Name Icon', 80: 'Connectivity Parameters for USIM IP connections',
    81: 'Home I-WLAN Specific Identifier List', 82: 'I-WLAN Equivalent HPLMN Presentation Indication',
    83: 'I-WLAN HPLMN Priority Indication', 84: 'I-WLAN Last Registered PLMN', 85: 'EPS Mobility Management Information',
    86: 'Allowed CSG Lists and corresponding indications', 87: 'Call control on EPS PDN connection by USIM',
    88: 'HPLMN Direct Access', 89: 'eCall Data', 90: 'Operator CSG Lists and corresponding indications',
    91: 'Support for SM-over-IP', 92: 'Support of CSG Display Control', 93: 'Communication Control for IMS by USIM',
    94: 'Extended Terminal Applications', 95: 'Support of UICC access to IMS',
    96: 'Non-Access Stratum configuration by USIM', 97: 'PWS configuration by USIM', 98: 'RFU',
    99: 'URI support by UICC', 100: 'Extended EARFCN support', 101: 'ProSe', 102: 'USAT Application Pairing',
    103: 'Media Type support', 104: 'IMS call disconnection cause', 105: 'URI support for MO SHORT MESSAGE CONTROL',
    106: 'ePDG configuration Information support', 107: 'ePDG configuration Information configured', 108: 'ACDC support',
    109: 'MCPTT', 110: 'ePDG configuration Information for Emergency Service support',
    111: 'ePDG configuration Information for Emergency Service configured', 112: 'eCall Data over IMS',
    113: 'URI support for SMS-PP DOWNLOAD as defined in 3GPP TS 31.111 [12]', 114: 'From Preferred',
    115: 'IMS configuration data', 116: 'TV configuration', 117: '3GPP PS Data Off',
    118: '3GPP PS Data Off Service List', 119: 'V2X', 120: 'XCAP Configuration Data',
    121: 'EARFCN list for MTC/NB-IOT UEs', 122: '5GS Mobility Management Information', 123: '5G Security Parameters',
    124: 'Subscription identifier privacy support', 125: 'SUCI calculation by the USIM',
    126: 'UAC Access Identities support',
    127: 'Expect control plane-based Steering of Roaming information during initial registration in VPLMN',
    128: 'Call control on PDU Session by USIM', 129: '5GS Operator PLMN List',
    130: 'Support for SUPI of type NSI or GLI or GCI', 131: '3GPP PS Data Off separate Home and Roaming lists',
    132: 'Support for URSP by USIM', 133: '5G Security Parameters extended', 134: 'MuD and MiD configuration data',
    135: 'Support for Trusted non-3GPP access networks by USIM',
    136: 'Support for multiple records of NAS security context storage for multiple registration',
    137: 'Pre-configured CAG information list', 138: 'SOR-CMCI storage in USIM', 139: '5G ProSe',
    140: 'Storage of disaster roaming information in USIM', 141: 'Pre-configured eDRX parameters',
    142: '5G NSWO support', 143: 'PWS configuration for SNPN in USIM',
    144: 'Multiplier Coefficient for Higher Priority PLMN search via NG-RAN satellite access',
    145: 'K_AUSF derivation configuration', 146: 'Network Identifier for SNPN (NID)',
    147: '5MBS UE pre-configuration',
    148: "UE configured for using 'Operator controlled signal threshold per access technology'",
    149: 'A2X', 150: 'IMS Data Channel Indication',
}

# SIM Service Table (TS 51.011)
SST_SERVICES = {
    1: 'CHV1 disable function', 2: 'Abbreviated Dialling Numbers (ADN)', 3: 'Fixed Dialling Numbers (FDN)',
    4: 'Short Message Storage (SMS)', 5: 'Advice of Charge (AoC)', 6: 'Capability Configuration Parameters (CCP)',
    7: 'PLMN selector', 8: 'RFU', 9: 'MSISDN', 10: 'Extension1', 11: 'Extension2', 12: 'SMS Parameters',
    13: 'Last Number Dialled (LND)', 14: 'Cell Broadcast Message Identifier', 15: 'Group Identifier Level 1',
    16: 'Group Identifier Level 2', 17: 'Service Provider Name', 18: 'Service Dialling Numbers (SDN)',
    19: 'Extension3', 20: 'RFU', 21: 'VGCS Group Identifier List (EFVGCS and EFVGCSS)',
    22: 'VBS Group Identifier List (EFVBS and EFVBSS)', 23: 'enhanced Multi-Level Precedence and Pre-emption Service',
    24: 'Automatic Answer for eMLPP', 25: 'Data download via SMS-CB', 26: 'Data download via SMS-PP',
    27: 'Menu selection', 28: 'Call control', 29: 'Proactive SIM', 30: 'Cell Broadcast Message Identifier Ranges',
    31: 'Barred Dialling Numbers (BDN)', 32: 'Extension4', 33: 'De-personalization Control Keys',
    34: 'Co-operative Network List', 35: 'Short Message Status Reports', 36: "Network's indication of alerting in the MS",
    37: 'Mobile Originated Short Message control by SIM', 38: 'GPRS', 39: 'Image (IMG)',
    40: 'SoLSA (Support of Local Service Area)', 41: 'USSD string data object supported in Call Control',
    42: 'RUN AT COMMAND command', 43: 'User controlled PLMN Selector with Access Technology',
    44: 'Operator controlled PLMN Selector with Access Technology', 45: 'HPLMN Selector with Access Technology',
    46: 'CPBCCH Information', 47: 'Investigation Scan', 48: 'Extended Capability Configuration Parameters',
    49: 'MExE', 50: 'Reserved and shall be ignored', 51: 'PLMN Network Name', 52: 'Operator PLMN List',
    53: 'Mailbox Dialling Numbers', 54: 'Message Waiting Indication Status', 55: 'Call Forwarding Indication Status',
    56: 'Service Provider Display Information', 57: 'Multimedia Messaging Service (MMS)', 58: 'Extension 8',
    59: 'MMS User Connectivity Parameters',
}

# ISIM Service Table (TS 31.103)
IST_SERVICES = {
    1: 'P-CSCF address', 2: 'Generic Bootstrapping Architecture (GBA)', 3: 'HTTP Digest',
    4: 'GBA-based Local Key Establishment Mechanism', 5: 'Support of P-CSCF discovery for IMS Local Break Out',
    6: 'Short Message Storage (SMS)', 7: 'Short Message Status Reports (SMSR)',
    8: 'Support for SM-over-IP including data download via SMS-PP as defined in TS 31.111 [31]',
    9: 'Communication Control for IMS by ISIM', 10: 'Support of UICC access to IMS', 11: 'URI support by UICC',
    12: 'Media Type support', 13: 'IMS call disconnection cause', 14: 'URI support for MO SHORT MESSAGE CONTROL',
    15: 'MCPTT', 16: 'URI support for SMS-PP DOWNLOAD as defined in 3GPP TS 31.111 [31]', 17: 'From Preferred',
    18: 'IMS configuration data', 19: 'XCAP Configuration Data', 20: 'WebRTC URI',
    21: 'MuD and MiD configuration data', 22: 'IMS Data Channel indication',
}

# Enabled Services Table (TS 31.102 §4.2.47 pp. 65-66): the enabled subset
# of the USIM services.
EST_SERVICES = {
    1: 'Fixed Dialling Numbers (FDN)',
    2: 'Barred Dialling Numbers (BDN)',
    3: 'APN Control List (ACL)',
}

# TS 51.011 V4.15.0 §10.3.19 pp. 50-51 — EFPhase (6FAE) codings.
_PHASE_NAMES = {0x00: 'phase 1', 0x02: 'phase 2',
                0x03: 'phase 2 and PROFILE DOWNLOAD required'}


def _decode_service_table(raw, table):
    flags = []
    for i, b in enumerate(raw):
        for bit in range(8):
            if b & (1 << bit):
                n = i * 8 + bit + 1
                flags.append({'n': n, 'name': table.get(n)})
    return {'services': flags}


def _decode_sst(raw, p1=None):
    """SIM Service Table (TS 51.011 §10.3.7 pp. 40-41): two bits per
    service, four services per byte.  The first bit of each pair
    (b1/b3/b5/b7) is allocated, the second (b2/b4/b6/b8) activated."""
    services = []
    for i, b in enumerate(raw):
        for pair in range(4):
            n = i * 4 + pair + 1
            allocated = bool(b & (1 << (pair * 2)))
            # TS 51.011 §10.3.7 p. 41: when the first bit is 0 (service not
            # allocated), the second bit has no meaning.
            activated = allocated and bool(b & (1 << (pair * 2 + 1)))
            if allocated or bool(b & (1 << (pair * 2 + 1))):
                services.append({
                    'n': n,
                    'name': SST_SERVICES.get(n, 'RFU'),
                    'allocated': allocated,
                    'activated': activated,
                })
    return {'services': services}


def _decode_imsi(raw, p1=None):
    if not raw or all(b == 0xff for b in raw):
        return {'empty': True}
    if len(raw) <= 2:  # 6F07 is also the ISIM Service Table (IST)
        return _decode_service_table(raw, IST_SERVICES)
    digits = _swap_nibbles(raw[1:].hex()).rstrip('fF')
    # First nibble is the mobile-identity type (001) + parity indicator
    # (TS 24.008), not an IMSI digit.
    if digits:
        digits = digits[1:]
    return {'imsi': digits or None}


def _decode_iccid(raw, p1=None):
    if not raw or all(b == 0xff for b in raw):
        return {'empty': True}
    digits = _swap_nibbles(raw.hex()).rstrip('fF')
    return {'iccid': digits or None}


def _decode_li(raw, p1=None):
    """EF_LI / EF_PL — 2-letter ISO 639 language codes."""
    codes = []
    for i in range(0, len(raw) - 1, 2):
        pair = raw[i:i + 2]
        if pair == b'\xff\xff':
            continue
        try:
            c = pair.decode('ascii')
        except UnicodeDecodeError:
            continue
        if c.isalpha():
            codes.append(c)
    return {'languages': codes}


def _looks_like_ber_tlv(data):
    """Heuristic: does *data* look like a BER-TLV rather than Annex-A text?

    Annex-A UCS2 prefixes are 0x80/0x81/0x82, so those are excluded; other
    0x83-0xBF leading bytes are treated as BER-TLV tags if their length
    field is consistent with the data length.
    """
    if len(data) < 2:
        return False
    if data[0] in (0x80, 0x81, 0x82):
        return False
    if not (0x80 <= data[0] <= 0xBF):
        return False
    length = data[1]
    if length & 0x80:
        num = length & 0x7F
        if num == 0 or 2 + num > len(data):
            return False
        length = int.from_bytes(data[2:2 + num], 'big')
        header = 2 + num
    else:
        header = 2
    return header + length >= len(data) - 1


def _decode_adn(raw, p1=None, layout=14):
    """ADN-format record: alpha + len_bcd + TON/NPI + number + CCP + ext1.

    *layout* 15 is the EF.BDN layout (TS 51.011 §10.5.13 p. 101): the
    X+14 byte is the EXT4 record identifier and X+15 the Comparison Method
    Pointer to EF.CMI (kept as ``cmi`` when not 0xFF).
    """
    L = 15 if layout == 15 else 14
    if not raw or all(b == 0xff for b in raw):
        return {'empty': True}
    if len(raw) < L:
        return {'raw': raw.hex().upper()}
    alpha = raw[:-L].rstrip(b'\xff')
    # If the alpha is not text (e.g. BER-TLV), show raw hex instead.
    if alpha and _looks_like_ber_tlv(alpha):
        return {'raw': raw.hex().upper()}
    name = _decode_annex_a(alpha) if alpha else ''
    base = len(raw) - L
    number = _decode_bcd_address(raw[base + 1:base + 12])
    ccp = raw[base + 12]
    ext1 = raw[base + 13]
    out = {'name': name, 'number': number}
    if ccp != 0xff:
        out['ccp'] = ccp
    if ext1 != 0xff:
        out['ext1'] = ext1
    if L == 15 and raw[base + 14] != 0xff:
        out['cmi'] = raw[base + 14]
    return out


def _decode_call_info(raw, layout, with_status):
    """Shared EF.ICI / EF.OCI call-record decoder (TS 31.102 V18.10.0).

    EF.ICI (6F80) is X+28 bytes (§4.2.33 pp. 54-58) and EF.OCI (6F81) is
    X+27 bytes (§4.2.34 p. 58), the same layout without the call-status
    byte: alpha (EF.ADN coding), length of BCD number contents, TON/NPI,
    10-byte number/SSC, CCP2 id, EXT5 id, 7-byte extended-BCD call
    date/time, 3-byte big-endian duration in seconds, optional call
    status (b1: 0 answered / 1 not answered) and a 3-byte phone-book link
    (b1 of byte 1: 0 global DF.TELECOM / 1 local USIM-specific, then
    EF.PBR record number, EF.ADN record number; FFFFFF = no link).
    """
    if not raw or all(b == 0xff for b in raw):
        return {'empty': True}
    if len(raw) < layout:
        return {'raw': raw.hex().upper()}
    x = len(raw) - layout
    alpha = raw[:x].rstrip(b'\xff')
    if alpha and _looks_like_ber_tlv(alpha):
        return {'raw': raw.hex().upper()}
    name = _decode_annex_a(alpha) if alpha else ''
    number = _decode_bcd_address(raw[x + 1:x + 12])
    out = {'name': name, 'number': number}
    if raw[x + 12] != 0xff:
        out['ccp2'] = raw[x + 12]
    if raw[x + 13] != 0xff:
        out['ext5'] = raw[x + 13]
    dt_raw = raw[x + 14:x + 21]
    if all(b == 0xff for b in dt_raw):
        out['date_time'] = None
    else:
        dt = _decode_datetime(dt_raw)
        out['date_time'] = dt if dt else dt_raw.hex().upper()
    dur_raw = raw[x + 21:x + 24]
    if all(b == 0xff for b in dur_raw):
        out['duration'] = None
    else:
        out['duration'] = int.from_bytes(dur_raw, 'big')
    if with_status:
        out['status'] = ('not answered' if raw[x + 24] & 0x01
                         else 'answered')
        link = raw[x + 25:x + 28]
    else:
        link = raw[x + 24:x + 27]
    if link != b'\xff\xff\xff':
        out['link_book'] = 'local' if link[0] & 0x01 else 'global'
        out['link_pbr'] = None if link[1] == 0xff else link[1]
        out['link_adn'] = None if link[2] == 0xff else link[2]
    return out


def _decode_ici(raw, p1=None):
    """EF.ICI (6F80) incoming-call record, TS 31.102 §4.2.33."""
    return _decode_call_info(raw, 28, True)


def _decode_oci(raw, p1=None):
    """EF.OCI (6F81) outgoing-call record, TS 31.102 §4.2.34."""
    return _decode_call_info(raw, 27, False)


def _decode_sms_rec(raw, p1=None):
    """EF_SMS record (TS 51.011 §10.5.3): status byte + SMSC address + TPDU."""
    if not raw or all(b == 0xff for b in raw):
        return {'empty': True}
    s = raw[0]
    if s & 0x01 == 0x00:
        direction, status = None, 'free space'
    elif s & 0x07 == 0x01:
        direction, status = 'MT', 'message read'
    elif s & 0x07 == 0x03:
        direction, status = 'MT', 'message to be read'
    elif s & 0x07 == 0x07:
        direction, status = 'MO', 'message to be sent'
    elif s & 0x1f == 0x05:
        direction, status = 'MO', 'sent (status not requested)'
    elif s & 0x1f == 0x0d:
        direction, status = 'MO', 'sent (status requested, not received)'
    elif s & 0x1f == 0x15:
        direction, status = 'MO', 'sent (status received, not stored)'
    elif s & 0x1f == 0x1d:
        direction, status = 'MO', 'sent (status received, stored)'
    else:
        direction, status = None, 'RFU'
    out = {'direction': direction, 'status': status}
    remainder = raw[1:]
    # Skip the TS-Service-Centre-Address: 1 length octet + that many octets.
    if remainder:
        sc_len = remainder[0]
        i = 1 + sc_len
        tpdu_bytes = remainder[i:].rstrip(b'\xff')
        if tpdu_bytes:
            tpdu_dir = {'MT': 'mt', 'MO': 'mo'}.get(direction)
            out['tpdu'] = _decode_sm_tpdu(tpdu_bytes, direction=tpdu_dir)
    return out


def _decode_plmn_list(raw, p1=None):
    entries = []
    for i in range(0, len(raw), 3):
        chunk = raw[i:i + 3]
        if len(chunk) < 3 or all(b == 0xff for b in chunk):
            break
        plmn = _decode_plmn(chunk)
        if plmn:
            entries.append(plmn)
    return {'plmns': entries}


def _decode_fplmn(raw, p1=None):
    """EF.FPLMN (TS 31.102 §4.2.16 pp. 40-41 / TS 51.011 §10.3.16):
    3-byte PLMN entries; an all-FF slot anywhere is skipped, not a
    terminator (the list may have holes)."""
    entries = []
    for i in range(0, len(raw) - 2, 3):
        chunk = raw[i:i + 3]
        if all(b == 0xff for b in chunk):
            continue
        plmn = _decode_plmn(chunk)
        if plmn:
            entries.append(plmn)
    return {'plmns': entries}


def _decode_hpplmn(raw, p1=None):
    """EF.HPPLMN (TS 31.102 §4.2.6 pp. 29-30): 1-byte time-interval
    multiplier (the scale depends on the radio technology)."""
    if not raw:
        return {'raw': raw.hex().upper()}
    return {'interval': f'0x{raw[0]:02X}'}


def _decode_plmn_wact(raw, p1=None):
    """PLMN selector with Access Technology (TS 51.011 §10.3.35): 5-byte entries.

    Each entry: 3-byte PLMN + 2-byte access technology bitmask.
    """
    entries = []
    for i in range(0, len(raw) - 4, 5):
        chunk = raw[i:i + 5]
        if len(chunk) < 5:
            break
        plmn_bytes = chunk[:3]
        if all(b == 0xff for b in plmn_bytes):
            break
        plmn = _decode_plmn(plmn_bytes)
        if not plmn:
            continue
        act = (chunk[3] << 8) | chunk[4]
        techs = _decode_plmn_act(act)
        plmn['access_tech'] = ', '.join(techs) if techs else f'0x{act:04X}'
        entries.append(plmn)
    return {'plmns': entries}


def _decode_plmn_act(u16):
    """Decode the 2-byte access-technology field (TS 31.102 §4.2.5)."""
    techs = set()
    if u16 & 0x8000:
        techs.add('UTRAN')
    if u16 & 0x0800:
        techs.add('NG-RAN')
    if u16 & 0x0040:
        techs.add('GSM COMPACT')
    if u16 & 0x0020:
        techs.add('cdma2000 HRPD')
    if u16 & 0x0010:
        techs.add('cdma2000 1xRTT')
    e = u16 & 0x7000
    if e in (0x4000, 0x7000):
        techs.add('E-UTRAN WB-S1')
        techs.add('E-UTRAN NB-S1')
    elif e == 0x5000:
        techs.add('E-UTRAN NB-S1')
    elif e == 0x6000:
        techs.add('E-UTRAN WB-S1')
    g = u16 & 0x008C
    # TS 31.102 §4.2.5 Table 4.2.5.2 pp. 28-29: EC-GSM-IoT only is b8,
    # b4 and b3 set -> second octet 0x88 (the old 0x86 was wrong).
    if g in (0x0080, 0x008C):
        techs.add('GSM')
        techs.add('EC-GSM-IoT')
    elif g == 0x0084:
        techs.add('GSM')
    elif g == 0x0088:
        techs.add('EC-GSM-IoT')
    return sorted(techs)


def _decode_dir(raw, p1=None):
    """EF_DIR record: application template(s) — AID (4F) + label (50)
    + optional EAP discretionary template (73, TS 102 310)."""
    apps = []
    for tag, _length, value in parse_tlv(raw):
        if tag != 0x61:
            continue
        app = {}
        for t2, _l2, v2 in parse_tlv(value):
            if t2 == 0x4F:
                app['aid'] = v2.hex().upper()
            elif t2 == 0x50:
                label = _decode_annex_a(v2)
                if label:
                    app['label'] = label
            elif t2 == 0x73:
                eap = _decode_eap_template(v2)
                if eap:
                    app['eap'] = eap
        if app:
            apps.append(app)
    return {'applications': apps} if apps else {'raw': raw.hex().upper()}


# IANA EAP method types seen in TS 102 310 EF_DIR entries.
_EAP_TYPES = {
    18: 'EAP-SIM',
    23: 'EAP-AKA',
    50: 'EAP-AKA\'',
}


def _decode_eap_template(value):
    """TS 102 310 §5.2: 73 → A0 { 80 EAP types, 81 DF FIDs, 82 label }."""
    for t2, _l2, v2 in parse_tlv(value):
        if t2 != 0xA0:
            continue
        eap = {}
        for t3, _l3, v3 in parse_tlv(v2):
            if t3 == 0x80:
                eap['eap_types'] = [_EAP_TYPES.get(b, b) for b in v3]
            elif t3 == 0x81:
                eap['dfs'] = [v3[i:i + 2].hex() for i in range(0, len(v3), 2)]
            elif t3 == 0x82:
                eap['label'] = v3.decode('ascii', 'replace')
        return eap
    return {}


# ISO/IEC 7816-4:2005 §5.4.3.2 Tables 21-23 (AM_DO / SC_DO coding),
# TS 102 221 §9.2.4/.6/.7 (ARC/ARR access rules); INCREASE/RESIZE ride the
# AM_DO 0x84 form per TS 102 221 §11.1.8 / TS 102 222 §6.10.1.
_FCP_ARR_AM_BITS = (
    (0x40, 'DELETE (self)'),
    (0x20, 'TERMINATE EF / TERMINATE DF'),
    (0x10, 'ACTIVATE'),
    (0x08, 'DEACTIVATE'),
    (0x04, 'WRITE/APPEND (EF) / CREATE FILE DF (DF)'),
    (0x02, 'UPDATE/ERASE (EF) / CREATE FILE EF (DF)'),
    (0x01, 'READ/SEARCH (EF) / DELETE FILE child (DF)'),
)


def _arr_am_label(am):
    """Access-mode bit label (ISO/IEC 7816-4:2005 §5.4.3.2 Table 21;
    TS 102 221 §9.2.4): bits 7-4 are proprietary when b8 is set."""
    if am & 0x80:
        low = [label for bit, label in _FCP_ARR_AM_BITS
               if (bit & 0x07) and (am & bit)]
        return 'bits 7-4 proprietary' + (
            ' + ' + ' + '.join(low) if low else '')
    ops = [label for bit, label in _FCP_ARR_AM_BITS if am & bit]
    return ' + '.join(ops) if ops else 'no operations'


def _arr_am_do(tag, value):
    """One AM_DO rule label, or None for an SC_DO (ISO/IEC 7816-4:2005
    §5.4.3.2 Table 21; INCREASE/RESIZE per TS 102 221 §11.1.8 and
    TS 102 222 §6.10.1)."""
    if tag == 0x80 and value:
        return f'AM 0x{value.hex().upper()} ({_arr_am_label(value[0])})'
    if tag == 0x84:
        ins = value[-1] if value else 0
        if ins == 0x32:
            return 'INCREASE (AM_DO 0x84, INS 0x32)'
        if ins == 0xD4:
            return 'RESIZE FILE (AM_DO 0x84, INS 0xD4)'
        return f'AM_DO 0x84 (INS 0x{ins:02X})'
    if 0x81 <= tag <= 0x8F:
        return f'command description 0x{tag:02X} ({value.hex().upper()})'
    if tag == 0x9C:
        return f'proprietary state machine ({value.hex().upper()})'
    return None


def _arr_sc(tag, value):
    """One SC_DO condition label (ISO/IEC 7816-4:2005 §5.4.3.2 Table 23;
    TS 102 221 §9.2.7 Annex E.3).

    A7 (NOT) is defined by ISO/IEC 7816-4; TS 102 222 §6.10.1 / TS 102 221
    §9.2.4 explicitly name only the OR (A0) and AND (AF) templates, so the
    A7 label says ``NOT (ISO 7816-4)`` rather than overclaiming UICC text."""
    if tag == 0x90:
        return 'always'
    if tag == 0x97:
        return 'never'
    if tag == 0x9E:
        return 'security condition 0x' + value.hex().upper()
    if tag == 0xA4:
        ref = None
        uq = None
        for t, _length, v in parse_tlv(value):
            if t == 0x83 and v:
                ref = v[0]
            elif t == 0x95 and v:
                uq = v[0]
        s = 'PIN' if ref is None else PIN_KEY_REFS.get(
            ref, f'key ref 0x{ref:02X}')
        if uq is None:
            s += ' (verify)'
        elif uq == 0x00:
            s += ' (verification not used)'
        elif uq & 0x08:
            s += ' (verify)'
        else:
            s += f' (usage 0x{uq:02X})'
        return s
    if tag in (0xB4, 0xB6, 0xB8):
        return f'SM CRT 0x{tag:02X}'
    if tag == 0xA0:
        return '(' + ' OR '.join(_arr_sc(t, v)
                                 for t, _length, v in parse_tlv(value)) + ')'
    if tag == 0xAF:
        return '(' + ' AND '.join(_arr_sc(t, v)
                                  for t, _length, v in parse_tlv(value)) + ')'
    if tag == 0xA7:
        # ISO/IEC 7816-4:2005 Table 23 p. 26: A7 contains security condition
        # data objects (plural); keep every nested condition visible.
        inner = parse_tlv(value)
        if not inner:
            return f'0x{tag:02X} {value.hex().upper()}'
        inner_txt = ', '.join(_arr_sc(t, v) for t, _length, v in inner)
        return f'NOT (ISO 7816-4) ({inner_txt})'
    return f'0x{tag:02X} {value.hex().upper()}'


def _decode_arr(raw, p1=None):
    """EF.ARR records: AM_DO + SC_DO sequences in the expanded format
    (ISO/IEC 7816-4:2005 §5.4.3.2 Tables 21-23; TS 102 221 §9.2.4/.6/.7).

    The raw ``rules`` list (tag + hex) is preserved; ``decoded_rules``
    carries the structured access-rule strings.  SC_DOs after one AM_DO
    without an OR template all have to be fulfilled (AND)."""
    entries = []
    decoded = []
    for tag, _length, value in parse_tlv(raw):
        entries.append({'tag': f'0x{tag:02X}', 'hex': value.hex().upper()})
        am = _arr_am_do(tag, value)
        if am is not None:
            decoded.append({'am': am, 'scs': []})
            continue
        sc = _arr_sc(tag, value)
        if not decoded:
            decoded.append({'am': '(no AM_DO)', 'scs': []})
        decoded[-1]['scs'].append(sc)
    if not entries:
        return {'raw': raw.hex().upper()}
    return {
        'rules': entries,
        'decoded_rules': [
            r['am'] + (': ' + ' AND '.join(r['scs']) if r['scs'] else '')
            for r in decoded
        ],
    }


def _decode_pnn_text(value):
    """Decode a TS 24.008 §10.5.3.5a pp. 535-537 (TS 31.102 §4.2.58 pp.
    73-74) Network Name: coding=(dcs>>4)&7, spare=dcs&7.

    Coding 1 is UCS-2 (null-terminated); coding 0 is GSM 7-bit default
    alphabet — a non-zero spare count gives the exact septet count
    ``(len(data)*8 - spare)//7``; with no spare information the all-low-bytes
    heuristic distinguishes unpacked octets from packed septets.
    """
    if len(value) < 2:
        return ''
    dcs = value[0]
    coding = (dcs >> 4) & 0x07
    spare = dcs & 0x07
    data = value[1:].rstrip(b'\xff')
    if coding == 1:  # UCS2
        null = data.find(b'\x00\x00')
        if null != -1:
            data = data[:null]
        return data.decode('utf-16-be', 'replace')
    if coding == 0:  # GSM 7-bit default alphabet
        bits = len(data) * 8
        if spare > 0:
            return _decode_gsm7(data, max(0, (bits - spare) // 7))
        if all(b < 0x80 for b in data):
            return _decode_gsm7_octets(data)
        return _decode_gsm7(data, bits // 7)
    return ''


def _decode_pnn(raw, p1=None):
    if not raw or all(b == 0xff for b in raw):
        return {'empty': True}
    names = {}
    for tag, _length, value in parse_tlv(raw):
        if tag == 0x43:
            names['full'] = _decode_pnn_text(value)
        elif tag == 0x45:
            names['short'] = _decode_pnn_text(value)
    return names or {'raw': raw.hex().upper()}


def _decode_cbmi(raw, p1=None):
    ids = []
    for i in range(0, len(raw) - 1, 2):
        v = (raw[i] << 8) | raw[i + 1]
        if v == 0xffff:
            continue
        ids.append(v)
    return {'message_ids': ids}


def _decode_cbmir(raw, p1=None):
    """EF_CBMIR (§10.3.28): 4-byte ranges [msg-id low(2) + high(2)], 4n B."""
    ranges = []
    for i in range(0, len(raw) - 3, 4):
        rec = raw[i:i + 4]
        if all(b == 0xff for b in rec):
            continue
        low = (rec[0] << 8) | rec[1]
        high = (rec[2] << 8) | rec[3]
        ranges.append([low, high])
    if not ranges:
        return {'raw': raw.hex().upper()}
    return {'ranges': ranges if len(ranges) > 1 else ranges[0]}


# TS 24.008 §10.5.4.33 Table 10.5.135d p. 599 — Emergency Service Category.
_ECC_CATEGORIES = (
    (0x01, 'police'),
    (0x02, 'ambulance'),
    (0x04, 'fire brigade'),
    (0x08, 'marine guard'),
    (0x10, 'mountain rescue'),
    (0x20, 'manual eCall'),
    (0x40, 'automatic eCall'),
)


def _ecc_category(cat):
    kinds = [name for bit, name in _ECC_CATEGORIES if cat & bit]
    return ', '.join(kinds) if kinds else f'0x{cat:02X}'


def _decode_ecc_sim(raw, p1=None):
    """EF.ECC in DF.GSM (TS 51.011 §10.3.27 pp. 58-59): transparent
    3-byte emergency call codes, up to 6 digits packed nibble-wise
    (digit 1 in the low nibble of byte 1, digit 2 in the high nibble, …)
    with unused nibbles F.  There is no emergency category byte."""
    if not raw or all(b == 0xff for b in raw):
        return {'empty': True}
    nums = []
    for i in range(0, len(raw) - 2, 3):
        rec = raw[i:i + 3]
        if all(b == 0xff for b in rec):
            continue
        digits = _swap_nibbles(rec.hex()).rstrip('fF')
        nums.append(digits or None)
    if not nums:
        return {'raw': raw.hex().upper()}
    if len(nums) == 1:
        return {'number': nums[0]}
    return {'numbers': nums}


def _decode_ecc_usim(raw, p1=None):
    """EF.ECC in ADF.USIM (TS 31.102 §4.2.21 p. 45; TS 24.008 §10.5.4.33
    Table 10.5.135d p. 599): linear-fixed X+4 record — 3-byte emergency
    call code (same nibble packing, unused nibbles F), optional alpha
    (bytes 4..X+3, TS 102 221 Annex A) and the category byte
    (0x01 police, 0x02 ambulance, 0x04 fire brigade, 0x08 marine guard,
    0x10 mountain rescue, 0x20 manual eCall, 0x40 automatic eCall)."""
    if not raw or all(b == 0xff for b in raw):
        return {'empty': True}
    if len(raw) < 4:
        return {'raw': raw.hex().upper()}
    if all(b == 0xff for b in raw[:3]):
        return {'empty': True}
    out = {
        'code': _swap_nibbles(raw[:3].hex()).rstrip('fF'),
        'category': _ecc_category(raw[-1]),
    }
    alpha = _decode_annex_a(raw[3:-1].rstrip(b'\xff'))
    if alpha:
        out['alpha'] = alpha
    return out


# Back-compat alias: the historical global 6FB7 decoder is the DF.GSM form.
_decode_ecc = _decode_ecc_sim


def _decode_kc(raw, p1=None):
    """EF_Kc / EF_KcGPRS (UICC_FILES §10.3.3): Kc(8) + Kc/KSI byte
    (b8-b5 ciphering key sequence number, b4-b1 RFU)."""
    if all(b == 0xff for b in raw):
        return {'empty': True}
    out = {'kc': raw[:8].hex().upper()} if len(raw) >= 8 else {}
    if len(raw) >= 9:
        out['ksi'] = (raw[8] >> 4) & 0x0F
    return out or {'raw': raw.hex().upper()}


def _decode_opl(raw, p1=None):
    """EF_OPL (§10.3.42): PLMN(3, 'D' = wild) + LAC range(2+2) + PNN rec(1)."""
    if all(b == 0xff for b in raw):
        return {'empty': True}
    recs = []
    for i in range(0, len(raw) - 7, 8):
        rec = raw[i:i + 8]
        if all(b == 0xff for b in rec):
            continue
        plmn = _decode_plmn(rec[:3]) or {}
        lac_lo = rec[3:5].hex().upper()
        lac_hi = rec[5:7].hex().upper()
        recs.append({
            'mcc': plmn.get('mcc'), 'mnc': plmn.get('mnc'),
            'lac_range': [lac_lo, lac_hi],
            'pnn_record': rec[7],
        })
    if not recs:
        return {'raw': raw.hex().upper()}
    return recs[0] if len(recs) == 1 else {'records': recs}


def _decode_ext1(raw, p1=None):
    """EXT records (§10.5.10): len(1) + BCD(10) + CCP(1) + EXT(1)."""
    if all(b == 0xff for b in raw):
        return {'empty': True}
    n = raw[0]
    digits = _swap_nibbles(raw[1:11].hex())[:n * 2].rstrip('fF') if n else ''
    return {
        'number': digits or None,
        'ccp': None if raw[11] == 0xff else raw[11],
        'ext': None if raw[12] == 0xff else raw[12],
    }


# TS 51.011 §10.3.18 pp. 49-50 / TS 31.102 §4.2.18 pp. 42-44 /
# TS 31.103 §4.2.5 pp. 14-15 — EF.AD operation-mode byte (whole byte).
_AD_OP_MODES = {
    0x00: 'normal operation',
    0x80: 'type approval',
    0x01: 'normal operation + specific facilities',
    0x81: 'type approval + specific facilities',
    0x02: 'maintenance (off line)',
    0x04: 'cell test operation',
}


def _decode_ad(raw, p1=None, variant='usim'):
    """EF.AD (TS 51.011 §10.3.18 pp. 49-50; TS 31.102 §4.2.18 pp. 42-44;
    TS 31.103 §4.2.5 pp. 14-15): whole-byte operation-mode enum, bytes 2-3
    additional info and byte 4 MNC length.

    *variant* selects the file form: 'sim' makes byte 4 optional (only when
    present and not 0xFF), 'usim' makes it mandatory when the file has at
    least 4 bytes, and 'isim' has no MNC-length byte (bytes >= 4 ignored).
    """
    if all(b == 0xff for b in raw):
        return {'empty': True}
    if not raw:
        return {'raw': raw.hex().upper()}
    op = raw[0]
    out = {'op_mode': _AD_OP_MODES.get(op, f'0x{op:02X}')}
    if len(raw) >= 3:
        out['additional_info'] = raw[1:3].hex().upper()
    if variant == 'sim':
        if len(raw) >= 4 and raw[3] != 0xff:
            out['mnc_length'] = raw[3]
    elif variant == 'usim':
        if len(raw) >= 4:
            out['mnc_length'] = raw[3]
    return out


def _decode_acl(raw, p1=None):
    """EF_ACL (§4.2.48): APN count byte + 'DD'-tagged APN TLVs."""
    if all(b == 0xff for b in raw):
        return {'empty': True}
    apns = []
    for tag, _length, value in parse_tlv(raw[1:]):
        if tag == 0xDD:
            apns.append(value.decode('ascii', 'replace') if value else
                        '(network provided)')
    return {'apns': apns} if apns else {'raw': raw.hex().upper()}


def _decode_smsp_da(slot):
    """SMSP TP-DA field: length = useful semi-octets/digits, then TON/NPI
    and ceil(len/2) BCD octets (TS 23.040 §9.1.2.5 p. 47)."""
    if not slot:
        return ''
    n = slot[0]
    if n in (0x00, 0xff):
        return ''
    octets = min(10, (n + 1) // 2)
    ton_npi = slot[1] if len(slot) > 1 else 0
    digits = slot[2:2 + octets]
    return _decode_bcd_address(bytes([ton_npi]) + digits)


def _decode_smsp_sca(slot):
    """SMSP SCA field: the length octet counts the following content octets
    (TON/NPI included); 0/FF is an empty/default SMSC (TS 24.011
    §8.2.5.2 p. 41)."""
    if not slot:
        return ''
    n = slot[0]
    if n in (0x00, 0xff):
        return ''
    content = slot[1:1 + n]
    if not content:
        return ''
    return _decode_bcd_address(content)


def _decode_smsp(raw, p1=None):
    """EF.SMSP (TS 31.102 §4.2.27 pp. 50-52 / TS 51.011 §10.5.6): alpha(Y)
    + parameter indicators + TP-DA(12) + SCA(12) + PID/DCS/VP.

    Parameter indicator bits 1..5 (1 = absent) are TP-DA, SCA, PID, DCS
    and VP respectively; bits 6..8 are reserved.
    """
    if all(b == 0xff for b in raw):
        return {'empty': True}
    if len(raw) < 28:
        return {'raw': raw.hex().upper()}
    y = len(raw) - 28
    out = {}
    alpha = _decode_annex_a(raw[:y].rstrip(b'\xff'))
    if alpha:
        out['alpha'] = alpha
    pi = raw[y]
    out['param_indicators'] = f'0x{pi:02X}'
    if not (pi & 0x01):
        out['tp_da'] = _decode_smsp_da(raw[y + 1:y + 13])
    if not (pi & 0x02):
        out['sca'] = _decode_smsp_sca(raw[y + 13:y + 25])
    if not (pi & 0x04):
        out['tp_pid'] = f'0x{raw[y + 25]:02X}'
    if not (pi & 0x08):
        out['tp_dcs'] = f'0x{raw[y + 26]:02X}'
    if not (pi & 0x10):
        out['tp_vp'] = f'0x{raw[y + 27]:02X}'
    return out


def _decode_spdi(raw, p1=None):
    """EF_SPDI (§4.2.66): 'A3' container (or bare '80' value tags) with
    3-byte PLMN records — same shape as EF_PLMNwAcT for _file_summary."""
    if all(b == 0xff for b in raw):
        return {'empty': True}
    plmns = []

    def collect(value):
        for i in range(0, len(value) - 2, 3):
            plmn = _decode_plmn(value[i:i + 3])
            if plmn and plmn not in plmns:
                plmns.append(plmn)

    for tag, _length, value in parse_tlv(raw):
        if tag == 0xA3:
            got = False
            for t2, _l2, v2 in parse_tlv(value):
                if t2 == 0x80:
                    collect(v2)
                    got = True
            if not got:
                collect(value)  # bare records inside A3
        elif tag == 0x80:
            collect(value)
    if not plmns:
        return {'raw': raw.hex().upper()}
    return {'plmns': plmns}


def _decode_spn(raw, p1=None):
    """EF.SPN (TS 31.102 §4.2.12 p. 38 / TS 51.011 §10.3.11 p. 44):
    display-condition byte + text.

    B1 controls display of the registered PLMN name when the registered
    PLMN is HPLMN or in EF.SPDI; B2 controls display of the service
    provider name when it is neither HPLMN nor in EF.SPDI (B2=0 required,
    B2=1 not required).  The list is EF.SPDI, not EF.OPLMNwAcT.
    """
    if len(raw) < 2:
        return {'raw': raw.hex().upper()}
    cond = raw[0]
    text = _decode_annex_a(raw[1:].rstrip(b'\xff'))
    out = {
        'display_condition': f'0x{cond:02X}',
        'display_registered_plmn_in_hplmn_or_spdi': bool(cond & 0x01),
        'display_spn_when_not_hplmn_or_spdi': not bool(cond & 0x02),
    }
    if text:
        out['name'] = text
    return out


def _decode_loci(raw, p1=None):
    # EF_LOCI (TS 31.102 §4.2.16): TMSI 4 + LAI 5 + TMSI_TIME 1 + update status 1 = 11 bytes.
    if len(raw) < 11:
        return {'raw': raw.hex().upper()}
    tmsi = raw[0:4]
    lai = raw[4:9]
    plmn = _decode_plmn(lai[:3]) or {}
    return {
        'tmsi': None if all(b == 0xff for b in tmsi) else tmsi.hex().upper(),
        'mcc': plmn.get('mcc'), 'mnc': plmn.get('mnc'),
        'lac': '0x' + lai[3:5].hex().upper(),
        'tmsi_time': f'0x{raw[9]:02X}',
        'location_update_status': f'0x{raw[10]:02X}',
    }


def _decode_acc(raw, p1=None):
    """EF.ACC (TS 31.102 §4.2.15 p. 40 / TS 51.011 §10.3.15): byte 1
    b8..b1 = class 15..8, byte 2 b8..b1 = class 7..0."""
    if len(raw) < 2:
        return {'raw': raw.hex().upper()}
    val = (raw[0] << 8) | raw[1]
    classes = [15 - i for i in range(16) if val & (0x8000 >> i)]
    return {'access_classes': classes}


def _decode_phase(raw, p1=None):
    v = raw[0] if raw else 0
    return {'phase': _PHASE_NAMES.get(v, f'0x{v:02X}')}


def _decode_epsloci(raw, p1=None):
    # EF_EPSLOCI (TS 31.102 §4.2.91): GUTI 12 + TAI 5 + update status 1 = 18 bytes.
    if all(b == 0xff for b in raw):
        return {'empty': True}
    if len(raw) < 18:
        return {'raw': raw.hex().upper()}
    guti = raw[0:12]
    tai = raw[12:17]
    plmn = _decode_plmn(tai[:3]) or {}
    return {
        'guti': None if all(b == 0xff for b in guti) else guti.hex().upper(),
        'mcc': plmn.get('mcc'), 'mnc': plmn.get('mnc'),
        'tac': '0x' + tai[3:5].hex().upper(),
        'eps_update_status': f'0x{raw[17]:02X}',
    }


def _decode_psloci(raw, p1=None):
    # EF_PSLOCI (TS 31.102 §4.2.23): P-TMSI 4 + P-TMSI sig 3 + RAI 6 + status 1 = 14 bytes.
    if all(b == 0xff for b in raw):
        return {'empty': True}
    if len(raw) < 14:
        return {'raw': raw.hex().upper()}
    ptmsi = raw[0:4]
    rai = raw[7:13]
    plmn = _decode_plmn(rai[:3]) or {}
    return {
        'p_tmsi': None if all(b == 0xff for b in ptmsi) else ptmsi.hex().upper(),
        'p_tmsi_signature': raw[4:7].hex().upper(),
        'mcc': plmn.get('mcc'), 'mnc': plmn.get('mnc'),
        'lac': '0x' + rai[3:5].hex().upper(),
        'rac': '0x' + rai[5:6].hex().upper(),
        'update_status': f'0x{raw[13]:02X}',
    }


def _decode_nai(raw, p1=None):
    """ISIM identity files (EF_IMPI/DOMAIN/IMPU): BER-TLV tag 0x80/0x81 + value.

    An erased or unused record is all-0xFF, or a lone identity tag, or a
    tag with a zero-length value (e.g. ``80 00`` + FF filler) — these are
    reported as empty rather than decoded as text.  Only the TLV *value*
    bytes are decoded (UTF-8 for a SIP/TEL URI); the TLV header and any
    trailing erase filler are never fed to the text decoder.
    """
    if not raw or all(b == 0xff for b in raw):
        return {'empty': True}
    data = bytes(raw).rstrip(b'\xff')  # drop erase filler
    if not data or (data[0] in (0x80, 0x81) and len(data) <= 2):
        return {'empty': True}  # lone tag, or tag + zero-length value = unused
    texts = []
    for tag, _length, value in parse_tlv(data):
        if tag in (0x80, 0x81) and value:
            texts.append(value.decode('utf-8', 'replace'))
    if texts:
        return {'text': texts[0] if len(texts) == 1 else ', '.join(texts)}
    return {'raw': raw.hex().upper()}


def _decode_epsnsc(raw, p1=None):
    # EF_EPSNSC (TS 31.102 §4.2.92): record = A0 { 80 KSI_ASME, 81 K_ASME,
    # 82 UpLink NAS COUNT, 83 DownLink NAS COUNT, 84 NAS algorithms }.
    if not raw or all(b == 0xff for b in raw):
        return {'empty': True}
    inner = raw
    for tag, _length, value in parse_tlv(raw):
        if tag == 0xA0:
            inner = value
            break
    out = {}
    for tag, _length, value in parse_tlv(inner):
        if tag == 0x80:
            out['ksi_asme'] = value.hex().upper()
        elif tag == 0x81:
            out['k_asme'] = value.hex().upper()
        elif tag == 0x82:
            out['uplink_nas_count'] = int.from_bytes(value, 'big')
        elif tag == 0x83:
            out['downlink_nas_count'] = int.from_bytes(value, 'big')
        elif tag == 0x84:
            out['nas_algorithms'] = value.hex().upper()
    if not out:
        return {'raw': raw.hex().upper()}
    return out


def _decode_sume(raw, p1=None):
    """EF.SUME (SET UP MENU title elements).

    USIM form: ETSI TS 102 222 V17.1.0 §7.1 p. 27 / TS 31.102 §4.5.4
    p. 254 (DF_TELECOM '7F10'): COMPREHENSION-TLVs Title Alpha Identifier
    (M), Title Icon Identifier (O) and Title Text Attribute (O); tags per
    TS 101 220 V18.3.0 Table 7.23 — 05/85 alpha, 1E/9E icon, 50/D0 text
    attribute.  The SIM form (TS 51.011 §10.3.34 pp. 63-64) defines the
    same fields as "Simple TLVs" and delegates their coding to TS 51.014,
    which is not in the pinned corpus; the same tolerant parser handles
    both.  Unknown objects stay visible in ``raw_tlv``; with no known
    object the raw file bytes are returned.
    """
    if not raw or all(b == 0xff for b in raw):
        return {'empty': True}
    out = {}
    raw_tlv = []
    for tag, _length, value in parse_tlv(raw):
        if tag in (0x05, 0x85):
            title = _decode_annex_a(value)
            if title:
                out['title'] = title
            else:
                raw_tlv.append({'tag': f'{tag:02X}', 'value': value.hex().upper()})
        elif tag in (0x1E, 0x9E):
            out['icon'] = value.hex().upper()
        elif tag in (0x50, 0xD0):
            # Title Text Attribute: keep the raw C-TLV value (its inner
            # coding is not decoded here).
            out['text_attribute'] = value.hex().upper()
        else:
            raw_tlv.append({'tag': f'{tag:02X}', 'value': value.hex().upper()})
    if not out:
        return {'raw': raw.hex().upper()}
    if raw_tlv:
        out['raw_tlv'] = raw_tlv
    return out


# TS 31.102 §4.4.2.1 Table 4.1 pp. 139-140 — EF.PBR primitive tags.
EF_PBR_KINDS = {
    0xC0: 'EF.ADN', 0xC1: 'EF.IAP', 0xC2: 'EF.EXT1', 0xC3: 'EF.SNE',
    0xC4: 'EF.ANR', 0xC5: 'EF.PBC', 0xC6: 'EF.GRP', 0xC7: 'EF.AAS',
    0xC8: 'EF.GAS', 0xC9: 'EF.UID', 0xCA: 'EF.EMAIL', 0xCB: 'EF.CCP1',
    0xCC: 'EF.PURI',
}


def _pbr_tlvs(data):
    """BER-TLV walk returning ``(tag, value, end)`` up to a truncated or
    indefinite tail (never raises)."""
    out = []
    i = 0
    n = len(data)
    while i + 2 <= n:
        tag = data[i]
        i += 1
        length = data[i]
        i += 1
        if length & 0x80:
            num = length & 0x7F
            if num == 0 or i + num > n:
                break
            length = int.from_bytes(data[i:i + num], 'big')
            i += num
        if i + length > n:
            break
        out.append((tag, data[i:i + length], i + length))
        i += length
    return out


def _decode_pbr(raw, p1=None):
    """EF.PBR phonebook reference record (TS 31.102 §4.4.2.1 Table 4.1
    pp. 139-140): A8/A9/AA containers (types 1/2/3) holding primitive tags
    C0..CC whose value length is 2 (FID) or 3 (FID + SFI).

    The first FID of the first A8 is the master EF; the first C1 is EF.IAP.
    Unknown/malformed primitives and a non-primitive AA container are kept
    raw with a note; trailing FF padding is ignored and truncation is noted,
    never raised.
    """
    if not raw or all(b == 0xff for b in raw):
        return {'empty': True}
    data = bytes(raw).rstrip(b'\xff')
    out = {'master': None, 'iap': None, 'links': [], 'files': []}
    notes = []
    raw_tlv = []
    tlvs = _pbr_tlvs(data)
    if data and (not tlvs or tlvs[-1][2] != len(data)):
        notes.append('truncated TLV at the end of the record')
    seen_a8 = False
    for tag, value, _end in tlvs:
        if tag not in (0xA8, 0xA9, 0xAA):
            notes.append(f'unexpected top-level tag {tag:02X}')
            raw_tlv.append({'tag': f'{tag:02X}', 'value': value.hex().upper()})
            continue
        link = 1 if tag == 0xA8 else (2 if tag == 0xA9 else 3)
        first_a8 = tag == 0xA8 and not seen_a8
        if tag == 0xA8:
            seen_a8 = True
        inner = _pbr_tlvs(value)
        complete = len(value) == 0 or (
            bool(inner) and inner[-1][2] == len(value))
        if tag == 0xAA and not complete:
            out['links'].append({
                'link': link, 'tag': 'AA', 'kind': None,
                'fid': None, 'sfi': None, 'raw': value.hex().upper(),
            })
            notes.append(
                'the AA (type 3) container is not a primitive list - '
                'kept raw')
            continue
        if not complete:
            notes.append(f'truncated TLV inside the {tag:02X} container')
        for ptag, pvalue, _pend in inner:
            kind = EF_PBR_KINDS.get(ptag)
            fid = None
            sfi = None
            path = None
            if len(pvalue) == 2:
                fid = pvalue.hex().upper()
            elif len(pvalue) == 3:
                fid = pvalue[:2].hex().upper()
                sfi = pvalue[2:3].hex().upper()
            elif link == 3 and len(pvalue) > 3:
                # TS 31.102 §4.4.2.1 p. 139: a type-3 primitive may carry a
                # path-shaped reference where real cards use more than
                # FID+SFI (the existing pbr.py parser documents this too).
                path = pvalue.hex().upper()
            if not kind or (fid is None and path is None):
                out['links'].append({
                    'link': link, 'tag': f'{ptag:02X}', 'kind': kind,
                    'fid': fid, 'sfi': sfi, 'raw': pvalue.hex().upper(),
                })
                notes.append(
                    f'unknown or malformed primitive tag {ptag:02X} '
                    f'({pvalue.hex().upper()}) - kept raw')
                continue
            if path is not None:
                out['links'].append({
                    'link': link, 'tag': f'{ptag:02X}', 'kind': kind,
                    'fid': None, 'sfi': None, 'path': path,
                    'raw': pvalue.hex().upper(),
                })
                continue
            out['links'].append({
                'link': link, 'tag': f'{ptag:02X}', 'kind': kind,
                'fid': fid, 'sfi': sfi,
            })
            if fid not in out['files']:
                out['files'].append(fid)
            if first_a8 and not out['master']:
                out['master'] = fid
            if ptag == 0xC1 and not out['iap']:
                out['iap'] = fid
    if raw_tlv:
        out['raw_tlv'] = raw_tlv
    if not out['links']:
        result = {'raw': raw.hex().upper()}
        if notes:
            result['note'] = '; '.join(notes)
        if raw_tlv:
            result['raw_tlv'] = raw_tlv
        return result
    if notes:
        out['note'] = '; '.join(notes)
    return out


def _decode_hex(raw, p1=None):
    if not raw or all(b == 0xff for b in raw):
        return {'empty': True}
    return {'raw': raw.hex().upper()}


FILE_DECODERS = {
    '2fe2': _decode_iccid,
    '6f07': _decode_imsi,
    '6f05': _decode_li,
    '2f05': _decode_li,
    '6f3c': _decode_sms_rec,
    '6f38': lambda raw, p1=None: _decode_service_table(raw, UST_SERVICES),
    '6f56': lambda raw, p1=None: _decode_service_table(raw, EST_SERVICES),
    '6f30': _decode_plmn_list,
    '6f7b': _decode_fplmn,
    '6f31': _decode_hpplmn,
    '6fd9': _decode_plmn_list,
    '6f60': _decode_plmn_wact,
    '6f61': _decode_plmn_wact,
    '6f62': _decode_plmn_wact,
    '2f00': _decode_dir,
    '6f40': _decode_adn,
    '6f49': _decode_adn,
    '6f3b': _decode_adn,
    '6f3a': _decode_adn,
    '6f44': _decode_adn,
    '6f4d': lambda raw, p1=None: _decode_adn(raw, p1=p1, layout=15),
    '6fc7': _decode_adn,
    '6f80': _decode_ici,
    '6f81': _decode_oci,
    '6f45': _decode_cbmi,
    '6f48': _decode_cbmi,
    '6f50': _decode_cbmir,
    '2f06': _decode_arr,
    '6f06': _decode_arr,
    '6fc5': _decode_pnn,
    '6fb7': _decode_ecc_sim,
    '6f46': _decode_spn,
    '6f7e': _decode_loci,
    '6f73': _decode_psloci,
    '6fe3': _decode_epsloci,
    '6fe4': _decode_epsnsc,
    '6f08': _decode_hex,
    '6f09': _decode_hex,
    '6f3e': _decode_hex,
    '6f3f': _decode_hex,
    '6fae': _decode_phase,
    '6f78': _decode_acc,
    '6f02': _decode_nai,
    '6f03': _decode_nai,
    '6f04': _decode_nai,
    '6fcb': _decode_hex,
    '6fc4': _decode_hex,
    '6fca': _decode_hex,
    '6fc9': _decode_hex,
    '6f20': _decode_kc,
    '6f52': _decode_kc,
    '6fc6': _decode_opl,
    '6f4a': _decode_ext1,
    '6f4b': _decode_ext1,
    '6f4c': _decode_ext1,
    '6f4e': _decode_ext1,
    '6f55': _decode_ext1,
    '6fad': _decode_ad,
    '6f57': _decode_acl,
    '6f42': _decode_smsp,
    '6f54': _decode_sume,
    '6fcd': _decode_spdi,
    '4f30': _decode_pbr,
}

# DF-specific decoders: the same name/FID can be a different format in
# different parents (EF.ECC/EF.AD in DF.GSM vs ADF.USIM, EF.SST vs EF.UST
# 6F38, EF.PBR vs EF_SAI 4F30).
DF_FILE_DECODERS = {
    ('df_gsm', '6f38'): _decode_sst,
    # TS 51.011 §10.3.33 / §10.7: EF.LOCIGPRS '6F53' lives in DF_GSM
    # ('7F20'); under DF_TELECOM ('7F10') the same FID is EF.RMA
    # (TS 102 222 V17.1.0 §7.2 p. 28 / TS 31.102 §4.5.8 p. 256).
    ('df_gsm', '6f53'): _decode_psloci,
    ('df_gsm', '6fb7'): _decode_ecc_sim,
    ('adf.usim', '6fb7'): _decode_ecc_usim,
    ('df_gsm', '6fad'): lambda raw, p1=None: _decode_ad(
        raw, p1=p1, variant='sim'),
    ('adf.usim', '6fad'): lambda raw, p1=None: _decode_ad(
        raw, p1=p1, variant='usim'),
    ('adf.isim', '6fad'): lambda raw, p1=None: _decode_ad(
        raw, p1=p1, variant='isim'),
    ('5f3a', '4f30'): _decode_pbr,
}


def _normalize_df(df):
    """Fold the DF identities into the decoder-dispatch keys."""
    if not df:
        return ''
    d = str(df).lower()
    if d == '7f20':
        return 'df_gsm'
    if d in ('7fff', 'adf.usim') or (
            d.startswith('aid:a0000000871002')
            or d.startswith('aid:a000000087100b')):
        return 'adf.usim'
    if d == 'adf.isim' or d.startswith('aid:a0000000871004'):
        return 'adf.isim'
    return d


def _file_name(fid, df=None):
    """The display name of a file: DF-scoped names first (DF_CHILDREN, so a
    FID reused across DFs resolves to the right file), then the flat table, then
    the FID itself."""
    name = (DF_CHILDREN.get(df or '', {}) or {}).get(fid)
    return name or KNOWN_FIDS.get(fid) or fid.upper()


def _decode_file_data(fid, raw, p1=None, df=None):
    """Decode file data using the DF-specific decoder first, then the FID's
    registered global decoder."""
    if not raw:
        return None
    f = (fid or '').lower()
    ndf = _normalize_df(df)
    # DF_SOLSA's EF_SAI reuses FID 4F30; it is not an EF.PBR.
    if f == '4f30' and ndf == '5f70':
        return None
    # EF.RMA under DF_TELECOM shares 6F53 with EF.LOCIGPRS under DF_GSM.
    if f == '6f53' and ndf and ndf != 'df_gsm':
        return None
    fn = DF_FILE_DECODERS.get((ndf, f)) or FILE_DECODERS.get(f)
    if not fn:
        return None
    try:
        out = fn(raw, p1=p1)
    except Exception:
        return None
    if not out:
        return None
    out['fid'] = f
    out['ef'] = _file_name(f, (df or '').lower())
    return out


def _is_record_file(sel):
    """True if *sel* is (or may be) a record-based EF.

    A None structure means we don't know the file structure (e.g. the
    FCP/GET RESPONSE was lost too), so we allow the decode as best effort.
    """
    if not sel:
        return True
    structure = sel.get('structure')
    if structure is None:
        return True
    return structure in _RECORD_STRUCTURES


def _stale_file_note(sel):
    """Mark a decode as skipped because the selection is inconsistent."""
    fid = sel.get('fid') or ''
    return {'fid': fid, 'ef': _file_name(fid), 'stale': True}


def _file_summary(f):
    """Compact one-line summary of a decoded file body."""
    if f.get('stale'):
        return 'record op on non-record file (selection stale?)'
    if f.get('empty'):
        return 'empty'
    if f.get('unknown'):
        return 'unknown file'
    if f.get('imsi'):
        return f"IMSI {f['imsi']}"
    if f.get('iccid'):
        return f"ICCID {f['iccid']}"
    if f.get('languages'):
        return 'languages ' + ' '.join(f['languages'])
    if 'number' in f and 'name' in f:
        return (f['name'] + ' ' + f['number']).strip()
    if f.get('number'):
        return f['number']
    if f.get('text'):
        return f['text']
    if f.get('name'):
        return f['name']
    if f.get('plmns'):
        return ', '.join(f"{p['mcc']}/{p['mnc']}" + (f" ({p['access_tech']})" if p.get('access_tech') else '')
                         for p in f['plmns'])
    if f.get('services'):
        return f"{len(f['services'])} services allocated"
    if f.get('applications'):
        parts = []
        for a in f['applications']:
            s = a.get('label') or a.get('aid') or ''
            eap = a.get('eap')
            if eap:
                types = ', '.join(str(t) for t in eap.get('eap_types', []))
                dfs = ', '.join(KNOWN_FIDS.get(d, d) for d in eap.get('dfs', []))
                s += f" [{eap.get('label', 'EAP')}: {types} in {dfs}]"
            parts.append(s)
        return '; '.join(parts)
    if f.get('tpdu'):
        t = f['tpdu']
        s = t.get('mti', '')
        reassembled = t.get('reassembled') or {}
        text = reassembled.get('text') or t.get('text')
        if text:
            s += f" \u00ab{text}\u00bb"
        elif reassembled.get('complete'):
            s += ' (reassembled)'
        return f"SMS {s}".strip()
    if f.get('direction'):
        return f"SMS {f['direction']} — {f['status']}"
    if f.get('guti'):
        return f"GUTI {f['guti']} · TAC {f.get('tac', '')} · status {f.get('eps_update_status', '')}"
    if f.get('p_tmsi'):
        return f"P-TMSI {f['p_tmsi']} · status {f.get('update_status', '')}"
    if 'ksi_asme' in f:
        return f"KSI {f['ksi_asme']} · NAS counts {f.get('uplink_nas_count', '?')}/{f.get('downlink_nas_count', '?')}"
    if f.get('mcc'):
        parts = [f"MCC {f['mcc']} MNC {f['mnc']}"]
        if f.get('lac'):
            parts.append(f"LAC {f['lac']}")
        if f.get('tac'):
            parts.append(f"TAC {f['tac']}")
        if f.get('rac'):
            parts.append(f"RAC {f['rac']}")
        return ' · '.join(parts)
    if f.get('access_classes') is not None:
        return 'classes ' + ', '.join(str(c) for c in f['access_classes'])
    if f.get('phase'):
        return f['phase']
    if f.get('range'):
        return f"range {f['range'][0]}-{f['range'][1]}"
    if f.get('message_ids') is not None:
        return f"{len(f['message_ids'])} message IDs"
    if f.get('record_numbers') is not None:
        nums = f['record_numbers']
        shown = ', '.join(str(n) for n in nums[:10])
        if len(nums) > 10:
            shown += ', \u2026'
        return f"{len(nums)} record(s): {shown}"
    return None


def _fcp_summary(response_for, fd, response):
    """Build a summary for a GET RESPONSE (FCP) following SELECT."""
    if response.get('form') == 'gsm':
        label = f"response for {response_for}"
        typ = response.get('type_of_file')
        struct = response.get('structure')
        if typ:
            label += f", {typ}"
        if struct:
            label += f", {struct}"
        nrec = response.get('num_records')
        rlen = response.get('record_length')
        fsize = response.get('file_size')
        if nrec and rlen:
            label += f", {nrec} rec \u00d7 {rlen} B"
        elif fsize is not None and typ == 'EF':
            label += f", {fsize} B"
        elif response.get('free_directory_memory') is not None:
            label += f", {response['free_directory_memory']} B free"
        return label
    ft = fd.get('file_type') or ''
    label = f"response for {response_for}"
    if ft:
        label += f", {ft}"
    elif fd.get('descriptor_byte'):
        label += f", descriptor 0x{fd['descriptor_byte']}"
    if ft == 'DF or ADF':
        name = response.get('file_id_name')
        if name:
            label += f" ({name})"
    else:
        struct = fd.get('structure') or ''
        if struct:
            label += f", {struct}"
        nrec = fd.get('num_records')
        rlen = fd.get('record_length')
        fsize = response.get('file_size') or response.get('total_file_size')
        if nrec and rlen:
            label += f", {nrec} rec \u00d7 {rlen} B"
        elif fsize:
            label += f", {fsize} B"
    return label


def _fcp_brief(response):
    """Build a short "what this FCP describes" fragment for STATUS entries.

    E.g. ``FCP of MF (DF or ADF)`` or ``FCP of EF_ICCID (Working EF,
    transparent, 10 B)``.
    """
    fd = response.get('file_descriptor') or {}
    fid = response.get('file_id')
    name = response.get('file_id_name')
    what = name or (fid.upper() if fid else None)
    gsm = response.get('form') == 'gsm'
    if not what and not fd and not gsm:
        return None
    label = f'FCP of {what}' if what else 'FCP'
    details = []
    ft = fd.get('file_type')
    if ft:
        details.append(ft)
    if gsm:
        if response.get('type_of_file'):
            details.append(response['type_of_file'])
        if response.get('structure'):
            details.append(response['structure'])
        if response.get('num_records') and response.get('record_length'):
            details.append('%d rec \u00d7 %d B' % (
                response['num_records'], response['record_length']))
        elif response.get('file_size') is not None and \
                response.get('type_of_file') == 'EF':
            details.append(f"{response['file_size']} B")
        elif response.get('free_directory_memory') is not None:
            details.append(f"{response['free_directory_memory']} B free")
    elif ft and ft != 'DF or ADF':
        struct = fd.get('structure')
        if struct:
            details.append(struct)
        nrec = fd.get('num_records')
        rlen = fd.get('record_length')
        fsize = response.get('file_size') or response.get('total_file_size')
        if nrec and rlen:
            details.append(f'{nrec} rec \u00d7 {rlen} B')
        elif fsize:
            details.append(f'{fsize} B')
    if details:
        label += f" ({', '.join(details)})"
    return label


def _build_summary(result):
    """Build a concise human-readable description of a decoded command.

    Used to replace raw hex in the APDU list view.  Returns None when
    nothing meaningful is extractable (caller falls back to raw hex).
    Sensitive bodies (PIN, AUTH) are never included.
    """
    parts = []
    ins = result.get('ins_hex')

    p1 = result.get('p1')
    p2 = result.get('p2')
    p1txt = p2txt = None
    p1p2 = result.get('p1p2')
    if p1p2 and not p1p2.get('unused'):
        if 'sfi' in p1p2:
            p1txt = f"SFI {p1p2['sfi']}"
            if p1p2.get('offset'):
                p1txt += f", offset {p1p2['offset']}"
        elif 'offset' in p1p2:
            p1txt = f"Offset: 0x{p1p2['offset']:04X}"
        else:
            p1txt = f"{p1p2['label']}: 0x{p1p2['value']:04X}"
    else:
        if p1:
            p1txt = p1.get('name')
            if not p1txt and p1.get('label') is not None and p1.get('value') is not None:
                p1txt = f"{p1['label']}: {p1['value']}"
            if not p1txt and p1.get('bits'):
                p1txt = ', '.join(p1['bits'])
        if p2:
            p2txt = p2.get('name')
            if p2.get('sfi'):
                p2txt = f"SFI {p2['sfi']}"
            elif not p2txt and p2.get('bits'):
                p2txt = ', '.join(p2['bits'])

    body = result.get('body')
    bodytxt = None
    if body and ins == 'a4':  # SELECT → FID/AID is the object of the command
        bodytxt = body['hex'].upper()
        if body.get('note'):
            bodytxt = f"{bodytxt} ({body['note']})"

    if ins == 'a4' and p1txt and bodytxt:
        parts.append(f"{p1txt}: {bodytxt}")
        if p2txt and p2txt != 'No indication':
            parts.append(p2txt)
    else:
        if p1txt and p1txt != 'No indication':
            parts.append(p1txt)
        if p2txt and p2txt != 'No indication':
            parts.append(p2txt)
        if bodytxt:
            parts.append(bodytxt)

    if ins == 'f2' and body:
        # STATUS response data is the FCP of the current DF/EF (seen in a
        # TPDU capture as the bytes after the 5-byte command header).
        size = body.get('size') or 0
        txt = f"Data: {size} byte{'s' if size != 1 else ''}"
        brief = _fcp_brief(result.get('response') or {})
        if brief:
            txt += f' \u2014 {brief}'
        parts.append(txt)

    tp = result.get('tp')
    if tp and tp.get('summary'):
        parts.append(tp['summary'])

    cmd = result.get('cmd')
    if cmd:
        if cmd.get('context'):
            parts.append(cmd['context'])
        if cmd.get('qualifier'):
            parts.append(cmd['qualifier'])
        if cmd.get('title'):
            parts.append(cmd['title'])
        items = cmd.get('items')
        if items:
            n = len(items)
            parts.append(f"{n} item{'s' if n != 1 else ''}")
        if cmd.get('text'):
            parts.append(cmd['text'])
        if cmd.get('smsc'):
            parts.append(f"SMSC {cmd['smsc']}")
        if cmd.get('tp_da'):
            parts.append(f"DA {cmd['tp_da']}")
        events = list(cmd.get('events') or [])
        status = cmd.get('location_status')
        if status and 'Location status' in events:
            # Fold the decoded Location Status value into its event entry
            # (Normal service / Limited service / No service).
            events[events.index('Location status')] = f'Location status: {status}'
        elif status:
            events.append(f'Location status: {status}')
        if events:
            parts.append(', '.join(events))
        if cmd.get('address'):
            parts.append(f"to {cmd['address']}")
        duration = cmd.get('duration')
        if isinstance(duration, dict) and duration.get('value') is not None:
            parts.append(f"{duration['value']} {duration['unit']}")
        tpdu = cmd.get('tpdu')
        if tpdu:
            s = tpdu.get('mti', '')
            if tpdu.get('oa'):
                s += f" from {tpdu['oa']}"
            if tpdu.get('da'):
                s += f" to {tpdu['da']}"
            reassembled = tpdu.get('reassembled') or {}
            text = reassembled.get('text') or tpdu.get('text')
            if text:
                s += f" \u00ab{text}\u00bb"
            elif reassembled.get('complete'):
                s += ' (reassembled)'
            parts.append(s)

        supply = cmd.get('power_supply')
        interfaces = cmd.get('interfaces')
        sgp22 = cmd.get('euicc_sgp22')
        sgp32 = cmd.get('euicc_sgp32')
        if supply or cmd.get('extended_channels') or interfaces or sgp22 or sgp32:
            tc = []
            if supply:
                if supply.get('classes'):
                    tc.append('Class ' + '+'.join(supply['classes']))
                if supply.get('max_current_ma') is not None:
                    tc.append(f"{supply['max_current_ma']} mA")
                if supply.get('clock_mhz') is not None:
                    tc.append(f"CLK {supply['clock_mhz']:g} MHz")
                elif supply.get('clock_raw') is not None:
                    tc.append('CLK n/a')
            if cmd.get('extended_channels'):
                tc.append('extended channels')
            if interfaces:
                tc.append(', '.join(interfaces))
            if sgp22:
                funcs = sgp22.get('functions') or []
                tc.append('eUICC: ' + (', '.join(funcs) if funcs
                                       else '0x' + sgp22.get('raw', '')))
            if sgp32:
                tc.append('eUICC SGP.32: 0x' + sgp32.get('raw', ''))
            if tc:
                parts.append(' \u00b7 '.join(tc))

    if result.get('response_to'):
        parts.append('\u2192 ' + result['response_to'])
    response = result.get('response')
    if response and response.get('qualifier'):
        parts.append(response['qualifier'])
    if result.get('response_for'):
        response = result.get('response') or {}
        fd = response.get('file_descriptor')
        if fd:
            parts.append(_fcp_summary(result['response_for'], fd, response))
        elif response.get('form') == 'gsm':
            parts.append(_fcp_summary(result['response_for'], {}, response))
        elif response.get('tar'):
            st = response.get('status') or {}
            parts.append(f"{st.get('name') or ('0x' + st.get('code', ''))} · TAR {response['tar']}")
        else:
            parts.append('response for ' + result['response_for'])
    if response and response.get('name'):
        parts.append(response['name'])

    file_dec = result.get('file')
    if file_dec:
        if file_dec.get('unknown'):
            parts.append('unknown file')
        else:
            ef = file_dec.get('ef') or file_dec.get('fid') or ''
            txt = _file_summary(file_dec)
            if txt:
                parts.append(f"{ef} {txt}".strip())
            elif ef:
                parts.append(ef)

    return ', '.join(parts) if parts else None


def decode_message(raw_data, prev=None):
    """Decode a raw TPDU byte string into a structured dict.

    Returns None for non-TPDU messages (ATR, PPS, CHANGE, FIDI)
    or un-parseable data.  Returns a dict with ins_name, cla, p1, p2,
    p3, body, and sw keys for valid TPDU messages.

    *prev* optionally carries the previous TPDU's decoded context
    (``{'ins_name': str, 'sw1': str}``) for resolving GET RESPONSE.
    """
    if not raw_data or len(raw_data) < 5:
        return None

    cla = raw_data[0]
    ins = raw_data[1]
    p1 = raw_data[2]
    p2 = raw_data[3]
    p3 = raw_data[4]

    spec = APDU_SPEC.get(ins)
    ins_name = spec['name'] if spec else f'Unknown (0x{ins:02x})'

    result = {
        'ins_hex': f'{ins:02x}',
        'ins_name': ins_name,
        'cla': decode_cla(cla),
        'p3': p3,
    }

    # P1 / P2 decode
    if ins in (0xB0, 0xD6):  # READ/UPDATE BINARY → SFI/offset P1-P2
        result['p1p2'] = _decode_binary_offset(p1, p2)
    elif spec:
        if 'p1p2' in spec:
            offset = (p1 << 8) | p2
            if spec['p1p2'].get('unused'):
                result['p1p2'] = {'unused': True, 'value': offset}
            else:
                result['p1p2'] = {'label': spec['p1p2']['label'], 'value': offset}
        else:
            result['p1'] = _decode_field(spec.get('p1', {}), p1)
            result['p2'] = _decode_field(spec.get('p2', {}), p2)
            if ins in (0xB2, 0xDC, 0xA2):
                # Record commands: P2 b8-b4 = SFI (TS 102 221 §11.1.5/6/7).
                sfi = p2 >> 3
                if sfi:
                    result['p2']['sfi'] = sfi

    # Body: at least P3 bytes from byte 5; extra bytes may be SW
    remaining = raw_data[5:]
    extra_total = len(remaining) - p3
    sw_bytes = None

    if len(remaining) >= 2 and (extra_total >= 2 or extra_total < 0):
        sw_candidate = remaining[-2:]
        if sw_candidate[0] in (0x60, 0x61, 0x62, 0x63, 0x64, 0x65,
                               0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b,
                               0x6c, 0x6d, 0x6e, 0x6f, 0x90, 0x91,
                               0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
                               0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d,
                               0x9e, 0x9f):
            sw_bytes = sw_candidate

    wire_body_len = len(remaining) - 2 if sw_bytes else len(remaining)
    response_data = b''
    cmd_body_len = wire_body_len
    # ENVELOPE is a case-4 command: TS 102 221 V18.4.0 §7.4.2.2 p. 57 allows
    # an R-APDU carrying response data || SW after the C-APDU command data.
    # A trace TPDU can therefore hold [Lc command data][response data][SW];
    # split the command data at P3 instead of treating the response as an
    # excessive command body.
    if ins == 0xC2 and p3 > 0 and sw_bytes and wire_body_len > p3:
        cmd_body_len = p3
        response_data = remaining[p3:len(remaining) - 2]

    # Length sanity: P3 (Lc/Le) vs actual data captured.
    if cmd_body_len > p3:
        result['length_mismatch'] = {'kind': 'excessive', 'expected': p3, 'actual': cmd_body_len}
    elif cmd_body_len < p3 and not (spec and spec.get('le')):
        result['length_mismatch'] = {'kind': 'truncated', 'expected': p3, 'actual': cmd_body_len}

    # P3 is the length of the command data (Lc) when the command carries data
    # and the expected response length (Le) for a case-2 command — the two are
    # otherwise easy to confuse in the detailed view.
    if spec and spec.get('le'):
        result['p3_kind'] = 'le'
    elif cmd_body_len > 0:
        result['p3_kind'] = 'lc'

    if cmd_body_len > 0:
        body = remaining[:cmd_body_len]
        result['body'] = {'hex': body.hex(), 'size': cmd_body_len}

        if spec and spec.get('body') and spec['body'].get('label'):
            result['body']['label'] = spec['body']['label']
        if spec and spec.get('body') and spec['body'].get('fids'):
            fids = spec['body']['fids']
            h = body.hex()
            if h in fids:
                result['body']['note'] = fids[h]

        if ins == 0xA4 and p1 in (0x08, 0x09):  # SELECT by path (from MF / current DF)
            result['body']['note'] = _decode_select_path(body.hex())

        if ins == 0x14:
            response_to = decode_tr_command(body)
            if response_to:
                result['response_to'] = response_to
            response = _decode_tr_result(body) or {}
            tr_qualifier = decode_tr_qualifier(body)
            if tr_qualifier:
                response['qualifier'] = tr_qualifier
            result['response'] = response or None
        else:
            cat_command = decode_cat(ins, body)
            if cat_command:
                result['cat_command'] = cat_command
            if ins in (0x88, 0x89):  # AUTHENTICATE command body
                result['cmd'] = _decode_auth_cmd(body, p2)
            elif ins == 0xC2:  # ENVELOPE command body
                result['cmd'] = _decode_envelope(body)
            elif ins == 0x12:  # FETCH → proactive command body
                result['cmd'] = _decode_proactive(body)
            elif ins == 0xF2:  # STATUS → FCP, or 2G SIM MF/DF file information
                if _looks_like_gsm_select(body):
                    response = _decode_gsm_select(body)
                else:
                    response = _decode_fcp(body)
                if response:
                    result['response'] = response
            elif ins == 0x70:  # MANAGE CHANNEL → the channel the card assigned
                if p1 == 0x00 and cmd_body_len == 1:
                    result['response'] = {'channel': body[0]}
            elif ins == 0x10:  # TERMINAL PROFILE → device characteristics
                tp = _decode_terminal_profile(body)
                if tp:
                    result['tp'] = tp
            elif ins == 0xAA:  # TERMINAL CAPABILITY → terminal capability template
                caps = _decode_terminal_capability(body)
                if caps:
                    result['cmd'] = caps

        # File data decode for READ/UPDATE using the current selection.
        p1p2 = result.get('p1p2') or {}
        rec_sfi = (result.get('p2') or {}).get('sfi')
        if ins in (0xB0, 0xD6) and prev and 'sfi' in p1p2:
            # SFI referencing → resolve the target EF, not the last selection.
            sfi = p1p2['sfi']
            fid = (prev.get('sfi_map') or {}).get(sfi)
            if fid:
                file_dec = _decode_file_data(fid, body, p1=p1, df=prev.get('df'))
                if file_dec:
                    result['file'] = file_dec
                else:
                    result['file'] = {'fid': fid, 'ef': _file_name(fid, prev.get('df')),
                                      'raw': body.hex().upper()}
            else:
                result['file'] = {'sfi': sfi, 'unknown': True, 'ef': f'SFI {sfi}'}
        elif ins in (0xB2, 0xDC) and prev and rec_sfi:
            # Record command with SFI (P2 b8-b4) → resolve the target EF.
            fid = (prev.get('sfi_map') or {}).get(rec_sfi)
            if fid:
                file_dec = _decode_file_data(fid, body, p1=p1, df=prev.get('df'))
                if file_dec:
                    result['file'] = file_dec
                else:
                    result['file'] = {'fid': fid, 'ef': _file_name(fid, prev.get('df')),
                                      'raw': body.hex().upper()}
            else:
                result['file'] = {'sfi': rec_sfi, 'unknown': True, 'ef': f'SFI {rec_sfi}'}
        elif ins == 0xA2 and prev and (rec_sfi or prev.get('sel')):
            # SEARCH RECORD: the body is a search pattern, not file data.  An
            # SFI addresses the file it names; without one the search runs in
            # the current EF (TS 102 221 §11.1.7.1) — show the target like
            # READ/UPDATE do.
            sel = prev.get('sel') or {}
            fid = (prev.get('sfi_map') or {}).get(rec_sfi) if rec_sfi \
                else sel.get('fid')
            if fid:
                if not rec_sfi and not _is_record_file(sel):
                    result['file'] = _stale_file_note(sel)
                else:
                    result['file'] = {'fid': fid,
                                      'ef': _file_name(fid, prev.get('df'))}
            elif rec_sfi:
                result['file'] = {'sfi': rec_sfi, 'unknown': True,
                                  'ef': f'SFI {rec_sfi}'}
        elif ins in (0xB0, 0xB2, 0xD6, 0xDC) and prev and prev.get('sel'):
            offset = p1p2.get('offset', 0)
            if ins in (0xB2, 0xDC) and not _is_record_file(prev['sel']):
                result['file'] = _stale_file_note(prev['sel'])
            else:
                file_dec = None
                if ins in (0xB2, 0xDC) or offset == 0:
                    file_dec = _decode_file_data(prev['sel']['fid'], body, p1=p1,
                                                 df=prev.get('df'))
                if file_dec:
                    result['file'] = file_dec
                else:
                    # Known file, no content decoder (or non-zero offset) —
                    # still attribute the operation to the selected file.
                    result['file'] = {
                        'fid': prev['sel']['fid'],
                        'ef': _file_name(prev['sel']['fid'], prev.get('df')),
                    }

    # SW
    if sw_bytes:
        result['sw'] = decode_sw(sw_bytes)

    # ENVELOPE response data in the same trace TPDU (case 4): poll interval
    # negotiation answer, or the empty SW 9000 accepted answer.
    if ins == 0xC2:
        cmd_dec = result.get('cmd') or {}
        if 0x1C in (cmd_dec.get('event_codes') or []):
            if response_data:
                neg = _decode_poll_negotiation(response_data)
                if neg is not None:
                    result['response'] = {'poll_negotiation': neg}
            elif ((result.get('sw') or {}).get('sw1') == '90' and
                  (result.get('sw') or {}).get('sw2') == '00'):
                result['response'] = {
                    'poll_negotiation': _decode_poll_negotiation(b'')}

    # GET RESPONSE context: the response belongs to the previous command
    # if that command ended with SW1 '61' (response data available).
    if ins == 0xC0:
        if prev and prev.get('sw1') == '61':
            result['response_for'] = prev.get('ins_name')
            prev_ins = prev.get('ins')
            if prev_ins is not None and cmd_body_len > 0:
                if prev_ins in (0xB0, 0xB2) and prev.get('sel') and prev.get('file_ok'):
                    if prev_ins == 0xB2 and not _is_record_file(prev['sel']):
                        result['file'] = _stale_file_note(prev['sel'])
                    else:
                        file_dec = _decode_file_data(prev['sel']['fid'],
                                                     remaining[:cmd_body_len],
                                                     df=prev.get('df'))
                        if file_dec:
                            result['file'] = file_dec
                        else:
                            # Known file, no content decoder — attribute anyway.
                            fid = prev['sel']['fid']
                            result['file'] = {
                                'fid': fid,
                                'ef': _file_name(fid, prev.get('df')),
                            }
                elif prev_ins == 0xA2 and prev.get('sel') and prev.get('file_ok'):
                    if not _is_record_file(prev['sel']):
                        result['file'] = _stale_file_note(prev['sel'])
                    else:
                        # SEARCH RECORD → list of matching record numbers
                        fid = prev['sel']['fid']
                        result['file'] = {
                            'fid': fid,
                            'ef': _file_name(fid, prev.get('df')),
                            'record_numbers': list(remaining[:cmd_body_len]),
                        }
                elif prev_ins == 0xC2:  # ENVELOPE → PoR or poll negotiation reply
                    data = remaining[:cmd_body_len]
                    # RPI mapping precedes the packet: UDHL='02', IEIa='71',
                    # IEIDLa='00' (TS 31.115 §4.4).
                    if data[:3] == b'\x02\x71\x00':
                        result['response'] = _decode_response_packet(
                            data[3:], ciphered=bool(prev.get('por_ciphered')))
                    elif (prev.get('envelope_event') == 0x1C or
                          0x1C in (prev.get('envelope_events') or [])):
                        # TS 102 223 V18.3.0 §7.5.22.2 p. 141 — response to
                        # EVENT DOWNLOAD (Poll Interval Negotiation, event
                        # 0x1C, §8.25 pp. 168-169).
                        neg = _decode_poll_negotiation(data)
                        if neg is not None:
                            result['response'] = {'poll_negotiation': neg}
                else:
                    response = _decode_response_for(prev_ins, remaining[:cmd_body_len])
                    if response:
                        result['response'] = response
        else:
            result['response_for'] = None

    result['summary'] = _build_summary(result)

    return result


# ──────────────────── Sniff-level message types ────────────────────

CHANGE_FLAGS = {
    1 << 0: 'Card inserted',
    1 << 1: 'Card ejected',
    1 << 2: 'Reset asserted',
    1 << 3: 'Reset de-asserted',
    1 << 4: 'Waiting time timeout',
}

# Sniff data error flags (SNIFF_DATA_FLAG_ERROR_*, simtrace_prot.h).
DATA_FLAGS = {
    1 << 5: 'incomplete',
    1 << 6: 'malformed',
    1 << 7: 'checksum error',
    1 << 8: 'overrun',
    1 << 9: 'framing error',
    1 << 10: 'parity error',
}

# sigrok-iso7816-stream line-event payload flags (payload[2] of RST/VCC,
# decoder v1.9.0+): bit 0 set → a big-endian uint32 CLK frequency in Hz
# follows at bytes 3..6.
LINE_EVENT_FLAG_CLK_HZ = 0x01


def _flag_names(flags, mapping):
    names = []
    for mask, name in sorted(mapping.items()):
        if flags & mask:
            names.append(name)
    return names


def decode_change(flags):
    """Decode SIMtrace2 sniff_change flags into a list of human-readable names."""
    bits = _flag_names(flags, CHANGE_FLAGS)
    return {
        'type': 'change',
        'flags_hex': f'{flags:08x}',
        'flags': bits if bits else ['no changes'],
    }


def decode_line_event(raw_data, kind):
    """Decode a sigrok-iso7816-stream RST/VCC line event (GSMTAP sub_type
    0x10/0x11): payload [direction, level, flags, clk_hz_be32?].

    direction — RST: 1 = asserted (high→low), 0 = de-asserted (low→high);
    VCC: 1 = power applied (low→high), 0 = removed (high→low).
    level — resulting line level: 0 = low, 1 = high.
    flags — bit 0 (LINE_EVENT_FLAG_CLK_HZ) set when a CLK frequency follows
    (decoder v1.9.0+); bytes 3..6 are then a big-endian uint32 in Hz.

    ``event`` is the canonical value; ``label`` is the human-facing
    summary (e.g. RST de-asserted → "RST de-asserted — ATR follows",
    VCC applied → "VCC ON (power-up)").
    """
    result = {'type': kind}
    if raw_data and len(raw_data) >= 2:
        direction, level = raw_data[0], raw_data[1]
        if kind == 'rst':
            if direction:
                result['event'] = 'reset asserted'
                result['label'] = 'RESET ASSERTED'
            else:
                result['event'] = 'reset de-asserted'
                result['label'] = 'RST de-asserted — ATR follows'
        else:
            if direction:
                result['event'] = 'power applied'
                result['label'] = 'VCC ON (power-up)'
            else:
                result['event'] = 'power removed'
                result['label'] = 'VCC OFF (power-down)'
        result['level'] = 'high' if level else 'low'
        if (len(raw_data) >= 7 and raw_data[2] & LINE_EVENT_FLAG_CLK_HZ):
            result['clk_hz'] = int.from_bytes(raw_data[3:7], 'big')
        result['raw'] = raw_data.hex().upper()
    return result


def decode_data_flags(flags):
    """Decode SIMtrace2 sniff_data error flags into a list of names (or None)."""
    if not flags:
        return None
    names = _flag_names(flags, DATA_FLAGS)
    return names or None


def gsmtap_flag_names(flags):
    """Decode the GSMTAP header ``res`` per-packet flag bits into a list of
    human-readable names (or None).

    GSMTAP_FLAG_BAD_FCS is set by the sigrok-iso7816-stream decoder on a
    desynced TPDU (mis-framed exchange / implausible status word).
    """
    names = []
    if flags & GSMTAP_FLAG_BAD_FCS:
        names.append('bad FCS (desynced)')
    return names or None


def decode_fidi(raw_data):
    """Decode a SIMtrace2 sniff_fidi payload (1-byte Fi/Di)."""
    if len(raw_data) < 1:
        return None
    fidi = raw_data[0]
    fi = fidi >> 4
    di = fidi & 0x0f
    fi_table = {0: 372, 1: 372, 2: 558, 3: 744, 4: 1116, 5: 1488, 6: 1860, 7: 0,
                8: 0, 9: 512, 10: 768, 11: 1024, 12: 1536, 13: 2048, 14: 0, 15: 0}
    di_table = {0: 0, 1: 1, 2: 2, 3: 4, 4: 8, 5: 16, 6: 32, 7: 64,
                8: 12, 9: 20, 10: 2, 11: 4, 12: 8, 13: 16, 14: 32, 15: 64}
    return {
        'type': 'fidi',
        'fidi': f'{fidi:02x}',
        'fi': fi,
        'di': di,
        'fi_val': fi_table.get(fi, fi),
        'di_val': di_table.get(di, di),
    }


# ──────────────────── ATR / PPS decoding (ISO 7816-3) ────────────────────

# TA1/PPS1: Fi (clock rate conversion factor), f(max), Di (baud rate adjustment)
_ATR_FI = {0: 372, 1: 372, 2: 558, 3: 744, 4: 1116, 5: 1488, 6: 1860,
           9: 512, 10: 768, 11: 1024, 12: 1536, 13: 2048}
_ATR_FMAX = {0: 4, 1: 5, 2: 6, 3: 8, 4: 12, 5: 16, 6: 20,
             9: 5, 10: 7.5, 11: 10, 12: 15, 13: 20}
_ATR_DI = {1: 1, 2: 2, 3: 4, 4: 8, 5: 16, 6: 32, 7: 64, 8: 12, 9: 20}

_T_PROTOCOLS = {0: 'T=0', 1: 'T=1', 2: 'T=2', 3: 'T=3', 4: 'T=4', 14: 'T=14', 15: 'T=15'}

# TA3 (first TA for T=15): clock stop indicator (bits 8-7) + class indicator (bits 1-3)
_CLOCK_STOP = {0: 'clock stop not supported', 1: 'state L preferred',
               2: 'state H preferred', 3: 'no preference'}
_CLASS_BITS = {0x01: 'A', 0x02: 'B', 0x04: 'C'}


def _bit_swap(b):
    """Reverse the bits of a byte (inverse convention ATR decoding)."""
    return int(f'{b:08b}'[::-1], 2)


def _fidi_dict(fi, di):
    """Decode an Fi/Di nibble pair into a display dict."""
    entry = {'fi': fi, 'di': di}
    f = _ATR_FI.get(fi)
    d = _ATR_DI.get(di)
    if f is not None:
        entry['f'] = f
    if d is not None:
        entry['d'] = d
    if f is not None and d is not None:
        f_div_d = f / d
        entry['f_div_d'] = int(f_div_d) if f_div_d == int(f_div_d) else f_div_d
    if fi in _ATR_FMAX:
        entry['f_max'] = _ATR_FMAX[fi]
    return entry


def atr_rate_fields(clk_hz, decoded):
    """Derive the CLK frequency, data rate and ETU for a decoded ATR.

    The Fi/Di communicated by TA1 (ISO 7816-3 §8.3) give the bit duration:
    ``data_rate = clk_hz × D / F`` and ``ETU = F / (clk_hz × D)``.  When TA1
    is absent the interface defaults (F=372, D=1) apply.
    """
    f, d = 372, 1
    for ifc in (decoded.get('interface') or []):
        if ifc.get('name') == 'TA1' and 'f' in ifc and 'd' in ifc:
            f, d = ifc['f'], ifc['d']
            break
    return {
        'clk_hz': clk_hz,
        'data_rate': int(round(clk_hz * d / f)),
        'etu_us': round(f / (clk_hz * d) * 1e6, 1),
    }


# COMPACT-TLV data object names (ISO 7816-4 §8.1.1.2; the UICC always uses
# this form — category indicator '80', TS 102 221 §6.3.1).
_COMPACT_TLV_NAMES = {
    0x1: 'Country or issuer indicator', 0x2: 'Issuer identification',
    0x3: 'Card service data', 0x4: 'Initial access data',
    0x5: "Card issuer's data", 0x6: 'Pre-issuing data',
    0x7: 'Card capabilities', 0x8: 'Status indicator',
    0xf: 'Application identifier',
}
# Card capabilities, first software function table (ISO 7816-4 §8.1.1.2.7
# Table 86): selection methods.
_CARD_CAP_SELECTION = [
    (0x80, 'full DF name'), (0x40, 'partial DF name'), (0x20, 'by path'),
    (0x10, 'by file identifier'), (0x08, 'implicit DF selection'),
    (0x04, 'short EF identifier'), (0x02, 'record number'),
    (0x01, 'record identifier'),
]
# ...second table (Table 87): b7-b6 the write behaviour.
_CARD_CAP_WRITE = {0x00: 'one-time', 0x20: 'proprietary', 0x40: 'write OR',
                   0x60: 'write AND'}


def _decode_card_capabilities(value):
    """Card capabilities on the compact TLV '7Y': up to three software
    function tables (ISO 7816-4 §8.1.1.2.7) — selection methods, data
    coding, and the chaining / length / logical-channels table."""
    out = {'raw': value.hex().upper(), 'tables': len(value)}
    if len(value) >= 1:
        out['selection_methods'] = [name for bit, name in _CARD_CAP_SELECTION
                                    if value[0] & bit]
    if len(value) >= 2:
        unit = value[1] & 0x0F
        out['data_coding'] = {
            'tlv_structure': bool(value[1] & 0x80),
            'write': _CARD_CAP_WRITE.get(value[1] & 0x60, 'reserved'),
            'ff_first_byte': bool(value[1] & 0x10),
            'data_unit_bytes': 2 ** (unit - 1) if unit else None,
        }
    if len(value) >= 3:
        t = value[2]
        out['command_chaining'] = bool(t & 0x80)
        out['extended_lc_le'] = bool(t & 0x40)
        # b5 = assignment by the card, b4 = by the interface device, b3-b1
        # y,z,t: 4y+2z+t+1 channels (all three set = eight or more).
        assignment = []
        if t & 0x10:
            assignment.append('by the card')
        if t & 0x08:
            assignment.append('by the interface device')
        out['channel_assignment'] = assignment
        y, z, v = (t >> 2) & 1, (t >> 1) & 1, t & 1
        out['max_channels'] = ('8 or more' if y and z and v
                               else 4 * y + 2 * z + v + 1)
    return out


def _parse_compact_tlvs(data):
    """Parse COMPACT-TLV objects: one byte = tag (b8-b5) and length (b4-b1),
    then the value (ISO 7816-4 §8.1.1.2).  A truncated object is reported,
    never invented."""
    objects = []
    i = 0
    while i < len(data):
        head = data[i]
        tag, length = head >> 4, head & 0x0F
        value = data[i + 1:i + 1 + length]
        obj = {'tag': f'{tag:X}', 'length': length,
               'name': _COMPACT_TLV_NAMES.get(tag, 'Reserved'),
               'value': value.hex().upper()}
        if len(value) < length:
            obj['truncated'] = True
        elif tag == 0x7:
            obj['card_capabilities'] = _decode_card_capabilities(value)
        elif tag == 0x3 and length == 1:
            obj['card_service'] = {
                'selection': [name for bit, name in
                              ((0x80, 'full DF name'),
                               (0x40, 'partial DF name')) if value[0] & bit],
                'ber_tlv_in_dir': bool(value[0] & 0x20),
                'ber_tlv_in_atr': bool(value[0] & 0x10),
                'card_with_mf': not (value[0] & 0x01),
            }
        objects.append(obj)
        i += 1 + length
    return objects


def _status_indicator(lcs, sw1, sw2):
    """The card's status (life cycle + processing status), ISO 7816-4
    §8.1.1.3: '00' is not reported."""
    out = {}
    if lcs:
        name = _LIFE_CYCLE.get(lcs)
        if name:
            out['life_cycle'] = name
    if sw1 is not None and sw2 is not None and (sw1 or sw2):
        out['sw'] = f'{sw1:02X}{sw2:02X}'
    return out


def _decode_historical(hist):
    """Decode ATR historical bytes (ISO 7816-4 §8.1.1).

    Category '00' carries optional COMPACT-TLVs and a mandatory trailing
    three-byte status indicator; '80' (the value a UICC always uses,
    TS 102 221 §6.3.1) carries COMPACT-TLVs with an optional trailing '8Y'
    status indicator; '10' carries the DIR data reference; the rest are
    proprietary or reserved.
    """
    result = {'raw': hist.hex().upper()}
    cat = hist[0]
    body = hist[1:]
    if cat == 0x00:
        result['category'] = 'COMPACT-TLV objects + status indicator'
        if len(body) >= 3:
            result.update(_status_indicator(body[-3], body[-2], body[-1]))
            body = body[:-3]
        result['objects'] = _parse_compact_tlvs(body)
    elif cat == 0x80:
        result['category'] = 'COMPACT-TLV objects'
        objects = _parse_compact_tlvs(body)
        result['objects'] = objects
        if objects and objects[-1]['tag'] == '8' \
                and not objects[-1].get('truncated'):
            last = objects.pop()
            value = bytes.fromhex(last['value'])
            if last['length'] == 1:
                result.update(_status_indicator(value[0], None, None))
            elif last['length'] == 2:
                result.update(_status_indicator(None, value[0], value[1]))
            elif last['length'] == 3:
                result.update(_status_indicator(*value))
        for obj in objects:
            if 'card_capabilities' in obj:
                result['card_capabilities'] = obj['card_capabilities']
    elif cat == 0x10:
        result['category'] = 'DIR data reference'
        if body:
            result['dir_reference'] = f'{body[0]:02X}'
    elif 0x81 <= cat <= 0x8f:
        result['category'] = 'reserved (ISO 7816-4)'
    else:
        result['category'] = 'proprietary'
    return result


def _decode_atr(data, clk_hz=None):
    """Decode an Answer-To-Reset (ISO 7816-3 §8) into a structured dict.

    *clk_hz* — when the sigrok-iso7816-stream decoder reported a CLK
    frequency on a preceding RST event, the ATR gains ``clk_hz``,
    ``data_rate`` and ``etu_us`` fields derived from TA1 Fi/Di.
    """
    if not data:
        return {'type': 'atr', 'raw': ''}
    ts = data[0]
    raw = data.hex().upper()
    if ts not in (0x3B, 0x3F):
        return {'type': 'atr', 'convention': 'unknown', 'raw': raw}
    inverse = ts == 0x3F
    body = data[1:]
    if inverse:
        body = bytes(_bit_swap(b) for b in body)

    result = {
        'type': 'atr',
        'ts': f'{ts:02X}',
        'convention': 'inverse' if inverse else 'direct',
        'raw': raw,
    }
    if not body:
        if clk_hz:
            result.update(atr_rate_fields(clk_hz, result))
        return result

    t0 = body[0]
    result['t0'] = f'{t0:02X}'
    result['historical_len'] = t0 & 0x0F

    interface = []
    protocols = []
    pps = False
    flags = t0 & 0xF0
    i = 1
    level = 1
    cur_t = None  # protocol T governing the TA/TB/TC bytes at this level (None = global)

    while flags and i < len(body):
        # The interface bytes indicated by b5-b8 of the previous byte must
        # all fit; a truncated ATR (a mis-sampled capture) stops here
        # instead of raising.
        if i + bin(flags >> 4).count('1') > len(body):
            result['truncated'] = True
            break
        if flags & 0x10:  # TA
            b = body[i]
            i += 1
            if level == 1:
                entry = {'name': 'TA1', 'hex': f'{b:02X}'}
                entry.update(_fidi_dict(b >> 4, b & 0x0F))
            elif level == 2:
                entry = {'name': 'TA2', 'hex': f'{b:02X}',
                         'specific': bool(b & 0x10),
                         'protocol': _T_PROTOCOLS.get(b & 0x0F, f'T={b & 0x0F}')}
            elif cur_t == 15:  # first TA for T=15 → clock stop + class indicator
                classes = [name for bit, name in _CLASS_BITS.items() if b & bit]
                entry = {'name': f'TA{level}', 'hex': f'{b:02X}',
                         'clock_stop': _CLOCK_STOP.get((b >> 6) & 0x03),
                         'classes': classes}
            else:  # TA3 for T=1 → IFSC
                entry = {'name': f'TA{level}', 'hex': f'{b:02X}', 'ifsc': b}
            interface.append(entry)
        if flags & 0x20:  # TB
            b = body[i]
            i += 1
            if level == 1:
                interface.append({'name': 'TB1', 'hex': f'{b:02X}',
                                  'programming': 'not used' if b == 0 else f'0x{b:02X}'})
            elif level == 2:
                interface.append({'name': 'TB2', 'hex': f'{b:02X}',
                                  'programming': 'not used' if b == 0 else f'0x{b:02X}'})
            elif cur_t == 15:  # first TB for T=15 → SPU
                interface.append({'name': f'TB{level}', 'hex': f'{b:02X}',
                                  'spu': 'not used' if b == 0 else f'0x{b:02X}'})
            else:  # TB3 for T=1 → BWI/CWI
                interface.append({'name': f'TB{level}', 'hex': f'{b:02X}',
                                  'bwi': b >> 4, 'cwi': b & 0x0F})
        if flags & 0x40:  # TC
            b = body[i]
            i += 1
            if level == 1:
                interface.append({'name': 'TC1', 'hex': f'{b:02X}', 'extra_guard_time': b})
            elif level == 2:
                interface.append({'name': 'TC2', 'hex': f'{b:02X}', 'work_waiting_time': b})
            else:
                interface.append({'name': f'TC{level}', 'hex': f'{b:02X}'})
        if flags & 0x80:  # TD
            b = body[i]
            i += 1
            cur_t = b & 0x0F
            if cur_t == 15:
                pps = True
            else:
                protocols.append(_T_PROTOCOLS.get(cur_t, f'T={cur_t}'))
            flags = b & 0xF0
            level += 1
        else:
            flags = 0

    if interface:
        result['interface'] = interface
    if protocols:
        result['protocols'] = protocols
    if pps:
        result['pps'] = True

    k = result['historical_len']
    if k and i + k <= len(body):
        result['historical'] = _decode_historical(body[i:i + k])
    i += k

    # TCK present unless only T=0 is proposed (ISO 7816-3 §8.2.5).
    only_t0 = (not protocols or protocols == ['T=0']) and not pps
    if not only_t0 and i < len(body):
        tck = body[i]
        check = 0
        for b in body[:i]:
            check ^= b
        result['tck'] = f'{tck:02X}'
        result['tck_valid'] = check == tck

    if clk_hz:
        result.update(atr_rate_fields(clk_hz, result))

    return result


def _atr_summary(result):
    """Build the APDU-list description of an ATR.

    Protocol(s), TA1 Fi/Di (with the F/D ratio), the T=15 class indicator
    and — when a CLK rate was measured — the resulting data rate.
    """
    if 't0' not in result:
        return None  # unparsed/unknown-convention ATR
    parts = []
    protocols = result.get('protocols') or ['T=0']
    parts.append(', '.join(protocols))
    interface = result.get('interface') or []
    for ifc in interface:
        if ifc.get('name') == 'TA1':
            vals = []
            if 'f' in ifc:
                vals.append(f"F={ifc['f']}")
            if 'd' in ifc:
                vals.append(f"D={ifc['d']}")
            if ifc.get('f_div_d') is not None:
                vals.append(f"F/D={ifc['f_div_d']}")
            if vals:
                parts.append(', '.join(vals))
            break
    for ifc in interface:
        if ifc.get('classes'):
            parts.append('classes ' + ', '.join(ifc['classes']))
            break
    if result.get('data_rate'):
        parts.append(f"{result['data_rate']} bit/s")
    return ' \u00b7 '.join(parts)


def _pps_summary(result):
    """Build the APDU-list description of a PPS exchange (protocol + Fi/Di)."""
    parts = []
    if result.get('protocol'):
        parts.append(result['protocol'])
    fd = result.get('fi_di') or {}
    vals = []
    if 'f' in fd:
        vals.append(f"F={fd['f']}")
    if 'd' in fd:
        vals.append(f"D={fd['d']}")
    if fd.get('f_div_d') is not None:
        vals.append(f"F/D={fd['f_div_d']}")
    if vals:
        parts.append(', '.join(vals))
    return ' \u00b7 '.join(parts) if parts else None


def _decode_pps(data):
    """Decode a Protocol and Parameter Selection exchange (ISO 7816-3 §9.2)."""
    if not data:
        return {'type': 'pps', 'raw': ''}
    raw = data.hex().upper()
    result = {'type': 'pps', 'raw': raw}
    if data[0] != 0xFF:
        result['note'] = 'missing PPSS'
        return result
    result['ppss'] = 'FF'
    if len(data) < 2:
        return result
    pps0 = data[1]
    result['pps0'] = f'{pps0:02X}'
    result['protocol'] = _T_PROTOCOLS.get(pps0 & 0x0F, f'T={pps0 & 0x0F}')
    i = 2
    if pps0 & 0x10 and i < len(data):  # PPS1 → Fi/Di
        pps1 = data[i]
        i += 1
        entry = {'pps1': f'{pps1:02X}'}
        entry.update(_fidi_dict(pps1 >> 4, pps1 & 0x0F))
        result['fi_di'] = entry
    if pps0 & 0x20 and i < len(data):  # PPS2 → SPU
        pps2 = data[i]
        i += 1
        result['pps2'] = f'{pps2:02X}'
        result['spu'] = 'not used' if pps2 == 0 else f'0x{pps2:02X}'
    if pps0 & 0x40 and i < len(data):  # PPS3 (reserved)
        result['pps3'] = f'{data[i]:02X}'
        i += 1
    if i < len(data):
        pck = data[i]
        check = 0
        for b in data[:i]:
            check ^= b
        result['pck'] = f'{pck:02X}'
        result['pck_valid'] = check == pck
    return result


def decode_sniff_msg(raw_data, msg_type, flags=0, prev=None, clk_hz=None):
    """Decode a raw sniff message of the given type.

    Returns a structured dict with at least a 'type' key, or None if
    the message type has no structured decode.

    *prev* optionally carries the previous TPDU's decoded context for
    resolving GET RESPONSE.  *clk_hz* is the CLK frequency reported by a
    preceding RST event (sigrok-iso7816-stream v1.9.0+), used to derive
    the data rate of an ATR.
    """
    if msg_type == 'tpdu' and raw_data:
        result = decode_message(raw_data, prev=prev)
        if result is not None:
            errs = (decode_data_flags(flags) or []) + (gsmtap_flag_names(flags) or [])
            if errs:
                result['errors'] = errs
        return result
    if msg_type == 'change':
        return decode_change(flags)
    if msg_type in ('rst', 'vcc'):
        result = decode_line_event(raw_data, msg_type)
        if result.get('clk_hz'):
            result['summary'] = f"CLK {result['clk_hz'] / 1e6:.3f} MHz"
        errs = gsmtap_flag_names(flags)
        if errs:
            result['errors'] = errs
        return result
    if msg_type == 'fidi' and raw_data:
        return decode_fidi(raw_data)
    if msg_type == 'atr':
        result = _decode_atr(raw_data, clk_hz=clk_hz)
        if result is not None:
            result['summary'] = _atr_summary(result)
            errs = (decode_data_flags(flags) or []) + (gsmtap_flag_names(flags) or [])
            if errs:
                result['errors'] = errs
        return result
    if msg_type == 'pps':
        result = _decode_pps(raw_data)
        if result is not None:
            result['summary'] = _pps_summary(result)
            errs = (decode_data_flags(flags) or []) + (gsmtap_flag_names(flags) or [])
            if errs:
                result['errors'] = errs
        return result
    return None


def _decode_binary_offset(p1, p2):
    """Decode READ/UPDATE BINARY P1/P2 (TS 102 221 §11.1.3.2 Table 11.10).

    b8 of P1 = 0 → offset = b7..b1 of P1 << 8 | P2.
    b8 of P1 = 1 → SFI referencing: b5..b1 of P1 = SFI, P2 = offset.
    """
    raw = (p1 << 8) | p2
    if p1 & 0x80:
        return {'value': raw, 'sfi': p1 & 0x1F, 'offset': p2}
    return {'value': raw, 'offset': ((p1 & 0x7F) << 8) | p2}


def _decode_field(spec, value):
    """Decode a single P1 or P2 field from its byte value."""
    result = {'raw': f'{value:02x}'}

    if isinstance(spec, dict):
        if value in spec and isinstance(spec[value], str):
            result['name'] = spec[value]
        elif 'label' in spec and 'bits' in spec:
            result['label'] = spec['label']
            matches = []
            for mask_val, desc in sorted(spec['bits'].items()):
                if (value & 0x07) == mask_val:
                    matches.append(desc)
                elif (value & mask_val) == mask_val and mask_val > 0x07:
                    matches.append(desc)
            result['bits'] = matches if matches else None
        elif 'fmt' in spec:
            result['label'] = spec.get('label', '')
            result['value'] = value

    return result
