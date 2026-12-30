Install the wheel below — the PWA is bundled inside it:

```
pip install ./simtrace_analyser-*.whl
simtrace-analyser-server --capture gsmtap
```

The UI is then served at http://127.0.0.1:8081/.  If your system Python is
externally managed (PEP 668 — common on Arch and Fedora), install into a
virtual environment first (`python3 -m venv .venv && . .venv/bin/activate`).

**Highlights in 2.9.0**

- SMS enrichment: SMS-STATUS-REPORT (TP-RA/TP-DT/TP-ST, TP-PI optional
  fields, TP-MMS/TP-LP/TP-SRQ) and SMS-COMMAND (TP-CT/TP-MN/TP-DA/TP-CD,
  TP-SRR) decoding, UDH SMSC control parameters/UDH source indicator, and
  multi-part concatenation reassembly across trace messages — both text
  and SCP80 secured packets split over several SMS (including the GSM
  7-bit UDH fill-bit fix).
- Richer ENVELOPE decoding: EVENT DOWNLOAD event-specific objects —
  channel status and data length, call causes, corrected access-technology
  table, Network Rejection (tracking/routing area, update/attach type,
  rejection cause), Data Connection Status Change and Slices Status Change;
  unknown TLVs stay visible raw.
- Push-SMS trigger decoding: GP RAM-over-HTTP administration trigger
  parameters (connection/OPEN CHANNEL objects, PSK security, retry policy,
  HTTP POST parameters) and TS 102 226 PUSH commands (compact or `AA`/`AE`
  Command Scripting template); works directly for plaintext secrets data
  and, after the existing client-side key entry, via the stateless
  `POST /api/decode/scp80-data` endpoint (only decrypted payload bytes are
  sent; the key never leaves the browser).
- FCP/FCI reporting: every data object is preserved in `objects`, malformed
  or truncated FCPs keep partial fields plus an `error`, and the file
  descriptor now follows TS 102 221 Table 11.5 for the RFU `b8=1` row and
  blank file-type rows.

The source archive is the same tree a clone would have: unzip it and run
`./start.sh` (Linux/macOS) or `start.bat` (Windows).  Direct SIMtrace2 capture
on Linux additionally needs the attached `70-simtrace2-pysniff.rules` udev rule.

The `.sh` launchers are for Linux/macOS only: on Windows use `start.bat` /
`sniff-start.bat` from `cmd.exe` or PowerShell (WSL, Git Bash, MSYS2, MinGW and
Cygwin are refused).

**Runtime zip (no installer)** — `simtrace-analyser-*.zip`
is the runtime tree only (packages, PWA, launchers, docs — no tests, no git):
extract it anywhere and run `start.bat` (Windows) or `./start.sh`
(Linux/macOS).  Python 3 has to be on `PATH`; `pip install pyusb` is only
needed for direct SIMtrace2 capture.

The project is MIT-licensed (see `LICENSE`).
