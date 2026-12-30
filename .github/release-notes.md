Install the wheel below — the PWA is bundled inside it:

```
pip install ./simtrace_analyser-*.whl
simtrace-analyser-server --capture gsmtap
```

The UI is then served at http://127.0.0.1:8081/.  If your system Python is
externally managed (PEP 668 — common on Arch and Fedora), install into a
virtual environment first (`python3 -m venv .venv && . .venv/bin/activate`).

**Highlights in 2.9.1**

- Corrected SMS TPDU decoding against TS 23.040 V19.0.0: TP-MTI 2 is now
  read by direction (SMS-STATUS-REPORT SC→MS, SMS-COMMAND MS→SC) using
  context from SMS-PP download, SEND SHORT MESSAGE and EF.SMS records;
  TP-MTI 3 (Reserved) is decoded as SMS-DELIVER fields without command
  parsing.
- Corrected TP-VPF (00 none, 01 relative, 10 enhanced, 11 absolute) and
  added enhanced TP-VP decoding (no VP / relative / seconds / semi-octet
  H:M:S, single-shot); this also fixes SMS-SUBMIT UD decoding for the
  relative validity-period format used by real captures.
- EF.ICI (`6F80`) and EF.OCI (`6F81`) now decode with their TS 31.102
  X+28 / X+27 call-record layouts (alpha, number, CCP2, EXT5, call
  date/time, duration, call status, phonebook link) instead of the EF.ADN
  layout, with UI rows for the new fields.
- EF.PHASE value `03` now shows the spec wording "phase 2 and PROFILE
  DOWNLOAD required".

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
