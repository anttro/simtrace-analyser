Install the wheel below — the PWA is bundled inside it:

```
pip install ./simtrace_analyser-*.whl
simtrace-analyser-server --capture gsmtap
```

The UI is then served at http://127.0.0.1:8081/.  If your system Python is
externally managed (PEP 668 — common on Arch and Fedora), install into a
virtual environment first (`python3 -m venv .venv && . .venv/bin/activate`).

**Highlights in 2.8.0**

- Expanded EF content decoding: DF-aware dispatch (SIM EF.SST vs USIM
  EF.UST, SIM/USIM EF.ECC, SIM/USIM/ISIM EF.AD), new EST/CBMID/LOCIGPRS/
  LND/SUME/PBR decoders, structured EF.ARR rules, and spec-correct fixes
  for SMSP, ACC, PLMNwAcT access technology, BDN, HPPLMN, FPLMN, PNN, SPN
  and UST services 147–150.
- FCP/FCI decoding now handles the `6F` FCI wrapper and `A5` tolerance,
  decodes the `C6` PS template/PIN bitmap and decodes 2G SIM SELECT file
  information.
- STK/CAT decoding now covers BIP command objects (OPEN/SEND/RECEIVE DATA,
  channel, bearer, buffer, APN, IPv4/IPv6, transport), GET INKEY/GET INPUT
  flags and Default Text, Poll Interval Negotiation responses, and
  TERMINAL RESPONSE additional-information/timer objects; unknown TLVs stay
  visible raw.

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
