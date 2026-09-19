# Developer validation — 1.1.3

Performed locally on 64-bit Windows, 2026-09-19, including the scanner's system probes run as a 32-bit process. These are maintainer-run checks, not an independent audit or malware certification.

| Check | Result |
| --- | --- |
| Self-contained single-file 32-bit Release publish (runs on 32-bit and 64-bit Windows) | Succeeded; 0 errors, 140 compiler warnings |
| Desktop regression checks | 304 passed, including the memory signature, driver trust and inspection coverage checks |
| Backend regression suites | 24 suites passed; 643 assertions |
| Signature-feed validation | 10 tests passed (signature feed and memory rule import) |
| False positives on four clean clients | 0 findings (see below) |

Desktop checks cover ordinary binds versus recursive scripts, disguised executable configs, informational severity, verified file hashes versus hash-looking filenames, HTTPS requirements, cancellation, file-budget coverage, upload consent failing closed, the privacy notice, signature classification (modified versus forged), module trust by install location, and client identity from Authenticode signatures and Steam DLL load paths.

Backend checks cover identity/risk handling, compatibility-profile boundaries, signed report ingestion and server-side recomputation, report access controls, indexing, release reputation, and the report page using the scanner's signature-verified client verdict.

Client identity was additionally checked against two real installations on the development machine: a retail Steam Half-Life (verified Steam; Valve-signed launcher and engine) and a non-Steam ESK edition (identified as non-Steam; engine carries Valve's signature over modified contents).

Compiler warnings remain, chiefly nullable reference analysis and native structure fields. The executable is unsigned.

## False positive measurement

1.1.1 added three live-memory probes: a PEB/kernel module path cross-check, a GoldSrc dispatch-table check and an in-memory cvar walk. They were measured against four live scans on four different clients, with no cheat present on any of them.

| Client | Findings in 1.1.1 | Verdict | Findings in 1.1.2 |
| --- | --- | --- | --- |
| Steam retail (signature verified), build 10210 | 131 | Detected, 99% | 0 |
| Non-Steam ESK, build 4554 | 138 | Detected, 99% | 0 |
| Non-Steam NextClient, build 8684 | 137 | Detected, 99% | 0 |
| Non-Steam RevEmu, build 4554 | 138 | Detected, 99% | 0 |

Every finding came from those three probes, and nothing else in the scan agreed with them: a 100% false positive rate on every client family the scanner claims to support.

All three mistook WOW64 for tampering. A 32-bit game process records `System32` in its module list while Windows maps the file out of `SysWOW64`, so every system DLL read as a spoofed path. The 64-bit WOW64 thunk modules, which are mapped into every 32-bit process and are by design absent from its 32-bit module list, read as stealth injection. The dispatch-table check looked for its table in a module that does not hold it, accepted the first run of pointers it found, and then read past the end of whatever it had landed on.

The probes were removed in 1.1.2, and 1.1.3 carries the same scan code: 1.1.2 could not reach a report server because it was built with the wrong upload token, so the figures below are stated against the release that first removed them.

All three probes and their six rules are removed in 1.1.2, and reports already stored on a server drop those findings when they render, so an affected report corrects itself without being re-uploaded. Cheat identification stays on evidence that compares against something authoritative rather than inferring from an assumed memory layout: verified memory signature matches, module code compared against the file on disk, unbacked executable memory, foreign modules and threads, drivers, and files, registry keys, mutexes and named pipes.

## Limits

The measurement above is a false-positive check on four clean clients. It is not a detection-rate benchmark: this release still has no demonstrated real-world detection rate or scan-speed measurement against live cheats across the claimed client families, and four machines are not a population. Passing synthetic compatibility tests is not a certification for every client build. No claim of superiority to VAC, WarGods, or other products is established.

The executable has no configured report API. GitHub hosts downloads and documentation, not the report backend. An operator must deploy and configure that separately before players can scan.

Private source and test fixtures remain outside this repository. Public readers cannot independently reproduce those source-level tests from this distribution repository alone.
