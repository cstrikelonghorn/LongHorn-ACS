# Developer validation — ACS 1.2.1

Maintainer checks on Windows, September 21, 2026. These are regression checks, not independent certification.

The release gate covers the desktop scanner, memory-rule imports, backend policy and ingestion, server behavior tests, and the canonical x86 .NET Framework build. Additional report-rendering tests cover table loading, access control, inventory totals and scan quality.

Filename-policy tests verify an exact loaded DLL blacklist match at DETECTED level, distinguish it from active memory tampering, reject substring matches, and preserve unloaded evidence as historical. Runtime tests also verify public JSON redaction and retention of earlier observations after a clean scan.

The release is one x86 executable with embedded managed dependencies. .NET Framework 4.8 must be installed on Windows. It is not a Native AOT build and does not bundle the .NET Framework runtime. No UPX or obfuscation variant is distributed.

The release manifests identify the precise binary. Compiler warnings remain; the binary is unsigned. No independent security audit, antivirus certification, or real-world false-positive/detection-rate comparison is claimed.
