# ACS 1.2.1

One portable x86 app, ACScanner.exe, for Windows with .NET Framework 4.8 installed. The app includes its managed dependencies and artwork. It uses https://cslonghorn.com/acs/api.php by default and requests a temporary upload session; no administrator credential is bundled.

- Standard scanning covers loaded modules, running processes, OS-reported drivers and bounded game-memory inspection.
- The current server database is downloaded at every scan. Reports record its revision and transport hash.
- Exact administrator filename blacklist entries honor the configured detection level. A loaded badboy.dll matches an enabled module filename rule for badboy.dll, case-insensitively; notbadboy.dll does not. Name matches are policy detections, not proof of modified memory. Verified hashes remain useful after renaming.
- Activity labels distinguish filename policy, active tampering, running tools and historical evidence.
- Fixed unloaded-module name offsets, prioritized suspicious executable memory, and corrected report counters.
- The backend retains earlier scan/session observations and redacts private paths from public JSON.
- Desktop download/history sweeps are outside the standard scan.

This release installs no kernel driver. OS driver enumeration cannot certify kernel integrity. Gameplay evidence requires the separately deployed server telemetry producer. A clean scan covers only what the scanner could inspect.

The executable is unsigned. Compiler warnings remain. These changes have regression coverage, but no measured population-wide detection or false-positive rate.
