# ACS 1.1.3

Windows 10 and 11, 32-bit and 64-bit. One portable executable with the .NET runtime built in — no installer, no extra files. Runs as administrator. Requires a running compatible Counter-Strike 1.6/GoldSrc client and an operator-provided report server configuration. No endpoint or secret is bundled.

**1.1.2 could not scan; use this release instead.** The 1.1.2 executable was built with an upload token the report server does not accept, so every scan stopped at "Downloading cheat database..." with `401 (Unauthorized)`. 1.1.3 is the same code rebuilt with a working token. The 1.1.2 server-side change was never affected.

**If you are running 1.1.1, update.** 1.1.1 reported clean machines as cheating. Three live-memory probes it introduced flagged normal 32-bit-on-64-bit Windows behaviour as tampering, and on four test scans across four different clients — including retail Steam with a verified signature — every one came back "Detected" at 99% with 131 to 138 findings and no cheat present. 1.1.2 removed those probes and 1.1.3 carries the same scan code.

- **The three probes are gone.** The PEB/kernel module path cross-check, the GoldSrc dispatch-table check and the in-memory cvar walk are removed, along with the six rules they reported. See `VALIDATION.md` for the measurement and the cause of each one.
- **Stored reports correct themselves.** A server running the 1.1.2 backend drops those findings from reports that are already stored, when they render. An affected report does not need to be re-uploaded, and an unfairly flagged player does not need to rescan.
- **Single executable.** The whole app, including its artwork, is `ACS-Scanner-1.1.3-windows.exe`.
- **Client identity from signatures.** Retail Steam is reported only when the launcher and engine are validly signed by Valve and no emulator loads Steam from the game folder. Non-Steam editions are named from load paths and markers, and the engine build date is read from the engine binary.
- **Modified is not forged.** A Valve-signed file changed after signing (how non-Steam editions patch the engine) is recorded with its hash instead of being reported as a forged signature. A certificate that does not chain to a trusted root is still reported as forged.
- **Stricter module trust.** A module's name alone no longer earns trust; it must be part of the game install or validly signed by a trusted publisher.
- **Build fingerprint.** Each report records the SHA-256 prefix of the executable that produced it.

Cheat identification rests on evidence that is compared against something authoritative rather than inferred from an assumed memory layout: verified memory signature matches, module code compared against the file on disk, unbacked executable memory, foreign modules and threads, drivers, and files, registry keys, mutexes and named pipes.

Client profiles include Steam/non-Steam distributions, NextClient, GoldClient, GSClient, RevEmu and server-platform components. Profile recognition is not a compatibility certification for every build. The desktop scans on demand. Continuous gameplay behavior analysis requires the separately deployed server plugin, which is not included.

Known limitations: unsigned executable; no independent audit; no verified antivirus report for this exact release; compiler warnings remain; no measured real-world detection-rate benchmark, and the false-positive check covers four clean machines rather than a population; operator-managed data retention. This release does not claim superiority to VAC, WarGods or ECD, detection of every cheat, or immunity to bypass.

See `VALIDATION.md`, `PRIVACY.md`, and `VERIFY.md` for evidence and limitations.
