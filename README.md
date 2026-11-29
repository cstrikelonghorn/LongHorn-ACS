<div align="center">
  <img src="docs/assets/banner.svg" alt="LongHorn ACS — Anti-Cheat Scanner" width="100%" />

  <a href="https://github.com/cstrikelonghorn/LongHorn-ACS/releases/tag/v1.3.1"><img alt="Download 1.3.1" src="https://img.shields.io/badge/1_Download-v1.3.1-ff6a1f?style=for-the-badge&logo=github" /></a>&nbsp;
  <a href="#-the-app"><img alt="The App" src="https://img.shields.io/badge/2_The_App-Screenshots-191c22?style=for-the-badge" /></a>&nbsp;
  <a href="#-faq"><img alt="FAQ" src="https://img.shields.io/badge/3_FAQ-Answers-191c22?style=for-the-badge" /></a>&nbsp;
  <a href="https://www.cslonghorn.com"><img alt="Website" src="https://img.shields.io/badge/cslonghorn.com-Website-191c22?style=for-the-badge" /></a>

  <br/><br/>

  ![Windows](https://img.shields.io/badge/Windows-10%2F11_x86%20%2F%20x64-0078D4?style=flat-square&logo=windows&logoColor=white)
  ![Version](https://img.shields.io/badge/Version-1.3.1-ffb020?style=flat-square)
  ![Build](https://img.shields.io/badge/Build-Single_Executable-00c853?style=flat-square)
  ![Status](https://img.shields.io/badge/Status-Release_1.3.1-ff6a1f?style=flat-square)

  **Evidence-based anti-cheat for Counter-Strike 1.6.**<br/>
  A Windows scanner, a web report dashboard and a ReHLDS server engine —<br/>
  built to collect strong evidence, explain it clearly, and leave every ban to a human.

</div>

<br/>

> [!IMPORTANT]
> **Public distribution and transparency repository.** Scanner source, detection databases, server code, credentials and player reports are **not** published here. This repository is not an open-source release of the scanner.

## 🧭 What is ACS?

| | |
|:---|:---|
| 🖥️ **Desktop scanner** | A Windows app that attaches to a running `hl.exe`, inventories the game, and checks it against a signature database and an artifact corpus before uploading a signed report. |
| 🌐 **Report dashboard** | The operator-side web service that stores reports, shows what was found, and separates confirmed detections from lower-confidence review items. |
| 🛡️ **Server engine** | An optional ReHLDS plugin that analyses how a player actually plays — aim, recoil, movement, timing — with no client cooperation. |

## 📸 The App

| Ready | Scanning |
|:---:|:---:|
| ![Ready screen](docs/assets/app.png) | ![Scanning](docs/assets/app-scanning.png) |

| Detected | Review |
|:---:|:---:|
| ![Detected](docs/assets/app-detected.png) | ![Review](docs/assets/app-warning.png) |

<div align="center">

Every scan ends in a written disclosure: the signed report uploads automatically to your configured operator.

</div>

## 🔍 What the scanner checks

| | |
|:---|:---|
| 🧩 **Module integrity** | Engine code compared **byte-for-byte** against the file on disk — inline hooks, detours, mid-function patches, IAT and EAT hooks. |
| 🧠 **Memory evidence** | Private executable regions that back no file on disk — the manual-map signature. |
| 👁️ **External-cheat probes** | Processes holding read/write handles on the game, foreign threads, overlay windows. |
| 📜 **Database policy** | Current server rules at each scan; [exact filenames from the detection database](DATABASE_POLICY.md), administrator overrides and verified content hashes. |
| 📁 **Game folder** | Code files in the game install folder hashed against verified cheat hashes, so a renamed known cheat is still found. A known cheat file name gives a review warning, with the file's SHA-256 recorded for an admin. |
| 🕓 **Recent history (12 h)** | Windows execution, download and deletion traces from the last 12 hours — Prefetch, BAM, UserAssist, jump lists, recent files, browser download lists, Recycle Bin, NTFS journal and Windows Defender events — matched only against cheat names and hashes. Name and trace matches are review warnings; only a verified hash match is a detection. |
| 🗂️ **Processes & drivers** | Running executable hashes and OS-reported driver inventory with signature state. |
| 🎮 **Client recognition** | Steam, NextClient, GSClient, GoldClient, RevEmu/RevCrew, SmartSteamEmu, Goldberg — identified, not flagged. |
| 🗃️ **Artifact corpus** | Historical hash context for review; prevalence alone does not certify a file as clean. |

## 🚀 Start

1. Download `ACScanner.exe` from the [tagged release](https://github.com/cstrikelonghorn/LongHorn-ACS/releases/tag/v1.3.1) and compare its SHA-256 with the release's [`CHECKSUMS.sha256`](https://github.com/cstrikelonghorn/LongHorn-ACS/releases/download/v1.3.1/CHECKSUMS.sha256):<br/>`539c82d58b2e060758e828d7fffbd60f5b6f2d33f6c638f45a5fb068e14d0d45`
2. The executable is single-file and portable — no installer needed.
3. The build connects directly to `https://cslonghorn.com/acs/api.php` or can be configured via `%APPDATA%\LongHorn ACS\acp-settings.json`.
4. Start Counter-Strike, open `ACScanner.exe`, and read the disclosure before scanning.
5. Click **Scan** to begin. When complete, the signed report uploads automatically.

## 🛡️ Transparency

Version **1.3.1** is an official release. The app is **unsigned** and **not independently audited**. No verified antivirus analysis for this exact build is claimed. A GitHub download or matching checksum is not a guarantee of safety.

> [!NOTE]
> The documents below were written for 1.2.1 and are being updated for 1.3.x. The game-folder and 12-hour recent-history checks listed above are not yet described in them. For 1.3.1, use the checksum and notes on the [release page](https://github.com/cstrikelonghorn/LongHorn-ACS/releases/tag/v1.3.1).

| | |
|:---|:---|
| 📦 [**Release**](https://github.com/cstrikelonghorn/LongHorn-ACS/releases/tag/v1.3.1) | Tagged official release binaries |
| 🔐 [**CHECKSUMS.sha256**](https://github.com/cstrikelonghorn/LongHorn-ACS/releases/download/v1.3.1/CHECKSUMS.sha256) | Verify your download |
| 📋 [**FILE-MANIFEST.json**](FILE-MANIFEST.json) | Exact file manifest of the build |
| 🧾 [**DEPENDENCIES.json**](DEPENDENCIES.json) | Dependency inventory |
| ✅ [**VERIFY.md**](VERIFY.md) | Step-by-step verification |
| 🔎 [**VALIDATION.md**](VALIDATION.md) | What was validated, and how |
| 🔏 [**PRIVACY.md**](PRIVACY.md) | Data collected, retention, operator control |
| 🚨 [**SECURITY.md**](SECURITY.md) | Security reporting |
| 📝 [**Release notes**](https://github.com/cstrikelonghorn/LongHorn-ACS/releases/tag/v1.3.1) | What changed in this release |

## ❓ FAQ

<details>
<summary><b>Is the scanner a virus or malware?</b></summary>
No. It is a read-only inspection tool. It opens the game process to read memory, hashes files and uploads a report — it does not inject code, modify the game, or run in the background.
</details>

<details>
<summary><b>Does it ban players automatically?</b></summary>
No. ACS produces evidence. A confirmed detection is strong evidence; every ban or kick is a human operator's decision.
</details>

<details>
<summary><b>Will it flag Steam, Discord or MSI Afterburner?</b></summary>
No. Known overlays, injectors and CS 1.6 clients are recognised by name and hash, and common files seen on many distinct machines are learned as clean instead of being flagged for rarity.
</details>

<details>
<summary><b>Does it work with non-Steam clients and emulators?</b></summary>
Yes — NextClient, GSClient, GoldClient, RevEmu/RevCrew, SmartSteamEmu and Goldberg are identified so their own engine changes are not treated as cheating.
</details>

<details>
<summary><b>Do I need administrator rights?</b></summary>
The scan runs without elevation, but running as administrator allows deeper memory and process inspection and produces more complete evidence.
</details>

<details>
<summary><b>Does the game have to be running?</b></summary>
Yes. The scanner attaches to a live <code>hl.exe</code> — start Counter-Strike first.
</details>

<details>
<summary><b>What data leaves my PC?</b></summary>
Only what the report disclosure details, sent securely over HTTPS. Details in <a href="PRIVACY.md">PRIVACY.md</a>.
</details>

<details>
<summary><b>Why is the build unsigned?</b></summary>
This release is distributed directly by the operator; verify the SHA-256 checksum against the release's <a href="https://github.com/cstrikelonghorn/LongHorn-ACS/releases/download/v1.3.1/CHECKSUMS.sha256">CHECKSUMS.sha256</a>.
</details>

<details>
<summary><b>Where is the source code?</b></summary>
This is a distribution and transparency repository. The scanner source is not published here.
</details>

---

<div align="center">

**[⬇️ Download](https://github.com/cstrikelonghorn/LongHorn-ACS/releases/tag/v1.3.1)** · **[✅ Verify](VERIFY.md)** · **[🔏 Privacy](PRIVACY.md)** · **[🚨 Security](SECURITY.md)** · **[🌐 cslonghorn.com](https://www.cslonghorn.com)**

<sub>Copyright © 2026 <b>LongHorn</b> — all rights reserved. Not affiliated with or endorsed by Valve, GitHub or Microsoft.<br/>
Counter-Strike, Half-Life and Steam are trademarks of their respective owners.</sub>

</div>
