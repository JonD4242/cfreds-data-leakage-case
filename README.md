# NIST CFReDS Data Leakage Case — KAPE + Eric Zimmerman Tools Analysis

A digital forensics / insider-threat investigation project using the NIST Computer Forensic Reference Data Sets (CFReDS) **"Data Leakage Case"**, analyzed with industry-standard DFIR tooling: **FTK Imager** (evidence mounting) and **KAPE + Eric Zimmerman Tools** (targeted artifact collection and parsing).

## Scenario

The CFReDS Data Leakage Case (NIST, 2015) is a scripted insider-threat scenario: an employee ("Iaman Informant") is suspected of leaking confidential company data to an outside party ("Spy Conspirator") before leaving the organization, using removable USB media and attempting to cover their tracks with anti-forensic tools. NIST publishes a full Windows 7 VM disk image for the case along with an official 60-question answer key describing the ground truth.

## Dataset

- **Source:** [NIST CFReDS Data Leakage Case](https://cfreds-archive.nist.gov/data_leakage_case/data-leakage-case.html)
- **Image analyzed:** `cfreds_2015_data_leakage_pc.dd` — Windows 7 Ultimate SP1 (64-bit) VM disk image, converted from VMDK, 20,378 MB NTFS volume + 100 MB System Reserved partition (21,474,836,480 bytes total)
- **Delivery format:** three 7-Zip archive parts (`pc.7z.001`/`.002`/`.003`, 5.05 GB compressed)

## Integrity Verification

Each downloaded archive part was hashed with `Get-FileHash -Algorithm SHA1` in PowerShell and compared against NIST's published reference hashes before extraction:

| Part | SHA1 (computed) | Matches NIST reference |
|---|---|---|
| pc.7z.001 | F07632FAA66A47088DEB07BDB45CC568E4BF650B | ✅ |
| pc.7z.002 | 5DEE46ABF6FA833268E5AE199A13854CCF42689B | ✅ |
| pc.7z.003 | 1687686F819092E05047F195F102D8FA0C38ED66 | ✅ |

All three parts matched exactly, confirming an uncorrupted download before any analysis began.

## Environment

| Tool | Version | Role |
|---|---|---|
| FTK Imager | 8.3.1.6 (Exterro) | Mounted the extracted `.dd` image as a read-only block device (drive letter) |
| KAPE | 1.3.0.2 | Targeted collection (`!SANS_Triage`) + module orchestration |
| Eric Zimmerman Tools (`!EZParser` module) | various | Parsed collected artifacts into analyst-readable CSV |
| 7-Zip | 26.06 | Extracted the multi-part archive into the raw `.dd` image |

All analysis ran inside a Windows 11 ARM64 VM (UTM) on Apple Silicon, the same environment used for prior projects in this portfolio.

## Methodology

1. Downloaded all three `pc.7z` parts via the VM's Edge browser ("Save link as" — direct navigation to the raw file URLs serves the binary inline rather than downloading it).
2. Verified SHA1 hashes of all three parts against NIST's published values (see above).
3. Extracted the archive with 7-Zip, producing the 20 GB raw `cfreds_2015_data_leakage_pc.dd` image.
4. Mounted the image in FTK Imager (**File → Image Mounting**, Physical & Logical, Block Device/Read Only), which assigned it to drive letters `F:` (System Reserved) and `G:` (main NTFS volume) — confirmed by browsing the live Windows 7 file system (`Documents and Settings`, `Program Files`, `System Volume Information`, etc.) directly in FTK Imager.
5. Ran KAPE against the mounted evidence (`--tsource G: --target !SANS_Triage --module !EZParser`), collecting and parsing registry hives, `$MFT`/`$J`, Windows Event Logs, Prefetch, Jump Lists, LNK files, ShellBags, SRUM/SUM databases, and RecentFileCache in a single pass (18 Eric Zimmerman processors, ~8 minutes total runtime).
6. Filtered every parser's output by its `SourceFile`/`Path` column to isolate rows sourced from the evidence (`Targets\G\...`) from rows incidentally picked up from the live analysis VM itself (see **Methodology Note** below).

## Key Findings

### USB device history (RECmd — USB registry key)
Two distinct USB Mass Storage devices, same vendor/product ID (SanDisk, `VID_0781&PID_5571`) but different serial numbers, were first connected on the same day:

| First connection (UTC) | Serial Number | Device |
|---|---|---|
| 2015-03-24 13:38:00 | 4C530012450531101593 | USB Mass Storage Device |
| 2015-03-24 19:38:09 | 4C530012550531106501 | USB Mass Storage Device |

This is consistent with the case narrative's two removable-media exhibits (an "Authorized USB" and a second, unauthorized device) being connected roughly six hours apart on the same day.

### Insider-threat artifact (LECmd — LNK/shortcut parsing)
A Windows shortcut (`.lnk`) file directly references a resignation letter naming the case's insider persona:

- `Desktop\Resignation_Letter_(Iaman_Informant).docx`
- Created: 2015-03-24 18:48:40 — Modified/Accessed: 2015-03-24 18:59:30

This timestamp falls between the two USB connection events above, consistent with document preparation occurring around the time of the data transfer.

### Anti-forensic tool execution (RecentFileCache)
`ccleaner.exe` and `ccleaner64.exe` appear in the RecentFileCache execution-tracking artifact pulled from the evidence image, corroborating the case narrative's anti-forensic cleanup activity (CCleaner/Eraser).

## Methodology Note: Artifact Provenance Matters

During analysis, a cross-check of KAPE's module output (`LECmd` CSV) revealed that of 441 total LNK records parsed, only 46 actually originated from the evidence image (`SourceFile` path containing `Targets\G\`) — the remaining 395 were LNK files from the live analysis VM itself, picked up because the KAPE module's source parameter (`--msource`) was left pointed at the whole `C:` drive rather than scoped to the evidence's collected-target subfolder. Every finding reported above was verified against each tool's `SourceFile` column to confirm it genuinely originated from the mounted evidence (`G:`) and not from the analysis workstation. This is a useful reminder that KAPE module output must always be provenance-checked, especially when module sourcing and target sourcing point at different drives.

## Manual Review: Browsing the Mounted Image Directly

Beyond the automated KAPE/EZTools pass, the mounted evidence volume was also browsed manually in FTK Imager to inspect the user profile directly, confirming and extending the automated findings:

- **Desktop** (`Users\informant\Desktop`) contains the actual leaked document in three forms — `Resignation_Letter_(Iaman_Informant).docx` (11,893 bytes, matching the LNK target exactly), a 174 KB `.xps` export, and recovered file slack/INDX remnants of a deleted copy — plus a `Google Drive.lnk` shortcut and a deleted `[QAT` folder.
- **Downloads** (`Users\informant\Downloads`) contains `googledrivesync.exe` (860 KB) and `icloudsetup.exe` (69 MB), confirming the insider installed both Google Drive and iCloud sync clients as exfiltration channels.
- **AppData\Local\Google\Drive** confirms the Google Drive desktop client was actually installed and run, not just downloaded.
- **AppData\Local\Microsoft\Outlook** contains a personal `.ost` file literally named `iaman.informant@nist.gov.ost` (16.8 MB, plus file slack and `.tmp` remnants), directly tying the insider persona to a specific email identity used on the machine.
- **$Recycle.Bin** (`S-1-5-21-...-1000`) contains 26 deleted items. Inspecting the `$I` metadata records (which embed the original path/filename even when content is gone) shows every one of them originated from `AppData\Local\Microsoft\Windows\Burn\Burn\` — the Windows Installer bootstrapper cache (e.g. a stock `Chrysanthemum.jpg` wallpaper sample, an `IE11-Windows6.1-...` installer temp file), rather than anything from the leakage itself. The corresponding `$R` (content) records are almost all 0 bytes — the underlying clusters were already reused/overwritten, so this content is not recoverable by simple undelete. As confirmed against NIST's official answer key (see below), this is expected: the confidential files were deleted directly with Shift+Delete (bypassing the Recycle Bin entirely) a day earlier, and the Recycle Bin itself was deliberately emptied the next morning as one step of a documented anti-forensic sequence — so by the time of acquisition it could only ever contain unrelated, incidental OS churn like the Burn-cache debris found here.

## Cross-Check Against NIST's Official Answer Key

NIST publishes a full scenario walkthrough and a 60-question answer key ([PDF](https://cfreds-archive.nist.gov/data_leakage_case/leakage-answers.pdf)) alongside the dataset, including a minute-by-minute "Detailed Behavior of the Suspect" timeline. Comparing it against this analysis:

- **Confirmed matches:** the Outlook OST file path and account (`iaman.informant@nist.gov.ost`), the Google Drive and iCloud installer activity (`googledrivesync.exe`, `icloudsetup.exe`), the resignation letter and its timestamps, and the dual-SanDisk USB device history all line up with the official ground truth.
- **Recycle Bin / anti-forensics, clarified:** the official timeline shows the leaked files were removed from the PC with a plain Shift+Delete on 2015-03-24 (never touching the Recycle Bin), and the real anti-forensic cleanup happened the next morning (2015-03-25): deleting some Outlook emails, wiping `\Desktop\temp` with **Eraser using a DoD 5220.22-M 7-pass overwrite**, emptying the Recycle Bin, Shift+Deleting the Eraser/CCleaner installers, and uninstalling CCleaner and iCloud. So "emptying the Recycle Bin" genuinely was a deliberate anti-forensic step — it just happened to be emptying a folder that, at that moment, held only routine OS debris rather than the leaked documents, which matches what we observed.
- **Scope gap:** NIST also provides a second USB image (RM#2) and a CD-R image (RM#3) that the suspect used to physically carry the data out, plus renamed-file-extension disguises (e.g. `.xlsx` → `.jpg`) and a company network share (`\\10.11.11.128\secured_drive`) the data was staged through. None of that is visible from the PC image alone — this project analyzed the PC image only, so several of NIST's 60 questions (recovering files from RM#2/RM#3, tracing the network drive) are out of scope for what's documented here.

NIST's own graphical summary of the full scenario (reproduced below, from the official answer key — a U.S. government work) lines up well with what this analysis independently recovered from the PC image alone:

![NIST official timeline diagram of the Data Leakage Case scenario](evidence/11-nist-official-timeline-diagram.png)

## Evidence

- `evidence/01-ftkimager-data-leakage-mounted-filesystem.png` — FTK Imager Evidence Tree showing the mounted Windows 7 NTFS volume's root directory
- `evidence/02-kape-eztools-running-against-mounted-image.png` — KAPE mid-run, collecting targets and invoking Eric Zimmerman processors against the mounted image
- `evidence/03-kape-eztools-run-complete.png` — KAPE's completion summary (18 processors executed)
- `evidence/04-lecmd-resignation-letter-lnk.png` — LECmd-parsed LNK metadata for the resignation letter shortcut
- `evidence/05-recmd-usb-device-history.png` — RECmd-parsed USB device history showing both SanDisk device connections
- `evidence/06-ftkimager-desktop-leaked-files.png` — Desktop folder of the `informant` profile, showing the resignation letter in multiple formats plus a Google Drive shortcut
- `evidence/07-ftkimager-downloads-cloud-sync-installers.png` — Downloads folder showing the Google Drive and iCloud sync client installers
- `evidence/08-ftkimager-googledrive-appdata.png` — AppData evidence that the Google Drive client was installed and actively running
- `evidence/09-ftkimager-outlook-ost-informant-email.png` — Outlook OST file tying the insider persona to a specific email address
- `evidence/10-ftkimager-recyclebin-deleted-files.png` — Recycle Bin contents showing a bulk-deletion cleanup event
- `evidence/11-nist-official-timeline-diagram.png` — NIST's own graphical timeline of the full scenario, from the official answer key (reproduced here for reference; NIST publication, a U.S. government work)

## Tools & Techniques Demonstrated

- NIST CFReDS reference dataset acquisition and SHA1 chain-of-custody verification
- Multi-part 7-Zip archive handling and extraction
- FTK Imager block-device image mounting (as opposed to pure file-browsing of a `.dd`)
- KAPE targeted collection against a mounted (non-live) evidence source
- Eric Zimmerman Tools suite: AmcacheParser, AppCompatCacheParser, MFTECmd, RecentFileCacheParser, WxTCmd, EvtxECmd, JLECmd, LECmd, PECmd, RBCmd, RECmd, SBECmd, SQLECmd, SrumECmd, SumECmd
- PowerShell-based CSV analysis/filtering of EZTools output
- Artifact provenance verification — a core DFIR analytical discipline
