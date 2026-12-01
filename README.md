# Security Research

Memory-safety vulnerability research in open-source C/C++ software, by **Leyth Mikati**
([@Leythertag](https://github.com/Leythertag)). I find memory-corruption bugs in file-format and
network parsers — through **manual source-code auditing** and **coverage-guided fuzzing** — write
the fix, validate it under AddressSanitizer, and disclose it responsibly upstream.

> **Summary:** a merged fix in **TagLib** and **7 memory-safety fixes under review in GDCM**
> (including a **remotely-triggerable stack buffer overflow** in its DICOM network stack), plus
> **3 memory-safety bugs independently found in dcm2niix** (the standard neuroimaging DICOM→NIfTI
> converter) that its maintainer had already fixed in the development branch.

---

## Methodology

- **Manual audit.** Read hand-written parsers for the classic pattern: a length/count field taken
  from untrusted input and used to index or copy into a buffer *without a runtime bounds check*.
- **Coverage-guided fuzzing.** A self-built, containerized fuzzing farm (`libFuzzer` +
  AddressSanitizer/UBSan, OSS-Fuzz-style build recipes, network-isolated).
- **Validation.** Every fix is confirmed by recompiling the patched translation unit under
  AddressSanitizer: the crash is gone and valid inputs still parse. I deliberately did **not**
  build weaponized exploits — this is defensive flaw-and-fix work.

### The recurring root cause (GDCM)

Most of the GDCM bugs share one root cause worth highlighting:

```cpp
uint16_t itemlength;
is.read((char*)&itemlength, sizeof(itemlength));  // attacker-controlled, up to 65535
char name[256];
gdcm_assert(itemlength < 256);                    // compiled out under NDEBUG — a no-op
is.read(name, itemlength);                         // overflows name[256]
```

The only guard is a `gdcm_assert()`, which is **stripped under `NDEBUG`** — exactly how shipped
builds are compiled. That is also why assertion-enabled fuzzers never reached these: the assert
aborts in a debug build, so the overflow only exists in release.

---

## Findings

### ⚠ Headline — Remote stack buffer overflow, GDCM DICOM network layer

**[GDCM #260](https://github.com/malaterre/GDCM/pull/260)** · CWE-121 · **remote** · under review

Seven A-ASSOCIATE sub-item parsers in GDCM's DICOM networking (`Source/MessageExchangeDefinition/`)
read a 16-bit length from the PDU stream and `read()` that many bytes into a fixed 256-byte stack
buffer, guarded only by the `NDEBUG`-stripped assert above. Reachable **remotely** — no local file
involved — from both sides of an association:

- a GDCM **SCU** parsing a malicious server's `A-ASSOCIATE-AC` (e.g. `gdcmscu` doing
  C-ECHO/C-FIND/C-MOVE against an attacker-controlled host), and
- a GDCM **SCP** parsing a client's `A-ASSOCIATE-RQ`.

Remote crash (DoS); potential RCE absent stack hardening. Validated with AddressSanitizer
(`WRITE of size 1000` into `char name[256]`). Fix: replace each assert with a runtime length check.

### GDCM — memory-corruption bugs (manual audit)

| PR | Bug | Class | Reached by |
|----|-----|-------|-----------|
| [#255](https://github.com/malaterre/GDCM/pull/255) | CSA-header item length `new char[len+1]`, then `val[len]=0` | integer-overflow → heap **OOB write** (CWE-190→787) | parsing a CSA header |
| [#257](https://github.com/malaterre/GDCM/pull/257) | `LookupTable::SetLUT` incomplete-palette path writes past a 768-byte RGB buffer | heap **OOB write** (CWE-787) | reading an 8-bit `PALETTE_COLOR` image |
| [#256](https://github.com/malaterre/GDCM/pull/256) | JP2-magic `memcmp(…, 13)` on a buffer shorter than 13 bytes | **OOB read** | JPEG 2000 image decode |
| [#258](https://github.com/malaterre/GDCM/pull/258) | `SegmentedPaletteColorLookupTable::ExpandPalette` unbounded segment copy | **OOB read** | reading a segmented-palette image |
| [#259](https://github.com/malaterre/GDCM/pull/259) | `PDBHeader` length `memcpy(&len,…,4)` + `len+4+1` uint32 wrap → ~4 GB `std::string` | **OOB read** | GE Protocol Data Block (`0025,xx1b`) |
| [#253](https://github.com/malaterre/GDCM/pull/253) | CharLS Golomb `k ≥ 16` indexes `decodingTables[16]` | **OOB read** | JPEG-LS decode |

All reported responsibly with validated fixes; a seventh candidate, #252, was **withdrawn by me as
a duplicate** of an existing report.

### Fuzzing-discovered fixes

| Project | Where it runs | Bug | Status |
|---------|---------------|-----|--------|
| [**TagLib #1496**](https://github.com/taglib/taglib/pull/1496) | KDE audio-metadata library (Amarok, Clementine, many music apps) | Signed-integer-overflow (UB) in the Shorten decoder | ✅ **merged** |
| **dcm2niix** [#1065](https://github.com/rordenlab/dcm2niix/pull/1065) (DICOM→NIfTI converter) | embedded NanoJPEG baseline-JPEG decoder | heap **OOB read** — APP-marker handler ignores a length error before `memcmp` | already fixed upstream (dev) |

### dcm2niix — DICOM parser (manual audit)

dcm2niix is the standard DICOM→NIfTI converter used across neuroimaging research (fMRIPrep, FreeSurfer, BIDS).
These were real bugs I found by audit; the maintainer had **already fixed all of them in the `development` branch**,
so the PRs were closed — a reminder to always diff against the active branch before filing.

| PR | Bug | Class | Reached by |
|----|-----|-------|-----------|
| [#1066](https://github.com/rordenlab/dcm2niix/pull/1066) | `csaIsPhaseMap` copies a fixed 4 bytes into a `malloc(xx2_Len+1)` buffer | heap **OOB write** (CWE-787) | crafted Siemens CSA item |
| [#1067](https://github.com/rordenlab/dcm2niix/pull/1067) | `readCSAImageHeader` walks tags/items with no bound against the buffer length | **OOB read** / crash (CWE-125) — completes the incomplete fix for issue #633 | crafted Siemens CSA header |

---

## Disclosure & ethics

All issues were reported through the projects' public trackers with a clear root-cause analysis,
AddressSanitizer evidence, and a proposed fix. No weaponized or crafted-exploit artifacts were
published. Where a finding turned out to duplicate an existing report, I withdrew it.

## AI assistance

This research is conducted with substantial AI assistance. I use **Claude** (Anthropic) to help
audit source code, analyze crashes, and draft the fixes and writeups; I set the direction and
targets and handle the upstream reporting. Every fix is validated under AddressSanitizer before
submission, and all commits carry a `Co-Authored-By: Claude` trailer to reflect this.
