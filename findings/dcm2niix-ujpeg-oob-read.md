## Summary

`njDecode()`'s APP0..APP15 marker handler in `console/ujpeg.cpp` calls `njDecodeLength()` and then does:

```c
njDecodeLength();
if (nj.length >= 5) {
    if (marker == 0xE0 && memcmp(nj.pos, "JFIF", 4) == 0) { ... }
    else if (marker == 0xEE && memcmp(nj.pos, "Adobe", 5) == 0 && nj.length >= 12) { ... nj.pos[11] ... }
}
njSkip(nj.length);
```

`njDecodeLength()` **does** reject a truncated/overlong segment — it sets `nj.error` and leaves `nj.pos`/`nj.size` unchanged when `length > size` — but that error is ignored here. So a short APP segment makes `memcmp(nj.pos, …)` read past the end of the input buffer.

**Reproducer (6 bytes):** `FF D8 FF E0 FF 00` — SOI, then an APP0 marker whose declared length `0xFF00` exceeds the 2 remaining bytes. `njDecodeLength()` sets `nj.error`, but `nj.length` (`0xFF00`) ≥ 5, so `memcmp(nj.pos, "JFIF", 4)` reads 4 bytes with only 2 available:

```
==ERROR: AddressSanitizer: heap-buffer-overflow  READ of size 4
    #2 njDecode(void const*, int)  console/ujpeg.cpp:1119  (in memcmp)
0x... is located 0 bytes after 6-byte region
```

**Reachability:** `njDecode()` decodes baseline-JPEG DICOM pixel data (dcm2niix uses NanoJPEG when TurboJPEG is disabled), so this is reachable from converting a DICOM whose pixel data is a crafted/truncated baseline JPEG. Out-of-bounds **read** → crash (DoS) / potential out-of-bounds info disclosure.

## Fix

Honor the error `njDecodeLength()` already reports, before the marker `memcmp()`s. On success `nj.length` is bounded by `nj.size` (njDecodeLength rejects `length > size`), so the 4/5/12-byte reads stay in range; valid JPEGs are unaffected.

```diff
 njDecodeLength();
-if (nj.length >= 5) {
+if (nj.error == NJ_OK && nj.length >= 5) {
```

## How this was found and validated

Found by fuzzing `njDecode()` directly with libFuzzer + AddressSanitizer (a ~20-line harness around the buffer-in API — no DICOM wrapper needed). With the patch, the reproducer exits cleanly (0 ASan errors) and a valid baseline JPEG still decodes unchanged.
