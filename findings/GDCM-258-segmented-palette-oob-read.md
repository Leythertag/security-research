## Summary

`ExpandPalette()` in `Source/MediaStorageAndFileFormat/gdcmSegmentedPaletteColorLookupTable.cxx` walks the Segmented Palette Color Lookup Table building segments, but never validates a segment's declared extent against the end of the LUT buffer:

```cpp
// DiscreteSegment: _last = first + 2 + first[1];   // first[1] is read from the data
// Expand():        std::copy(this->_first + 2, this->_last, back_inserter(expanded));
```

A crafted segmented LUT with a large per-segment length makes `_last` point past the buffer, so `std::copy(first+2, _last, …)` reads out of bounds. Reading `*(first+1)` for a segment that sits at the very end of the buffer is itself an OOB read. Separately, `IndirectSegment::Expand()` runs `while( std::distance(ppHeadSeg, ppSeg) < nNumCopies )` incrementing `ppSeg` without testing `instances.end()` — with `nNumCopies` attacker-controlled the `std::map` iterator walks **past the end** (the `gdcm_assert( ppSeg != instances.end() )` is compiled out under `NDEBUG`).

**Reachability (untrusted input, release builds).** `PixmapReader` reads a `PALETTE_COLOR` image, and when the Segmented Palette element `(0028,1221/1222/1223)` is present it creates a `SegmentedPaletteColorLookupTable` and calls `lut->SetLUT( type, lut_raw->GetPointer(), lut_raw->GetLength() )` → `ExpandPalette()` (`gdcmPixmapReader.cxx:316-321`). So **opening the image is enough**. The `gdcm_assert(0 && "Please report this image")` at `gdcmPixmapReader.cxx:266` — and the `gdcm_assert` inside `IndirectSegment` — are `NDEBUG`-only, which is why asserts-on fuzzers never reach this.

AddressSanitizer on the `DiscreteSegment` pattern (a 4-entry buffer, declared length 100):

```
==ERROR: AddressSanitizer: heap-buffer-overflow ...
READ of size 2 ...
```

**Impact:** out-of-bounds **read** → crash (DoS) and potential out-of-bounds information exposure when reading an untrusted image. This is a read, not a write.

## Fix

- In `ExpandPalette`, compute the buffer end (`raw_values + length / sizeof(EntryType)`), require the opcode + length word to be in range before classifying a segment, and reject any segment whose `Last()` exceeds the buffer (or does not advance).
- In `IndirectSegment::Expand`, stop the copy loop at `instances.end()`.

Conformant segmented palettes (segments that stay within the declared LUT length) are unaffected.

## Validation

- The patched `gdcmSegmentedPaletteColorLookupTable.cxx` compiles cleanly (clang, GDCM's own build).
- Found by source audit; the OOB read is demonstrated under ASan on the exact `DiscreteSegment` copy pattern (above). I have deliberately **not** attached a crafted DICOM.
