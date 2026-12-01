## Summary

`LookupTable::Allocate()` sizes the `RGB` buffer for the sample depth — `256*3` bytes for 8-bit, `65536*2*3` for 16-bit. `LookupTable::SetLUT()` then writes `RGB[3*i+type]` for `i` in `[0, Length[type])`:

```cpp
for( unsigned int i = 0; i < Internal->Length[type]; ++i )
  Internal->RGB[3*i+type] = array[i*mult+offset];   // RGB sized 256*3 for 8-bit
```

`Length[type]` is the entry count from the palette LUT descriptor `(0028,1101-1103)`, and `SetLUT` only validates `RGB` against it when `!IncompleteLUT`:

```cpp
if( !IncompleteLUT ) {
  if( Internal->RGB.size() != 3*Internal->Length[type]*(BitSample/8) ) { ... return; }
}
```

A descriptor whose length is neither `0` nor `256` sets `IncompleteLUT = true` (intended for LUTs *smaller* than 256), which **skips** that check — and nothing bounds the length from **above**. An 8-bit `PALETTE_COLOR` image whose descriptor claims e.g. `65535` entries (with a matching 65535-byte LUT data element so the internal length test passes) drives the loop to write `RGB[3*i]` far past the 768-byte buffer: a heap **out-of-bounds write** (CWE-787). The in-loop `gdcm_assert( 3*i+type < RGB.size() )` is compiled out under `NDEBUG`.

**Reachability (untrusted input).** `PixmapReader`, on a `PALETTE_COLOR` image, calls `lut->Allocate(...)` then `lut->SetLUT( type, lut_raw->GetPointer(), lut_raw->GetLength() )` (`gdcmPixmapReader.cxx:302/320`) — the LUT is filled before any length validation. Just reading the image reaches it.

AddressSanitizer on the exact pattern (`Length=65535` into a 768-byte `RGB`):

```
==ERROR: AddressSanitizer: heap-buffer-overflow ...
WRITE of size 1 ...
```

**Impact:** heap out-of-bounds **write** with attacker-controlled data and extent → memory corruption / crash when reading an untrusted image.

## Fix

Add a capacity check on the `IncompleteLUT` path: reject a descriptor entry count that would not fit in the `RGB` buffer `Allocate()` produced (`3 * Length[type] * (BitSample/8) > RGB.size()`). Legitimate incomplete LUTs (length < 256) still fit and are unaffected; the `!IncompleteLUT` path keeps its existing exact-size check.

## Validation

- The patched `gdcmLookupTable.cxx` compiles cleanly (clang, GDCM's own build).
- Found by source audit; the OOB write is demonstrated under ASan on the exact loop (above). I have deliberately **not** attached a crafted DICOM.
