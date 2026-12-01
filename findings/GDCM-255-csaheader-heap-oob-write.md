## Summary

`CSAHeader::LoadFromDataElement()` in `Source/DataStructureAndEncodingDefinition/gdcmCSAHeader.cxx` reads a per-item length `len` straight from the (untrusted) CSA data element and uses it without any upper bound:

```cpp
uint32_t len = item_xx[1];                 // read from the stream, unbounded
...
if( len )
  {
  char *val = new char[len+1];             // len == 0xFFFFFFFF -> new char[0]
  val[len] = 0; // security                // val[0xFFFFFFFF] = 0 -> OOB write
  ss.read(val,len);
```

The only checks before this are `item_xx[2] in {77,205}` and `item_xx[0] == item_xx[1] == item_xx[3]` — neither bounds `len`. When `len == 0xFFFFFFFF`, `len+1` wraps (uint32_t) to `0`, so `new char[len+1]` allocates **0 bytes** and the next statement `val[len] = 0` writes ~4 GB past the allocation: an integer-overflow-driven **heap out-of-bounds write** (CWE-190 → CWE-787). (Values below `0xFFFFFFFF` don't wrap, but still drive an unbounded allocation and read; the bound below fixes both.)

**Reachability.** This is the Siemens private CSA header parser (tags `0029,xx10` / `0029,xx20`). It is reached via `CSAHeader::LoadFromDataElement` — e.g. from `gdcm::SplitMosaicFilter`, or any application that reads CSA headers out of an untrusted Siemens MR DICOM. It is **not** on the ordinary image-decode path, which is why the existing image-decode fuzz harnesses don't exercise it.

**Impact:** out-of-bounds **write** with an attacker-controlled offset → memory corruption / crash when parsing an untrusted DICOM's CSA header.

## Fix

Before allocating, reject any `len` that does not fit in the bytes remaining in the stream — the same remaining-length idiom already used in the J2K / RLE header parsers (cf. #240, #235). Well-formed CSA headers always have their declared bytes present in the element, so they are unaffected; a malformed one now returns `false` instead of writing out of bounds.

## How this was found and validated

Found by a source audit of GDCM's hand-written parsers (not a fuzzer crash on this path). I have deliberately **not** produced a crafted-DICOM reproducer for this one. I validated the fix's logic directly: with `len == 0xFFFFFFFF`, `new char[len+1]` is `new char[0]` (so `val[len] = 0` is out of bounds), and the added guard rejects `0xFFFFFFFF` and any oversized length while accepting every length that fits in the remaining bytes — i.e. no change for conformant input. Happy to walk through the exact item layout if that's useful.

Related: #253 (CharLS Golomb-`k`) is a separate open fix. My #252 turned out to duplicate #240 (same `parsej2k_imp` issue, filed earlier), so I've closed it.

