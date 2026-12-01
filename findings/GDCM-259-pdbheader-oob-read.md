## Summary

`PDBHeader::readprotocoldatablock()` (`Source/DataStructureAndEncodingDefinition/gdcmPDBHeader.cxx`) reads a 4-byte length from the start of the (untrusted) GE "Protocol Data Block" private element and uses it without validating it against the buffer:

```cpp
memcpy(&len, input, sizeof len);               // no inputlen >= 4 check
...
if( len + 4 + 1 == inputlen ) { ... }          // evaluated in uint32_t
else if( len + 4 == inputlen ) { ... }
...
std::string str( input + offset, input + len );
```

Two memory-safety problems:

1. **Unchecked 4-byte read.** `memcpy(&len, input, 4)` runs with no check that the element holds at least 4 bytes → out-of-bounds read for a 1–3 byte element.

2. **Integer overflow → large OOB read.** The equality tests are computed in `uint32_t`, so they wrap: `len == 0xFFFFFFFF` with `inputlen == 4` satisfies `len + 4 + 1 == inputlen` (`0xFFFFFFFF + 5 == 4 (mod 2^32)`). The code then constructs `std::string( input + 4, input + 0xFFFFFFFF )`, reading ~4 GB past a 4-byte heap buffer — an integer-overflow-driven heap **out-of-bounds read** (CWE-190 → CWE-125). (A `len < offset` similarly makes `first > last`.)

**Reachability (untrusted input).** `PDBHeader::LoadFromDataElement()` calls `readprotocoldatablock( bv->GetPointer(), bv->GetLength(), … )` on the GE private element `(0025,xx1b)` "GEMS_SERS_01". It's invoked by `gdcmdump` (`Applications/Cxx/gdcmdump.cxx:1022`) and `gdcmxml`, and by any library user of `gdcm::PDBHeader`, on an untrusted DICOM. (Like the CSA header, this is an explicit private-blob parser, not the default image-decode path.)

AddressSanitizer on the exact pattern (a 4-byte heap buffer, `std::string(buf+4, buf+24)`):

```
==ERROR: AddressSanitizer: heap-buffer-overflow ...
READ of size 20 ...
SUMMARY: AddressSanitizer: heap-buffer-overflow ... in std::string construction
```

**Impact:** out-of-bounds **read** → crash (DoS) and potential out-of-bounds information exposure. This is a read, not a write; no evidence of corruption or code execution.

## Fix

- Reject `inputlen < sizeof(len)` before the `memcpy`.
- Validate the `[offset, len)` range against `inputlen` before building the string (`if( offset > len || len > inputlen ) return 1;`). This rejects the wrapped/overflowed `len` and the `first > last` case.

Conformant Protocol Data Blocks (where `len` is tied to `inputlen` by the equality tests) are unaffected.

## Validation

- The patched `gdcmPDBHeader.cxx` compiles cleanly (clang, GDCM's own build).
- Found by source audit of GDCM's private-blob parsers; the OOB read is demonstrated under ASan on the exact pattern (above). I have deliberately **not** attached a crafted DICOM.
