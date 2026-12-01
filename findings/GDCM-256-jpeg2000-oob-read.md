## Summary

`JPEG2000Codec::GetHeaderInfo(const char*, size_t, ...)` and the copy of the same logic in `JPEG2000Codec::DecodeByStreamsCommon()` both test the start of the input against the JP2 signature with:

```cpp
const char jp2magic[] = "\x00\x00\x00\x0C\x6A\x50\x20\x20\x0D\x0A\x87\x0A"; // sizeof == 13
if( memcmp( src, jp2magic, sizeof(jp2magic) ) == 0 )
```

`memcmp` reads `sizeof(jp2magic) == 13` bytes from `src` **without checking the buffer actually holds 13 bytes**. When the input is shorter than 13 bytes, the compare reads past the end of the heap allocation.

**Reachability (untrusted input).** `Bitmap::TryJPEG2000Codec()` passes the first pixel-data fragment straight in — `codec.GetHeaderInfo( bv2.GetPointer(), bv2.GetLength(), ts2 )` (`gdcmBitmap.cxx:824`), guarded only by `frag.IsEmpty()` — and the `std::istream` overload does `char *dummy_buffer = new char[buf_size]` (`gdcmJPEG2000Codec.cxx:1674`) before the same memcmp. So a JPEG 2000-encapsulated DICOM (transfer syntax `1.2.840.10008.1.2.4.90` / `.91`) whose first fragment is 1–12 bytes makes the compare read out of bounds.

AddressSanitizer on the exact pattern (a `new char[5]` buffer compared with `memcmp(src, jp2magic, 13)`):

```
==ERROR: AddressSanitizer: heap-buffer-overflow ...
READ of size 13 ...
    #1 memcmp
SUMMARY: AddressSanitizer: heap-buffer-overflow ... in upstream(...)
```

**Impact:** out-of-bounds **read** → crash (denial of service) and potential out-of-bounds information exposure when parsing an untrusted image. This is a read, not a write; I have no evidence of memory corruption or code execution.

## Fix

Guard each compare with `file_length >= sizeof(jp2magic)` (both sites already have the length in scope). A buffer shorter than the magic cannot be the JP2 signature, so it falls through to the J2K-codestream branch; inputs with a valid (≥ 13-byte) header are unaffected. Note the guard can never change the outcome for conformant data: whenever the memcmp *would* match, the first 13 bytes are the magic (which contains no truncation), so `file_length >= 13` already holds.

## Relationship to #240

This is a **different** location from #240. That PR bounds the marker walk inside `parsej2k_imp` / `parsejp2_imp` (the `cur_size -= lenmarker` underflow). This one is the `memcmp` against `jp2magic` that runs in `GetHeaderInfo` / `DecodeByStreamsCommon` *before* `parsej2k_imp` is ever called; #240's diff does not touch these lines. The two are complementary.

## Validation

- The patched `gdcmJPEG2000Codec.cxx` compiles cleanly (clang, GDCM's own build).
- Found by a source audit of the JPEG 2000 header path; I observed the size-13 heap OOB read under ASan on this pattern (shown above). I have deliberately **not** attached a crafted DICOM.

