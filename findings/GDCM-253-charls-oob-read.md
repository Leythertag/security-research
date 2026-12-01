## Summary

When decoding a JPEG-LS image, `JlsCodec::DoRegular()` indexes a fixed 16-element array
of Golomb decode tables with a parameter `k` taken from the current context:

```cpp
// Utilities/gdcmcharls/scan.h
extern CTable decodingTables[16];
...
int32_t k = ctx.GetGolomb();
...
const Code& code = decodingTables[k].Get(STRATEGY::PeekByte());   // scan.h:248
```

`GetGolomb()` derives `k` in an **unbounded** loop, guarded only by a debug-only `ASSERT`
(compiled out under `NDEBUG`):

```cpp
// Utilities/gdcmcharls/context.h
int32_t k = 5;
for(; (Ntest << k) < Atest; k++)
{
    ASSERT(k <= 32);
}
return k;
```

The context values are updated from decoded sample errors, so a crafted or corrupt
JPEG-LS stream can drive `k >= 16`. `decodingTables[k]` then indexes past the 16-element
array (an out-of-bounds read), surfacing in `Code::GetLength()`:

```
ERROR: AddressSanitizer: global-buffer-overflow ... READ of size 4
    #0 Code::GetLength() const         Utilities/gdcmcharls/lookuptable.h:32
    #1 JlsCodec<...>::DoRegular(...)    Utilities/gdcmcharls/scan.h:249
    #2 JlsCodec<...>::DoLine(...)       Utilities/gdcmcharls/scan.h:669
    #3 JlsCodec<...>::DoScan(...)       Utilities/gdcmcharls/scan.h:748
    ...
    JPEGLSCodec::DecodeByStreamsCommon  Source/MediaStorageAndFileFormat/gdcmJPEGLSCodec.cxx:203
    gdcm::Bitmap::TryJPEGLSCodec        Source/MediaStorageAndFileFormat/gdcmBitmap.cxx:731
0x... is located 124 bytes after global variable 'decodingTables' ... of size 32768
```

It is reachable from `gdcm::ImageReader::Read()` on an untrusted DICOM whose pixel data
uses a JPEG-LS transfer syntax (`1.2.840.10008.1.2.4.80` / `.81`).

**Impact:** out-of-bounds **read** → crash (DoS) and potential out-of-bounds information
exposure. This is a read, not a write; I have no evidence of corruption or code execution.

## Fix

`decodingTables` is only a fast path for small `k`; the existing `else` branch already
decodes any `k` via `DecodeValue(k, ...)`. Only use the table when `k` is in range:

```diff
     int32_t ErrVal;
-    const Code& code = decodingTables[k].Get(STRATEGY::PeekByte());
+    // decodingTables only has entries for k in [0,16); a corrupt or crafted
+    // stream can drive the Golomb parameter k past that (GetGolomb() is only
+    // bounded by a debug ASSERT), so fall back to the general decoder instead
+    // of indexing the table out of bounds.
+    static const Code NOCODE(0, 0);
+    const Code& code = (k < 16) ? decodingTables[k].Get(STRATEGY::PeekByte()) : NOCODE;
     if (code.GetLength() != 0)
```

When `k >= 16`, `code` is the sentinel (`GetLength() == 0`), so control flows into the
same general-decoder path already taken on a table miss — no behavior change for valid
streams.

## Validation

Built `master` with and without this change (clang, ASan + UBSan):

- All **5** distinct crash inputs that reproduce the `global-buffer-overflow` on the
  unpatched build exit **cleanly** on the patched build (0 of 5 still crash).
- **No regression:** real JPEG-LS DICOMs from the project's own test data
  (`D_CLUNIE_CT1_JLSL`, `D_CLUNIE_CT1_JLSN`, …) decode identically before and after.

## Reproducer

A JPEG-LS DICOM (~54 KB) reproduces the out-of-bounds read under ASan via
`ImageReader::Read()`. It's a bit large to inline here — happy to attach it or share it
in whatever form is convenient. The trigger is any JPEG-LS scan that drives the Golomb
parameter `k` to 16 or more in `DoRegular`.

Note: this is GDCM's bundled CharLS (© 2007–2010); upstream CharLS has since been
rewritten, so this change targets the vendored copy.

