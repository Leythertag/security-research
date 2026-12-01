## Summary

`readCSAImageHeader()` (`console/nii_dicom.cpp`) caps `lnTag` (≤ 128) but never bounds `lPos`
against `lLength` inside the tag/item walk. `tagCSA.nitems` and `itemCSA.xx2_Len` are read
straight from the attacker-controlled CSA value (0029,1010), so a crafted header advances `lPos`
past the buffer and `memcpy(&tagCSA / &itemCSA, &buff[lPos], …)` reads **out of bounds** → crash.

This is the segfault reported in **issue #633**. The fix for #633 bounded the tag *count*
(`lnTag ≤ 128`) but not `lPos`/`nitems`, so a header with a valid `lnTag` but an inflated
`nitems` still walks off the end — the gdb backtrace in #633 crashes at exactly
`memcpy(&itemCSA, &buff[lPos], sizeof(itemCSA))`, which this bounds.

## Fix

Stop the walk when the next `tagCSA`/`itemCSA` read would extend past `lLength` (the `lPos < 0`
check also stops a wrap from a huge `xx2_Len` advance):

```diff
 for (int lT = 1; lT <= lnTag; lT++) {
+    if ((lPos < 0) || (lPos + (int)sizeof(tagCSA) > lLength)) // issue 633
+        break;
     memcpy(&tagCSA, &buff[lPos], sizeof(tagCSA));
     ...
     for (int lI = 1; lI <= tagCSA.nitems; lI++) {
+        if ((lPos < 0) || (lPos + (int)sizeof(itemCSA) > lLength)) // issue 633
+            break;
         memcpy(&itemCSA, &buff[lPos], sizeof(itemCSA));
```

## Validation

AddressSanitizer on a replica of the walk with the real struct sizes (`TCSAtag` 84 B, `TCSAitem`
16 B), given a buffer of header + one tag and no item bytes but `nitems > 0`:

```
==ERROR: AddressSanitizer: heap-buffer-overflow  READ of size 16
0x... is located 0 bytes after 100-byte region
SUMMARY: AddressSanitizer: heap-buffer-overflow in walk
```

With the patch the walk stops at the end of the CSA value and conformant headers parse unchanged.

## Note

The CSA value sub-parsers (`csaMultiFloat` / `csaMultiDouble` / `csaICEdims` / `csaIsPhaseMap`)
read item payloads with the same `&buff[lPos]`-without-length pattern. This PR bounds the main
tag/item walk (the path #633 crashed on); I'm happy to follow up with the same bounding for the
sub-parsers if you'd like.
