## Summary

`csaIsPhaseMap()` (`console/nii_dicom.cpp`) allocates `xx2_Len + 1` bytes for a CSA item
string, but then copies a **fixed `sizeof(itemCSA.xx2_Len)` (= 4) bytes** into it:

```c
char *cString = (char *)malloc(sizeof(char) * (itemCSA.xx2_Len + 1));
memcpy(cString, &buff[lPos], sizeof(itemCSA.xx2_Len)); // copies 4 bytes
...
if (strcmp(cString, "CC:ComplexAdd") == 0)
    return true;
```

The only guard is `itemCSA.xx2_Len > 0`. For a CSA item whose length field is **1 or 2**, the
destination is only 2–3 bytes, so the 4-byte `memcpy` writes **past the heap allocation**
(CWE-787 out-of-bounds write). The buffer is also **never NUL-terminated** before `strcmp()`,
an out-of-bounds read of the heap.

**Reachability:** called from the CSA parser as
`CSA->isPhaseMap = csaIsPhaseMap(&buff[lPos], tagCSA.nitems);` while reading the Siemens CSA
"ImageHistory" tag, so it is reachable from converting a crafted DICOM with a short CSA item.

The sibling CSA parsers (`csaMultiFloat`, `csaMultiDouble`, `csaICEdims`) handle this correctly —
they copy `xx2_Len` bytes and NUL-terminate. `csaIsPhaseMap` looks like it missed that pattern.

## Fix

Copy `xx2_Len` payload bytes and NUL-terminate (matching the siblings); also null-check the
allocation and `free()` on the match path:

```diff
 char *cString = (char *)malloc(sizeof(char) * (itemCSA.xx2_Len + 1));
-memcpy(cString, &buff[lPos], sizeof(itemCSA.xx2_Len));
+if (cString == NULL) {
+    lPos += ((itemCSA.xx2_Len + 3) / 4) * 4;
+    continue;
+}
+memcpy(cString, &buff[lPos], itemCSA.xx2_Len);
+cString[itemCSA.xx2_Len] = '\0';
 lPos += ((itemCSA.xx2_Len + 3) / 4) * 4;
-if (strcmp(cString, "CC:ComplexAdd") == 0)
+if (strcmp(cString, "CC:ComplexAdd") == 0) {
+    free(cString);
     return true;
+}
 free(cString);
```

## Validation

AddressSanitizer on the exact pattern (`malloc(xx2_Len+1)` then `memcpy` of `sizeof(xx2_Len)`
bytes, with `xx2_Len = 1`):

```
==ERROR: AddressSanitizer: heap-buffer-overflow  WRITE of size 4
    #1 ... in main csa_demo.c:18
0x... is located 0 bytes after 2-byte region [...]
SUMMARY: AddressSanitizer: heap-buffer-overflow in main
```

With the patch the copy stays in bounds, the string is NUL-terminated, and valid CSA items
parse unchanged.
