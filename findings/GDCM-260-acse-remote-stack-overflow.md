## Summary

Seven A-ASSOCIATE sub-item parsers in `Source/MessageExchangeDefinition/` read a 16-bit length from the (untrusted) PDU stream and then `is.read()` that many bytes into a fixed **256-byte stack buffer**, bounded only by a `gdcm_assert()` that is **compiled out under `NDEBUG`**:

```cpp
uint16_t itemlength;
is.read( (char*)&itemlength, sizeof(ItemLength) );   // from the PDU, up to 65535
...
char name[256];
gdcm_assert( itemlength < 256 );   // NDEBUG: no-op
is.read( name, itemlength );        // overflows name[256]
```

Affected `::Read()` implementations:
- `ApplicationContext` (`gdcmApplicationContext.cxx`)
- `AbstractSyntax` (`gdcmAbstractSyntax.cxx`)
- `TransferSyntaxSub` (`gdcmTransferSyntaxSub.cxx`)
- `ImplementationClassUIDSub`, `ImplementationVersionNameSub`
- `SOPClassExtendedNegociationSub`, `RoleSelectionSub` (these read a `uidlength`, same pattern)

**Reachability (remote).** These parse sub-items of **A-ASSOCIATE-RQ and -AC** PDUs, so a crafted association PDU from a malicious peer overflows the stack of:
- a GDCM **SCU** parsing the server's A-ASSOCIATE-AC (e.g. `gdcmscu` doing C-ECHO/C-FIND/C-MOVE/C-STORE against an attacker-controlled host), and
- a GDCM **SCP** parsing a client's A-ASSOCIATE-RQ.

No local file is involved — it is a **remote** stack-based buffer overflow (CWE-121): a remote crash (DoS), and potential RCE depending on build hardening (stack canaries turn most instances into a controlled abort).

AddressSanitizer on the exact pattern (`is.read(name, 1000)` into `char name[256]`):

```
==ERROR: AddressSanitizer: stack-buffer-overflow ...
WRITE of size 1000 ...
    in ...basic_streambuf...xsgetn
```

## Fix

Replace each `NDEBUG`-only assert with a runtime check that rejects a length not fitting the buffer:

```cpp
if( itemlength >= sizeof(name) ) { is.setstate( std::ios::failbit ); return is; }
```

Conformant sub-items (DICOM UIDs ≤ 64 bytes; application-context and version names well under 256) are unaffected.

## Validation

- All 7 patched translation units compile cleanly (clang-18, GDCM's own build).
- The out-of-bounds write is demonstrated under ASan on the exact `is.read(name, >256)` pattern (above). I have deliberately **not** built a live malicious-PDU exploit.
