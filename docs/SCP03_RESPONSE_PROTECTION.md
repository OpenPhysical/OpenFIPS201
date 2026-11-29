# SCP03 Response Protection

Tracked by [OpenPhysical/OpenFIPS201#57](https://github.com/OpenPhysical/OpenFIPS201/issues/57).

The applet delegates cryptography to its associated GlobalPlatform `SecureChannel`. Success and warning responses use the negotiated response protection (`R_MAC` and/or `R_ENCRYPTION`). Errors contain status words only. `EXTERNAL AUTHENTICATE` itself remains unprotected, as specified by SCP03 Section 5.5.

GlobalPlatform Card Specification 2.3.1 Section 11.1.5.2 protects the complete logical response before ISO `61XX` fragmentation. `GET RESPONSE` retrieves already sealed bytes; it does not advance the secure-channel counter or recompute a response MAC. The host authenticates the assembled response before releasing plaintext.

The build parameter `scp.response.capacity` selects a bounded sealed-response capacity: `1152` (default), `2048`, `4096`, `8192`, or `16384` bytes. The default covers the existing 1024-byte attestation-certificate budget plus container and protection overhead; it is not a claim that every configured biometric object fits. Capacity substitution precedes the attested source digest. Larger profiles need physical-card RAM and GlobalPlatform API qualification. A response above the selected bound fails closed; a failure after a mutation requires reconciliation, never automatic replay.

Private continuation storage (`ChainBuffer.scpResponse`) is pre-allocated once at install time at the selected capacity (`CLEAR_ON_DESELECT`, failing fast if transient RAM is unavailable). Platform wrapping uses the existing APDU buffer when it fits; larger responses use a temporary Java Card 3.0.5 global array sized to the logical response plus bounded overhead. Global-array references are never retained. Card memory reclamation and global-array support are hardware qualification gates.

The locked emulator provider is built from pinned upstream `jcardengine` source with OpenPhysical's reviewed patch (`tools/jcardengine/source.patch`) using deterministic recorded response vectors. Emulator evidence is not physical-card or production-HSM qualification.

## Repeatable Emulator Gate

Build the locked provider using [tools/jcardengine/README.md](../tools/jcardengine/README.md), then run:

```sh
ant -f build/build.xml test-scp03-response
```

Ant defaults to `build/jcardengine/jcard.jar` and verifies its adjacent provenance and license receipts. An explicit `-Djcard.engine.jar=/path/to/jcard.jar` override is available as a diagnostic path and emits an unverified-provenance notice.
