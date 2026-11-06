# SCP03 response protection

Tracked by [OpenPhysical/OpenFIPS201#57](https://github.com/OpenPhysical/OpenFIPS201/issues/57).

The applet delegates cryptography to its associated GlobalPlatform SecureChannel. Success and warning responses use the negotiated response protection. Errors contain status words only. EXTERNAL AUTHENTICATE itself remains unprotected, as specified by SCP03 section5.5.

GP Card Specification2.3.1 section11.1.5.2 protects the complete logical response before ISO61xx fragmentation. GET RESPONSE retrieves already sealed bytes; it does not advance the secure-channel counter or recompute a response MAC. The host authenticates the assembled response before releasing plaintext.

The build parameter `scp.response.capacity` selects a bounded sealed-response capacity:1152(default),2048,4096,8192,16384 bytes. The default covers the existing1024-byte attestation-certificate budget plus container and protection overhead; it is not a claim that every configured biometric object fits. Capacity substitution precedes the attested source digest. Larger profiles need physical-card RAM and GlobalPlatform API qualification. A response above the selected bound fails closed; a failure after a mutation requires reconciliation, never automatic replay.

Private continuation storage is allocated once lazily at the selected capacity. Platform wrapping uses the existing APDU buffer when it fits; larger responses use a temporary Java Card3.0.5 global array sized to the logical response plus bounded overhead. Global-array references are never retained. Card memory reclamation and global-array support are hardware qualification gates.

The emulator dependency worktree is based on its shipped v26.08.10 tag. Its provider uses existing GPCrypto primitives and deterministic recorded response vectors. Emulator evidence is not physical-card or production-HSM qualification.

## Repeatable emulator gate

Build the isolated dependency's tool module using `./mvnw -pl tool -am -DskipTests package` after its focused provider/lifetime tests. From this repository run:

```sh
ant -f build/build.xml -Djcard.engine.jar=/absolute/path/to/jcardengine-scp03/tool/target/jcard.jar test-scp03-response
```

The override applies consistently to applet/tool tests and SAM test runtime classpaths. Without it, the shipped pinned `tools/jcard-v26.08.10.jar` remains the default. Do not overwrite that vendor artifact with a locally modified build.
