# Security Architecture

Technical security model, threat-model invariants, trust boundaries, and platform qualification assumptions for the OpenFIPS201 PIV applet, Issuer SAM applet, and host issuance tooling. For vulnerability reporting, see [SECURITY.md](../SECURITY.md).

## Attestation Trust Model

The attestation chain is Root CA -> Issuer SAM -> card F9 -> leaf ([ATTESTATION.md](ATTESTATION.md), [ISSUER_SAM.md](ISSUER_SAM.md)). A leaf certificate proves that the attested key was generated inside a card whose F9 key the SAM certified, under the OPID in the F9 subject.

- **F9 never leaves the card.** F9 is defined non-importable in every build, generated on the card with a pairwise consistency test, and `CHANGE REFERENCE DATA` refuses F9 key elements `86` and `87` (`6982`). Only keys generated on the card are attestable.
- **The card cannot verify the SAM signature.** It validates the F9 certificate profile, the OPID syntax and Luhn check digit, that `SubjectPublicKeyInfo` matches its own F9 key, and that the SKI matches, but holds no trust anchor. Anyone holding the card's GlobalPlatform keys can load a well-formed certificate signed by any key. Such a card chains to no trusted root, but the load is irreversible. The issuance host must run PKIX validation of root -> SAM -> F9 before loading; relying parties must always path-validate to the root and never trust the card's OPID or F9 certificate alone.
- **`PROVE` is an SCP-only, pre-activation signing oracle.** `84 F9 F9 01` signs `"OPF9POP" || N || F9pub` with F9 for any 16..64-octet nonce `N`. It requires an encrypted and MACed secure channel, is available only in authority state `GENERATED`, and is permanently disabled once a certificate is accepted. The fixed prefix and card public key prevent use as a `TBSCertificate` (which starts with `0x30`), and F9 signs nothing else before activation except a discarded internal self-test. After activation, F9 signs only leaf `TBSCertificate`s constructed by the card itself.
- **F9 is immutable after activation.** Once `ACTIVE`, `GENERATE`, `PROVE`, and certificate load for F9 return `6985`, and F9 cannot be deleted. Re-rooting a card or replacing a mistaken certificate requires deleting the applet instance, which destroys all card state.
- **Activation wipes the card.** Loading the F9 certificate clears every other key (including `9B` and `04`) and every data object's contents so keys and data provisioned before activation cannot be attested or carried over.
- **No revocation on the card.** The card has no clock and does not check validity dates or revocation status; that is the relying party's responsibility. Leaf validity equals the F9 certificate validity.
- **SAM responses are signed, not channel-wrapped.** The SAM relies on its ECDSA signatures for ledger entries, issued certificates, and signed `STATUS`, and never returns secret material. Its `processSecureChannel()` fails closed (`resetSecurity()` + `6982`) if `SecureChannel.R_MAC` or `SecureChannel.R_ENCRYPTION` is negotiated.
- **Build and CAP identity are host/build claims, not on-card measurements.** Leaf `buildSha256` is compiled into the applet (`build.sha256`). F9 `capSha256` and `cplcSha256` are computed by the production host over the CAP file and card CPLC and signed by the SAM as received. `attestation verify` rejects version 1 extensions that lack them.

## Administrative Authority and Input Validation

- **Transport-bound administrative context.** Switching transport protection (`PLAIN`, GP SCP, or PIV SM) or physical interface revokes prior administrative key (`9B`) authentication without disturbing ordinary cardholder PIN status.
- **Administrative key / SCP-only updates.** `CHANGE REFERENCE DATA` administrative updates require an authenticated administrative key (`9B`) or GP SCP. `ACCESS_MODE_USER_ADMIN` on key objects permits `GENERATE ASYMMETRIC KEY PAIR` only, never key import or replacement.
- **Strict APDU and BER-TLV parsing.** Empty `Lc=0` single-frame and chained APDUs are rejected with `6A80`. Canonical minimal BER-TLV lengths and absence of trailing bytes are enforced across admin and data handlers. `ChainBuffer` binds multi-frame incoming chains to the transport protection of the first frame.
- **Cryptographic scratch hygiene.** Hardware RSA, ECDSA, and ECDH inputs are copied to a non-overlapping scratch region (`784`-byte transient scratch) and zeroized in `finally`. Raw RSA outputs are right-aligned and zero-padded to block length. The CS2 secure-messaging response buffer (`448` bytes) supports RSA-3072 over VCI CS2.

## SCP03 Response Protection and Response Chaining

- **Class-family binding.** A pending response is bound to the class family of the command that started it. A GP SCP-protected `GET RESPONSE` continues only a response started under GP SCP and otherwise abandons it with `6985`; it never releases a pending PIV secure-messaging response.
- **PIV applet SCP03 response wrapping.** Under negotiated GlobalPlatform SCP03 `R_MAC` and/or `R_ENCRYPTION`, the PIV applet delegates response wrapping to its associated `SecureChannel`. Per GlobalPlatform Card Specification 2.3.1 Section 11.1.5.2, the complete logical response is sealed before ISO `61XX` fragmentation; `GET RESPONSE` retrieves already-sealed bytes without advancing the secure-channel counter or recomputing a response MAC. Errors return status words only, and `EXTERNAL AUTHENTICATE` itself remains unprotected (SCP03 Section 5.5).
- **Bounded pre-allocated continuation storage.** The build property `scp.response.capacity` selects the sealed-response buffer size: `1152` (default, covering the 1024-byte attestation-certificate budget plus overhead), `2048`, `4096`, `8192`, or `16384` bytes, substituted before the attested source digest. `ChainBuffer.scpResponse` is pre-allocated once at install time as `CLEAR_ON_DESELECT` (failing fast if transient RAM is unavailable). Wrapping uses the APDU buffer when it fits and a temporary Java Card 3.0.5 global array otherwise, without retaining the reference. Responses above the selected bound fail closed (`6A84`).
- **Protected `GET RESPONSE` rejection.** While a sealed SCP03 response is active (`isScpResponseActive()`), only plaintext `GET RESPONSE` is accepted; a protected `GET RESPONSE` resets the GP secure channel, invalidates administrative context, and returns `6982`.

## Issuer SAM Metering and Lifecycle

The SAM, not the host, owns OPID allocation and quota enforcement:

- Issuance advances the LCG value, issued counter, event counter, and ledger chain head in one transaction that re-checks the quota. The OPID is burned at that commit; a failure after it returns `6500` and the OPID is never reused.
- `issued <= quota <= 10^8` is enforced. Quota increases require a root ECDSA signature over `"OPSAMTOPUP1" || samSki || ts || add`, bound to one SAM, with a strictly increasing timestamp. Replays and older authorizations are rejected.
- `BEGIN ISSUANCE`, `ISSUE`, `DECIPHER`, `VOID`, `CLOSE`, and `TERMINATE` require SCP03 (`C_DECRYPTION | C_MAC`) and a verified operator PIN (5 tries, no unblock path). `CHANGE OPERATOR PIN` requires SCP03 and the current PIN. Operator PIN APDU buffers and `DECIPHER` APDU/scratch buffers are zeroized in `finally`. `LOCK` clears `transportPrivate`, and `DECIPHER` handles the `10^8` wrap-to-`x0` boundary.
- `CLOSE` ends issuance (`BEGIN ISSUANCE`, `ISSUE`, and `TOP UP` are refused) while still serving `STATUS`, `DECIPHER`, and `VOID`.
- `TERMINATE` commits `LC_TERMINATED` first, wipes the SAM signing key, FF1 key, LCG secrets, and jump maps in `finally`, and atomically commits `secretsCleared = 1` only after all wipes succeed. If power is lost mid-wipe, `processSelect()` re-runs the full wipe and commits `secretsCleared = 1` whenever `lifecycle == LC_TERMINATED && secretsCleared == 0`.
- Every event is a signed, hash-chained ledger entry. The SAM retains only the last entry and head; detecting a truncated or altered host ledger requires comparing the host chain against the SAM's current head.
- Host ledger format 2 binds every receipt rewrite by SHA-256 so `ledger verify` detects edited or deleted receipts; a host crash between a receipt rewrite and its ledger line fails closed ([PRODUCTION_QUALIFICATION.md](PRODUCTION_QUALIFICATION.md#ledger-and-receipt-integrity)). Format 1 ledgers verify only with a warning (exit 4).
- `AttestationVerifier` fails closed on malformed, wrong-type, or signature-invalid `VOID` records.
- Host custody guards enforce root-station separation for `producer iin import-key` and `backup-key`, pre-verify signed SAM `STATUS` against the batch ledger before irreversible `terminate`, compare resolved PC/SC reader names to prevent alias collisions, and randomize the temporary proof PIN in an independent `finally` block even on error paths.
- The SAM does not track F9 public keys. Repeated `ISSUE` for the same F9 key produces a second certificate with a different OPID; ledger audits should flag duplicate `f9Ski` values.

## OPID Sequence Secrecy

An OPID is `IIII || E || L` with `E = FF1_K(batch || x_n, ASCII(IIII))` over 12 digits ([ATTESTATION.md](ATTESTATION.md#card-identity-opid)).

- **The LCG provides uniqueness.** Each batch LCG `x' = (a·x + c) mod 10^8` has full period (Hull-Dobell, verified by the SAM), and batch numbers are unique per IIN. FF1 is a permutation of `[0, 10^12)`, so `E` and the OPID never repeat within an IIN.
- **The FF1 key provides unpredictability.** An LCG alone is predictable from consecutive outputs; the published digits are FF1 ciphertext, so without the key an observer learns neither the batch, nor the issuance order, nor the next OPID. LCG parameters are kept secret as defense in depth.

Provisioning and exposure:

- The root station generates `a`, `c`, `x0` per SAM and records them only in owner-only `root/batches/IIII-NNNN-<samId>.lcg.json`. The FF1 key lives on the root token and leaves it only wrapped (ECDH, X9.63 KDF, RFC 3394) to a one-time SAM transport key inside `PUT PARAMETERS v5` over SCP03.
- The production station holds no root key, FF1 key, or LCG parameters. It receives the SAM via a root-signed handoff bundle whose secrets (handoff SCP keys and operator PIN) are wrapped to the station's handoff key, then rotates SAM keys and changes the PIN. `DECIPHER` on the SAM is the production station's only path from an OPID to its batch.
- The SAM never exports `a`, `c`, `x0`, current `x`, jump maps, or the FF1 key. `STATUS` and `GET DATA PARAMS` return only public fields and `paramsDigest` (which binds the FF1 key via truncated `SHA-256("OPSAMFPEKCV1" || AES_K(0^16))`). The staged `PUT PARAMETERS` buffer is zeroized after use.

**One FF1 key per IIN.** Every batch and SAM of an IIN shares the same FF1 key:

- Compromise of any SAM of an IIN, or the root token, exposes the key for the whole IIN. With it, an attacker can decipher every OPID of that IIN to its batch number and LCG value, and (with that batch's LCG parameters) predict its future OPIDs.
- The FF1 key cannot be rotated without changing the OPID mapping of the IIN. Treat key compromise as retiring the IIN for new issuance.
- `producer iin import-key` moves a plaintext key file into the root token and deletes the file; `producer iin backup-key` exports it only wrapped to a P-256 backup key. Treat root LCG records as key material.
- `DECIPHER` is an operator-PIN and SCP03-gated oracle on every SAM of the IIN. It returns the batch number of any well-formed OPID of the IIN and (for its own batch) the issuance index.

An OPID is an identifier; do not use it as a secret or proof of card possession.

## Power-Loss Atomicity

F9 activation and SAM state transitions rely on Java Card transactions and persistent state markers:

- The PIV applet stores the F9 certificate while visible length is zero, commits offsets and `ACTIVATING` in one transaction, and completes the idempotent activation wipe on the next `SELECT` or F9 command if power is lost.
- The SAM demotes, writes, and promotes its lifecycle during personalization, commits each ledger event in one transaction before signing, and resumes incomplete `LC_TERMINATED` secret wipes on `SELECT`.

`jCardEngine` does not roll back persistent writes on `abortTransaction()`, so repository tests verify ordering with white-box tests rather than physical tears. Power interruption around SAM `ISSUE`, `TOP UP`, `VOID`, `CLOSE`, `TERMINATE` secret wipe, personalization, PIV F9 certificate load, PIN/PUK updates, and secure-messaging CVC replacement must be qualified on every target chip before production use.

## Applet Deletion

Each PIV and Issuer SAM instance owns its cryptographic services, codecs, and `ChainBuffer.scpResponse` buffer, all allocated in its constructor at install; no static field references an allocated object, and two instances share no service object. `uninstall()` clears nothing. A deletion refused by the platform (JCRE 3.0.5 Section 11.3.4.2) leaves the instance usable without post-install allocation, and deleting one instance does not affect another. Qualify platform deletion on hardware ([PRODUCTION_QUALIFICATION.md](PRODUCTION_QUALIFICATION.md#card-platform-gates)).

## PIN and PUK Retry Counters

`CHANGE REFERENCE DATA` and `RESET RETRY COUNTER` evaluate PIN history only after the current PIN or PUK matches, so history matches are never disclosed to an unauthenticated caller. Local PIN and Global PIN maintain separate encrypted PIN history rings (AES-128 over SHA-256 under a per-card `pinHistoryKey`, compared in constant time), so Global PIN updates cannot evict Local PIN history. Remaining retry counts in `63CX` are clamped to `0x0F`, and FIPS builds reject a zero contact PUK retry limit.

Because a successful PIN comparison resets the platform retry counter to maximum, a subsequent history or platform rejection restores the prior counter by presenting a guaranteed-wrong value once per lost decrement and restores security status. `OwnerPIN` counter updates do not participate in transactions, so a power tear mid-restore can leave the counter between its prior value and maximum (only after a caller already presented the correct value). A disabled PUK returns `6A88`. Until provisioned, the PUK holds a random install-time value that fails as a mismatch (`63CX`, counter decremented, security status false).

## ECDH Invalid Point Attack

OpenFIPS201 and `IssuerSam` validate uncompressed-point prefixes, coordinate ranges, and the curve equation via `ECPointValidator` before invoking ECDH (including `IssuerSam` `PUT PARAMETERS` key transport). Invalid or off-curve points are rejected; imported EC public points undergo the same check (`6A80` and partial import cleared). ECC key objects also reject configurations combining signing and key-establishment roles.

Point validation uses software multi-precision arithmetic. Qualify P-256 and P-384 `GENERAL AUTHENTICATE` latency on every target card and reader combination before deployment; simulator correctness tests do not establish reader-timeout performance on physical silicon.

Background: [Practical Invalid Curve Attacks on TLS-ECDH](https://web-in-security.blogspot.com/2015/09/practical-invalid-curve-attacks.html). Automated regression coverage lives in `src/dev/mistial/tests/openfips201/ECPointValidatorTest.java` and `src/dev/mistial/tests/openfips201/OpenFIPS201AsymmetricKeyTest.java`.
