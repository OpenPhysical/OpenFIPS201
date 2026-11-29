# OpenFIPS201 Documentation

## Security and Architecture

- [Security Architecture](SECURITY_ARCHITECTURE.md) — threat model, attestation trust chain, SCP03 response protection, SAM metering, OPID sequence secrecy, power-loss atomicity, PIN/PUK retry counters, and ECDH point validation
- [Security Policy](../SECURITY.md) — supported versions and vulnerability disclosure process

## Attestation, Issuer SAM, and Host Tooling

- [Attestation](ATTESTATION.md) — F9 authority lifecycle, PKIX chain, OPID format, OIDs, and leaf attestation verification
- [Issuer SAM](ISSUER_SAM.md) — Issuer SAM applet protocol, personalization, metering, ledger chaining, and recovery
- [OpenFIPS201 Tool](OPENFIPS201_TOOL.md) — unified CLI reference for card discovery, CAP installation, SCP key management, two-station issuance, and verification

## Conformance and Qualification

- [Production Qualification](PRODUCTION_QUALIFICATION.md) — custody gate, SAM ceremonies, ledger/receipt integrity, software release gates, and physical card-platform qualification
- [Conformance and NPIVP](CONFORMANCE_AND_NPIVP.md) — NIST FIPS 201-3 / SP 800-73-5 / SP 800-78-5 / SP 800-85A / SP 800-85B mapping, build profile boundaries, and validation gates
- [NPIVP Vendor Evidence](NPIVP_VENDOR_EVIDENCE.md) — NIST NPIVP `VExx.yy` vendor statement checklist
- [Conformance Provisioning](CONFORMANCE_PROVISIONING.md) — GSA ICAM card-builder provisioning and `--certification-profile` validation

## Build, Testing, and Reference

- [Locked jCardEngine Provider](../tools/jcardengine/README.md) — reproducible offline build and provenance verification for the test emulator
- [FIPS Platform Descriptors](../build/fips-platforms/README.md) — target chip descriptor files for `compile-fips`
- [ASN.1 Schemas and Reference BER](asn1/) — OpenFIPS201 administrative command schemas and reference BER payloads
- [Upstream README](README-upstream.md) — retained historical documentation from `makinako/OpenFIPS201`
