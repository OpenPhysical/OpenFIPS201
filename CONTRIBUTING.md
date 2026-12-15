# Contributing to OpenFIPS201

Thank you for contributing to the OpenPhysical fork of OpenFIPS201.

The [Bounded Contribution Policy](CODE_OF_CONDUCT.md) applies to issues, pull requests,
discussions and other project spaces. Keep feedback specific to the technical work.

## Code Guidelines

- This is a cryptographic security product first and foremost. Take great care with cryptographic primitives, state transitions, memory zeroization, and input validation. Keep implementations simple, validate every input, and fail closed.
- OpenFIPS201 serves as both a production applet and a standards reference implementation. Document non-obvious invariants and cite the relevant FIPS 201, SP 800-73, ISO/IEC 7816-4, or GlobalPlatform specification clauses in comments and tests.
- All Java sources must conform to the [Google Java Style Guide](https://google.github.io/styleguide/javaguide.html). Format code before committing with `tools/format.sh` (or `tools/format.cmd` on Windows), which runs the repository's pinned `google-java-format` jar and matches the `quality` CI workflow.

## Local Verification

Use JDK 17 (`JAVA_HOME` pointing to JDK 17), build the locked jCardEngine provider (`tools/jcardengine/README.md`), and verify:

- Formatting: `tools/format.sh`
- Applet and host tests: `ant -f build/build.xml test-all`
- Coverage ratchets: `ant -f build/build.xml coverage`
- Issuer SAM tests: `ant -f build/build.xml test-sam`

Reference the relevant GitHub issue in commit messages (`Refs #N` or `Fixes #N`) and include test evidence in pull requests.

## Copyright

You retain copyright in your work. By submitting a contribution, you agree to license
your original work under the [GNU GPL version 2 or later](LICENSE.md)
(`GPL-2.0-or-later`). Identify third-party material and its license, and preserve
its notices. Raise licensing questions before submitting a pull request.
