# Contributing to OpenFIPS201

Thank you for contributing to the OpenPhysical fork of OpenFIPS201.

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

OpenFIPS201 is released under the [MIT License](LICENSE.md). By submitting a pull request, you agree that your contributions may be distributed under the MIT License without additional conditions, limitations, or fees. If you have questions about licensing, open a discussion before submitting a pull request.