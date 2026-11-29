# Source-built emulator provider

This build preserves jCardEngine's Maven bytecode processing. It pins the upstream source, SDK submodule, OpenPhysical patch, timestamped GlobalPlatformPro dependencies, Maven distribution, and every resolved dependency/plugin input. The source patch addresses OpenPhysical/OpenFIPS201#57. Upstream source headers and packaged notices remain intact.

The applet default is `build/jcardengine/jcard.jar`. Ant validates its adjacent provenance against the reviewed source patch, dependency lock, toolchain and artifact hash without rebuilding. Missing or stale output fails closed. An explicit `jcard.engine.jar` override is a diagnostic path and emits an unverified-provenance notice; it never silently falls back to the shipped vendor jar.

## Maintainer lock capture

Use Java 17 through an explicit `JAVA_HOME`. Seed the isolated cache from the previously tested cache before any online resolution; `snapshot-seed.json` rejects different snapshot bytes.

```sh
python3 tools/jcardengine/build.py seed --repository /private/tmp/op-jcard-locked-m2 --source-repository "$HOME/.m2/repository"
```

In the exact patched source checkout, install its bundled GlobalPlatform 1.8, contactless 1.4, and SDK API 3.0.5 jars using Maven's `install-file` goal into that same cache. Run the actual clean provider tests and tool package:

```sh
./mvnw -nsu -Dmaven.repo.local=/private/tmp/op-jcard-locked-m2 \
  -Dgppro.version=26.06.05-20260821.121309-7 -pl tool -am \
  -Dtest=Scp03ResponseProtectionTest,GlobalArrayLifetimeTest,GlobalArrayTest \
  -Dsurefire.failIfNoSpecifiedTests=false clean package
```

From the applet repository, capture the complete resolved closure after that succeeds:

```sh
python3 tools/jcardengine/build.py capture --repository /private/tmp/op-jcard-locked-m2 --source /absolute/path/to/patched-jcardengine
```

Review the resulting lock and source patch together. A dependency change requires new qualification; capture is not an automatic lock update during ordinary builds.

## Locked build

```sh
python3 tools/jcardengine/build.py prepare-source --repository /absolute/path/to/cache --source /absolute/path/to/new-source
python3 tools/jcardengine/build.py hydrate --repository /absolute/path/to/cache --source /absolute/path/to/new-source --download
python3 tools/jcardengine/build.py build --repository /absolute/path/to/cache --source /absolute/path/to/new-source --output "$PWD/build/jcardengine/jcard.jar"
```

Hydration is the explicit network phase. Building copies only hash-verified lock entries into a fresh private temporary cache, extracts the verified Maven distribution, and runs `clean package` with the response-protection and lifetime tests offline. Extra entries in the supplied cache never enter Maven's build cache. Missing inputs fail rather than falling back online. Java 17's full version is recorded in the adjacent provenance file; this does not claim identical output across JDK vendors or platforms.

A successful build publishes the jar and adjacent provenance JSON. Consumers must validate their matching artifact hash before reuse. Failed Java builds leave the prior output intact. Both artifacts are replaced individually, so interrupted publication requires provenance validation before reuse.

The resulting provider still needs the actual applet profile suites and end-to-end issuance tests. Synthetic emulator evidence does not qualify physical Java Cards, production HSMs, or complete Java Card firewall enforcement.

The builder also hydrates the exact tested ant-javacard v26.05.15 release. The source patch removes Ant's independent mutable download, so Maven offline mode is no longer bypassed by that bootstrap task. A clean-source build must be used to qualify this boundary.

The adjacent `.licenses.zip` contains the exact upstream `LICENSE` and `LICENSES/` files, bound to the reviewed source inventory and receipt. Distribute it with the jar and provenance JSON. Verification requires all three. The receipt detects stale or mismatched local artifacts; it is not a publisher signature and cannot defeat a writer who replaces the artifact and receipt together. Maven rc files and inherited JVM injection options are disabled during the build.
