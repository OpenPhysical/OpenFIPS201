# Source-built emulator provider

This build preserves jCardEngine's Maven bytecode processing. It pins the upstream source (`332a1b90d726ec5ed9d7d512045b3554dc1b0b33`), OpenPhysical's SCP03 response-protection and global-array lifetime patch (`source.patch`), the Maven distribution, and every resolved dependency/plugin input (including Oracle Java Card SDK `26.0` and GlobalPlatform vendor artifacts from `mvn.javacard.pro/vendors`). Upstream source headers and packaged notices remain intact.

The applet default is `build/jcardengine/jcard.jar`. Ant validates its adjacent provenance against the reviewed source patch, dependency lock, toolchain and artifact hash without rebuilding. Missing or stale output fails closed. An explicit `jcard.engine.jar` override is a diagnostic path and emits an unverified-provenance notice.

## CI dependency downloads

The quality workflow prepares the provider and Ivy caches before the matrix and coverage
jobs start. Each consumer verifies the provider again and can rebuild after cache eviction.
The cache keys include the builder and lock inputs. Nothing from a failed hydration is
published as a provider.

On HTTP 408, 429, 500, 502, 503 or 504 from Maven Central, hydration switches to
[Google’s Central mirror](https://docs.cloud.google.com/docs/buildpacks/java) for the
rest of the invocation, including Maven itself. Java Card vendor inputs stay on their
configured repository. Each file gets at most four attempts including the mirror switch.
Same-host retries use exponential backoff with jitter and respect `Retry-After`. A requested
wait over 60 seconds stops the build. Origin, size and SHA-256 failures stop immediately.

## Maintainer lock capture

Use Java 17 through an explicit `JAVA_HOME`. In the exact patched source checkout, run the clean provider tests and tool package into an isolated local Maven repository:

```sh
./mvnw -Dmaven.repo.local=/tmp/op-jcard-locked-m2 \
  -pl tool -am \
  -Dtest=Scp03ResponseProtectionTest,GlobalArrayLifetimeTest \
  -Dsurefire.failIfNoSpecifiedTests=false clean package
```

From the applet repository, capture the complete resolved closure after that succeeds:

```sh
python3 tools/jcardengine/build.py capture --repository /tmp/op-jcard-locked-m2 --source /absolute/path/to/patched-jcardengine
```

Review the resulting lock and source patch together. A dependency change requires new qualification; capture is not an automatic lock update during ordinary builds.

## Locked build

```sh
python3 tools/jcardengine/build.py prepare-source --source /absolute/path/to/new-source
python3 tools/jcardengine/build.py hydrate --repository /absolute/path/to/cache --source /absolute/path/to/new-source --download
python3 tools/jcardengine/build.py build --repository /absolute/path/to/cache --source /absolute/path/to/new-source --output "$PWD/build/jcardengine/jcard.jar"
```

Hydration is the explicit network phase. Building copies only hash-verified lock entries into a fresh private temporary cache, extracts the verified Maven distribution, and runs `clean package` with the response-protection and lifetime tests offline. Extra entries in the supplied cache never enter Maven's build cache. Missing inputs fail rather than falling back online. Java 17's full version is recorded in the adjacent provenance file; this does not claim identical output across JDK vendors or platforms.

A successful build publishes the jar and adjacent provenance JSON. Consumers must validate their matching artifact hash before reuse. Failed Java builds leave the prior output intact. Both artifacts are replaced individually, so interrupted publication requires provenance validation before reuse.

The resulting provider still needs the actual applet profile suites and end-to-end issuance tests. Synthetic emulator evidence does not qualify physical Java Cards, production HSMs, or complete Java Card firewall enforcement.

The adjacent `.licenses.zip` contains the exact upstream `LICENSE` and `LICENSES/` files, bound to the reviewed source inventory and receipt. Distribute it with the jar and provenance JSON. Verification requires all three. The receipt detects stale or mismatched local artifacts; it is not a publisher signature and cannot defeat a writer who replaces the artifact and receipt together. Maven rc files, `CI`, and inherited JVM injection options are disabled during the build.
