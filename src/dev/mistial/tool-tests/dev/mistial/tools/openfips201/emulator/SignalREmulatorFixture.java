// SPDX-License-Identifier: GPL-2.0-or-later
package dev.mistial.tools.openfips201.emulator;

import dev.mistial.tools.openfips201.common.CardTarget;
import dev.mistial.tools.openfips201.common.SignalRProtocol;
import java.net.*;
import java.nio.file.*;
import java.security.*;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cert.jcajce.*;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/** Owns a loopback TLS relay, credentials and one outbound Java emulator. */
public final class SignalREmulatorFixture implements AutoCloseable {
  private final Path temporary;
  private final Process host;
  private final SignalREmulatorClient device;
  private final Thread worker;
  private final AutoCloseable settings;
  private final String endpoint;
  private boolean closed;

  private SignalREmulatorFixture(
      Path temporary,
      Process host,
      SignalREmulatorClient device,
      Thread worker,
      AutoCloseable settings,
      String endpoint) {
    this.temporary = temporary;
    this.host = host;
    this.device = device;
    this.worker = worker;
    this.settings = settings;
    this.endpoint = endpoint;
  }

  public static SignalREmulatorFixture start(byte[] master, EmulatedApplet... applets)
      throws Exception {
    String configuredHost = System.getenv("OPENPHYSICAL_EMULATOR_HOST_DLL");
    if (configuredHost == null || configuredHost.isEmpty())
      configuredHost =
          "../OpenPhysical.Net/OpenPhysical.Emulator.Host/bin/Release/OpenPhysical.Emulator.Host.dll";
    Path dll =
        Paths.get(System.getProperty("openphysical.emulator.host", configuredHost))
            .toAbsolutePath();
    if (!Files.isRegularFile(dll))
      throw new IllegalStateException(
          "Build OpenPhysical.Emulator.Host before running SignalR emulator tests: " + dll);
    Path temporary = Files.createTempDirectory("openphysical-signalr-");
    Map<String, String> values = new HashMap<>();
    for (String id :
        new String[] {
          "ORGANIZATION_ID",
          "JOB_ID",
          "READER_ID",
          "CARD_INSTANCE_ID",
          "STATION_ID",
          "DEVICE_STATION_ID",
          "ACTOR_ID"
        }) values.put(id, UUID.randomUUID().toString());
    values.put("DEVICE_TOKEN", token());
    values.put("CONTROLLER_TOKEN", token());
    String password = token();
    Path pfx = temporary.resolve("server.pfx"), cert = temporary.resolve("server.cer");
    createCertificate(pfx, cert, password);
    values.put("SERVER_CERT", cert.toString());
    int port;
    try (java.net.ServerSocket socket =
        new java.net.ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
      port = socket.getLocalPort();
    }
    values.put("URL", "https://localhost:" + port);
    String endpoint = values.get("URL") + "/openphysical/messaging";
    ProcessBuilder launch = new ProcessBuilder("dotnet", dll.toString());
    for (Map.Entry<String, String> entry : values.entrySet())
      launch.environment().put("OPENPHYSICAL_EMULATOR_" + entry.getKey(), entry.getValue());
    launch.environment().put("ASPNETCORE_Kestrel__Certificates__Default__Path", pfx.toString());
    launch.environment().put("ASPNETCORE_Kestrel__Certificates__Default__Password", password);
    launch.redirectErrorStream(true).redirectOutput(temporary.resolve("host.log").toFile());
    Process host = launch.start();
    SignalREmulatorClient device = new SignalREmulatorClient(master, applets);
    AutoCloseable settings = SignalRProtocol.configureFixture(endpoint, values);
    CompletableFuture<String> ready = new CompletableFuture<>();
    Thread worker =
        new Thread(
            () -> {
              try {
                device.run(endpoint, ready::complete);
              } catch (Throwable failure) {
                ready.completeExceptionally(failure);
              }
            },
            "openfips201-signalr-device");
    SignalREmulatorFixture fixture =
        new SignalREmulatorFixture(temporary, host, device, worker, settings, endpoint);
    try {
      long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
      boolean listening = false;
      while (!listening && System.nanoTime() < deadline) {
        if (!host.isAlive())
          throw new IllegalStateException(
              "Emulator host exited: "
                  + new String(
                      Files.readAllBytes(temporary.resolve("host.log")),
                      java.nio.charset.StandardCharsets.UTF_8));
        try (Socket socket = new Socket()) {
          socket.connect(new InetSocketAddress("localhost", port), 200);
          listening = true;
        } catch (java.io.IOException unavailable) {
          Thread.sleep(50);
        }
      }
      if (!listening) throw new TimeoutException("Emulator host did not listen");
      worker.start();
      ready.get(30, TimeUnit.SECONDS);
      return fixture;
    } catch (Exception failure) {
      fixture.close();
      throw failure;
    }
  }

  public String endpoint() {
    return endpoint;
  }

  public CardTarget target() {
    return CardTarget.parse("signalr:" + endpoint);
  }

  @Override
  public void close() throws Exception {
    if (closed) return;
    closed = true;
    device.stop();
    worker.join(5000);
    device.close();
    host.destroy();
    if (!host.waitFor(5, TimeUnit.SECONDS)) {
      host.destroyForcibly();
      host.waitFor(5, TimeUnit.SECONDS);
    }
    settings.close();
    try (java.util.stream.Stream<Path> paths = Files.walk(temporary)) {
      for (Path path : (Iterable<Path>) paths.sorted(Comparator.reverseOrder())::iterator)
        Files.deleteIfExists(path);
    }
    if (worker.isAlive()) throw new IllegalStateException("Emulator worker did not stop");
  }

  private static String token() {
    byte[] bytes = new byte[32];
    new SecureRandom().nextBytes(bytes);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }

  private static void createCertificate(Path pfx, Path certificate, String password)
      throws Exception {
    KeyPairGenerator keys = KeyPairGenerator.getInstance("RSA");
    keys.initialize(2048);
    KeyPair pair = keys.generateKeyPair();
    X500Name name = new X500Name("CN=localhost");
    JcaX509v3CertificateBuilder builder =
        new JcaX509v3CertificateBuilder(
            name,
            new java.math.BigInteger(128, new SecureRandom()),
            Date.from(Instant.now().minusSeconds(60)),
            Date.from(Instant.now().plusSeconds(7200)),
            name,
            pair.getPublic());
    builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
    builder.addExtension(
        Extension.keyUsage,
        true,
        new KeyUsage(KeyUsage.digitalSignature | KeyUsage.keyEncipherment));
    builder.addExtension(
        Extension.extendedKeyUsage, false, new ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth));
    builder.addExtension(
        Extension.subjectAlternativeName,
        false,
        new GeneralNames(
            new GeneralName[] {
              new GeneralName(GeneralName.dNSName, "localhost"),
              new GeneralName(GeneralName.iPAddress, "127.0.0.1")
            }));
    X509Certificate cert =
        new JcaX509CertificateConverter()
            .getCertificate(
                builder.build(
                    new JcaContentSignerBuilder("SHA256withRSA").build(pair.getPrivate())));
    KeyStore store = KeyStore.getInstance("PKCS12");
    store.load(null, null);
    store.setKeyEntry(
        "server",
        pair.getPrivate(),
        password.toCharArray(),
        new java.security.cert.Certificate[] {cert});
    try (java.io.OutputStream output = Files.newOutputStream(pfx)) {
      store.store(output, password.toCharArray());
    }
    Files.write(certificate, cert.getEncoded());
  }
}
