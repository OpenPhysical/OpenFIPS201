// SPDX-License-Identifier: GPL-2.0-or-later
package dev.mistial.tools.openfips201.common;

import com.google.gson.JsonObject;
import com.microsoft.signalr.HubConnection;
import com.microsoft.signalr.HubConnectionBuilder;
import com.microsoft.signalr.TransportEnum;
import io.reactivex.rxjava3.core.Single;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.CertificateFactory;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

/** Domain messages use the shared v1 contract; Microsoft's client owns SignalR framing. */
public final class SignalRProtocol {
  public static final int CARD = 0;
  public static final int EMULATOR = 1;
  public static final int TIMEOUT_SECONDS = 30;

  private SignalRProtocol() {}

  private static final java.util.Map<String, java.util.Map<String, String>> fixtures =
      new java.util.HashMap<>();

  // In-process test fixtures own distinct host credentials; production CLI uses environment
  // settings.
  public static synchronized AutoCloseable configureFixture(
      String endpoint, java.util.Map<String, String> settings) {
    if (fixtures.size() >= 16 || fixtures.containsKey(endpoint))
      throw new IllegalStateException("Fixture capacity exhausted");
    fixtures.put(
        endpoint, java.util.Collections.unmodifiableMap(new java.util.HashMap<>(settings)));
    return () -> {
      synchronized (SignalRProtocol.class) {
        fixtures.remove(endpoint);
      }
    };
  }

  public static synchronized String setting(String endpoint, String name) {
    java.util.Map<String, String> settings = fixtures.get(endpoint);
    if (settings == null) return setting(name);
    String value = settings.get(name);
    if (value == null || value.isEmpty())
      throw new IllegalArgumentException("Missing fixture setting " + name);
    return value;
  }

  public static JsonObject parseStrict(String text) {
    try {
      com.google.gson.stream.JsonReader reader =
          new com.google.gson.stream.JsonReader(new java.io.StringReader(text));
      reader.setStrictness(com.google.gson.Strictness.STRICT);
      com.google.gson.JsonElement parsed = readStrict(reader, 0);
      if (reader.peek() != com.google.gson.stream.JsonToken.END_DOCUMENT)
        throw new IllegalArgumentException("Trailing JSON");
      return parsed.getAsJsonObject();
    } catch (java.io.IOException | ArithmeticException failure) {
      throw new IllegalArgumentException("Malformed JSON");
    }
  }

  private static com.google.gson.JsonElement readStrict(
      com.google.gson.stream.JsonReader reader, int depth) throws java.io.IOException {
    if (depth > 16) throw new IllegalArgumentException("Excessive JSON depth");
    switch (reader.peek()) {
      case BEGIN_OBJECT:
        reader.beginObject();
        JsonObject object = new JsonObject();
        while (reader.hasNext()) {
          String name = reader.nextName();
          if (object.has(name)) throw new IllegalArgumentException("Duplicate JSON field");
          object.add(name, readStrict(reader, depth + 1));
        }
        reader.endObject();
        return object;
      case STRING:
        return new com.google.gson.JsonPrimitive(reader.nextString());
      case NUMBER:
        String number = reader.nextString();
        if (!number.matches("-?(0|[1-9][0-9]*)"))
          throw new IllegalArgumentException("Integer required");
        java.math.BigInteger integer = new java.math.BigInteger(number);
        if (integer.abs().compareTo(java.math.BigInteger.valueOf(9007199254740991L)) > 0)
          throw new IllegalArgumentException("Integer exceeds wire limit");
        return new com.google.gson.JsonPrimitive(integer);
      default:
        throw new IllegalArgumentException("Unexpected JSON value");
    }
  }

  public static String setting(String name) {
    String value = System.getenv("OPENPHYSICAL_EMULATOR_" + name);
    if (value == null || value.isEmpty())
      throw new IllegalArgumentException("Missing emulator setting " + name);
    return value;
  }

  public static HubConnection connection(String endpoint, String token) throws Exception {
    java.net.URI uri = java.net.URI.create(endpoint);
    if (!"https".equals(uri.getScheme())
        || uri.getUserInfo() != null
        || uri.getFragment() != null
        || uri.getQuery() != null)
      throw new IllegalArgumentException("An HTTPS hub endpoint without credentials is required");
    KeyStore trust = KeyStore.getInstance(KeyStore.getDefaultType());
    trust.load(null, null);
    try (InputStream input = Files.newInputStream(Paths.get(setting(endpoint, "SERVER_CERT")))) {
      trust.setCertificateEntry(
          "emulator", CertificateFactory.getInstance("X.509").generateCertificate(input));
    }
    TrustManagerFactory factory =
        TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
    factory.init(trust);
    X509TrustManager manager = (X509TrustManager) factory.getTrustManagers()[0];
    SSLContext tls = SSLContext.getInstance("TLS");
    tls.init(null, new javax.net.ssl.TrustManager[] {manager}, new SecureRandom());
    return HubConnectionBuilder.create(endpoint)
        .withTransport(TransportEnum.WEBSOCKETS)
        .withAccessTokenProvider(Single.just(token))
        .withHandshakeResponseTimeout(10000)
        .setHttpClientBuilderCallback(
            builder -> builder.sslSocketFactory(tls.getSocketFactory(), manager))
        .build();
  }

  public static void start(HubConnection connection) {
    connection.start().timeout(TIMEOUT_SECONDS, TimeUnit.SECONDS).blockingAwait();
    JsonObject request = new JsonObject();
    request.addProperty("protocolMajor", 1);
    request.addProperty("protocolMinor", 0);
    JsonObject capabilities = new JsonObject();
    com.google.gson.JsonArray names = new com.google.gson.JsonArray();
    names.add("domain.card.v1");
    names.add("domain.emulator.v1");
    capabilities.add("supported", names);
    capabilities.add("required", names.deepCopy());
    request.add("capabilities", capabilities);
    JsonObject reply =
        connection
            .invoke(JsonObject.class, "Handshake", request)
            .timeout(TIMEOUT_SECONDS, TimeUnit.SECONDS)
            .blockingGet();
    validateNegotiation(reply);
  }

  public static void validateNegotiation(JsonObject reply) {
    try {
      if (!"negotiated".equals(reply.get("$kind").getAsString())
          || !"1".equals(reply.getAsJsonObject("version").get("major").getAsString())
          || !"0".equals(reply.getAsJsonObject("version").get("minor").getAsString()))
        throw new IllegalStateException("Unsupported negotiated version");
      java.util.Set<String> expected =
          new java.util.HashSet<>(java.util.Arrays.asList("domain.card.v1", "domain.emulator.v1"));
      for (String field : new String[] {"supported", "required"}) {
        com.google.gson.JsonArray entries =
            reply.getAsJsonObject("capabilities").getAsJsonArray(field);
        java.util.Set<String> actual = new java.util.HashSet<>();
        if (entries.size() != 2)
          throw new IllegalStateException("Unsupported negotiated capabilities");
        for (com.google.gson.JsonElement entry : entries)
          if (!actual.add(entry.getAsString()))
            throw new IllegalStateException("Duplicate negotiated capability");
        if (!actual.equals(expected))
          throw new IllegalStateException("Unsupported negotiated capabilities");
      }
    } catch (RuntimeException failure) {
      throw new IllegalStateException("Emulator capability negotiation rejected");
    }
  }

  public static JsonObject open(HubConnection connection, int domain, String job) {
    JsonObject reply =
        connection
            .invoke(JsonObject.class, "OpenSession", domain, job)
            .timeout(TIMEOUT_SECONDS, TimeUnit.SECONDS)
            .blockingGet();
    if (!"opened".equals(reply.get("$kind").getAsString()))
      throw new IllegalStateException("Emulator session rejected");
    return reply.getAsJsonObject("address");
  }

  public static JsonObject envelope(
      JsonObject address, int domain, String job, long sequence, JsonObject payload) {
    JsonObject envelope = new JsonObject();
    JsonObject version = new JsonObject();
    version.addProperty("major", 1);
    version.addProperty("minor", 0);
    envelope.add("version", version);
    envelope.addProperty("domain", domain == CARD ? "card" : "emulator");
    envelope.add("address", address.deepCopy());
    envelope.addProperty("jobId", job);
    envelope.addProperty("messageId", UUID.randomUUID().toString());
    envelope.addProperty("operationId", UUID.randomUUID().toString());
    envelope.addProperty("sequence", sequence);
    envelope.addProperty("deadline", Instant.now().plusSeconds(TIMEOUT_SECONDS).toString());
    envelope.add("payload", payload);
    return envelope;
  }

  public static JsonObject dispatch(HubConnection connection, int domain, JsonObject envelope) {
    return dispatch(connection, domain, envelope, TIMEOUT_SECONDS * 1000);
  }

  public static JsonObject dispatch(
      HubConnection connection, int domain, JsonObject envelope, int timeoutMs) {
    String bytes =
        Base64.getEncoder().encodeToString(envelope.toString().getBytes(StandardCharsets.UTF_8));
    JsonObject reply =
        connection
            .invoke(JsonObject.class, "Dispatch", domain, bytes)
            .timeout(timeoutMs, TimeUnit.MILLISECONDS)
            .blockingGet();
    if (!"delivered".equals(reply.get("$kind").getAsString()))
      throw new IllegalStateException("Emulator delivery rejected; reconcile before retry");
    if (!envelope.get("messageId").equals(reply.get("messageId")))
      throw new IllegalStateException("Mismatched emulator response");
    return reply.getAsJsonObject("payload");
  }
}
