// SPDX-License-Identifier: GPL-2.0-or-later
package dev.mistial.tools.openfips201.emulator;

import apdu4j.core.BIBO;
import com.google.gson.*;
import com.microsoft.signalr.HubConnection;
import dev.mistial.tools.openfips201.common.SignalRProtocol;
import io.reactivex.rxjava3.core.Single;
import io.reactivex.rxjava3.schedulers.Schedulers;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.Consumer;
import javacard.framework.AID;
import pro.javacard.engine.JavaCardEngine;
import pro.javacard.engine.globalplatform.SCPConfig;

/** Outbound device endpoint. All JavaCardEngine access stays on one bounded executor. */
public final class SignalREmulatorClient implements AutoCloseable {
  private final byte[] master;
  private final EmulatedApplet[] applets;
  private final ThreadPoolExecutor executor =
      new ThreadPoolExecutor(
          1,
          1,
          0,
          TimeUnit.SECONDS,
          new ArrayBlockingQueue<Runnable>(1),
          runnable -> {
            Thread thread = new Thread(runnable, "openfips201-card");
            thread.setDaemon(true);
            return thread;
          },
          new ThreadPoolExecutor.AbortPolicy());
  private final CountDownLatch stopped = new CountDownLatch(1);
  private HubConnection connection;
  private String endpoint;
  private JavaCardEngine engine;
  private BIBO card;
  private String activeSession;
  private long generation;
  private long sequence = -1;
  private boolean retired;
  private boolean poisoned;
  private String activeInterface = "contact";

  public SignalREmulatorClient(byte[] master, EmulatedApplet... applets) {
    this.master = master.clone();
    this.applets =
        applets.length == 0 ? new EmulatedApplet[] {EmulatedApplet.PIV} : applets.clone();
  }

  public void run(String endpoint, Consumer<String> ready) throws Exception {
    this.endpoint = endpoint;
    executor
        .submit(
            () -> {
              engine =
                  new JavaCardEngine.Builder().withSCP(new SCPConfig.SCP03(master, false)).build();
              for (EmulatedApplet applet : applets) {
                byte[] pkg = applet.packageAid(), aid = applet.appletAid();
                engine.loadApplet(
                    new AID(pkg, (short) 0, (byte) pkg.length),
                    new AID(aid, (short) 0, (byte) aid.length),
                    applet.appletClass);
              }
              card = engine.connect("*", true);
            })
        .get(30, TimeUnit.SECONDS);
    connection =
        SignalRProtocol.connection(endpoint, SignalRProtocol.setting(endpoint, "DEVICE_TOKEN"));
    connection.onWithResult(
        "CardDispatch",
        (String encoded) ->
            Single.fromCallable(() -> dispatch(encoded)).subscribeOn(Schedulers.from(executor)),
        String.class);
    connection.onClosed(error -> stopped.countDown());
    SignalRProtocol.start(connection);
    String job = SignalRProtocol.setting(endpoint, "JOB_ID");
    JsonObject address = SignalRProtocol.open(connection, SignalRProtocol.EMULATOR, job);
    JsonObject register = new JsonObject();
    register.addProperty("operation", "register");
    SignalRProtocol.dispatch(
        connection,
        SignalRProtocol.EMULATOR,
        SignalRProtocol.envelope(address, SignalRProtocol.EMULATOR, job, 0, register));
    ready.accept(endpoint);
    stopped.await();
  }

  private JsonObject dispatch(String encoded) {
    if (encoded == null || encoded.length() > 131072)
      throw new IllegalArgumentException("Invalid envelope size");
    JsonObject envelope = SignalRProtocol.parseStrict(encoded);
    fields(
        envelope,
        "version",
        "domain",
        "address",
        "jobId",
        "messageId",
        "operationId",
        "sequence",
        "deadline",
        "payload");
    JsonObject request = envelope.getAsJsonObject("payload");
    fields(
        request,
        "operation",
        "readerId",
        "cardInstanceId",
        "interfaceType",
        "targetExchangeId",
        "command");
    String operation = request.get("operation").getAsString();
    JsonObject reply = new JsonObject();
    reply.addProperty("operation", operation);
    reply.add("readerId", request.get("readerId"));
    reply.add("cardInstanceId", request.get("cardInstanceId"));
    reply.addProperty("outcome", "notDispatched");
    reply.addProperty("response", "");
    reply.addProperty("error", "scopeMismatch");
    JsonObject address = envelope.getAsJsonObject("address");
    fields(address, "organizationId", "stationId", "sessionId", "generation");
    JsonObject version = envelope.getAsJsonObject("version");
    fields(version, "major", "minor");
    if (poisoned
        || !"card".equals(envelope.get("domain").getAsString())
        || version.get("major").getAsInt() != 1
        || version.get("minor").getAsInt() != 0
        || !SignalRProtocol.setting(endpoint, "ORGANIZATION_ID")
            .equals(address.get("organizationId").getAsString())
        || !SignalRProtocol.setting(endpoint, "STATION_ID")
            .equals(address.get("stationId").getAsString())
        || !SignalRProtocol.setting(endpoint, "JOB_ID").equals(envelope.get("jobId").getAsString())
        || !SignalRProtocol.setting(endpoint, "READER_ID")
            .equals(request.get("readerId").getAsString())
        || !SignalRProtocol.setting(endpoint, "CARD_INSTANCE_ID")
            .equals(request.get("cardInstanceId").getAsString())
        || !("contact".equals(request.get("interfaceType").getAsString())
            || "contactless".equals(request.get("interfaceType").getAsString()))
        || !Instant.parse(envelope.get("deadline").getAsString()).isAfter(Instant.now()))
      return reply;
    String session = address.get("sessionId").getAsString();
    long nextGeneration = address.get("generation").getAsLong(),
        nextSequence = envelope.get("sequence").getAsLong();
    UUID.fromString(session);
    UUID.fromString(envelope.get("messageId").getAsString());
    UUID.fromString(envelope.get("operationId").getAsString());
    if (nextGeneration < 1
        || nextGeneration > 9007199254740991L
        || nextSequence < 0
        || nextSequence > 9007199254740991L) return reply;
    if (!session.equals(activeSession)) {
      if (nextGeneration <= generation || !"open".equals(operation)) return reply;
      activeSession = session;
      generation = nextGeneration;
      sequence = -1;
      retired = false;
      activeInterface = request.get("interfaceType").getAsString();
    }
    if (retired
        || !activeInterface.equals(request.get("interfaceType").getAsString())
        || nextSequence <= sequence) return reply;
    sequence = nextSequence;
    byte[] command = Base64.getDecoder().decode(request.get("command").getAsString());
    String target = request.get("targetExchangeId").getAsString();
    if (("cancel".equals(operation)) == "00000000-0000-0000-0000-000000000000".equals(target)
        || ("exchange".equals(operation)
            ? command.length < 4 || command.length > 65544
            : command.length != 0)) return reply;
    try {
      byte[] response = new byte[0];
      switch (operation) {
        case "open":
          reset();
          break;
        case "exchange":
          response = card.transceive(command);
          if (response.length < 2 || response.length > 65538) throw new IllegalStateException();
          break;
        case "getAtr":
          response = engine.getATR();
          if (response.length < 1 || response.length > 64) throw new IllegalStateException();
          break;
        case "getIdentity":
          break;
        case "reset":
        case "close":
          reset();
          retired = true;
          break;
        case "cancel":
        default:
          reply.addProperty("error", "unsupportedOperation");
          return reply;
      }
      reply.addProperty("outcome", "completed");
      reply.addProperty("error", "none");
      reply.addProperty("response", Base64.getEncoder().encodeToString(response));
    } catch (Exception | AssertionError failure) {
      poisoned = true;
      reply.addProperty("outcome", "uncertain");
      reply.addProperty("error", "deviceFailure");
    }
    return reply;
  }

  private static void fields(JsonObject object, String... fields) {
    if (!object.keySet().equals(new HashSet<String>(Arrays.asList(fields))))
      throw new IllegalArgumentException("Invalid payload fields");
  }

  private void reset() {
    card.close();
    card = engine.connect("contactless".equals(activeInterface) ? "T=CL" : "T=1", true);
  }

  public void stop() {
    stopped.countDown();
  }

  @Override
  public void close() {
    stop();
    if (connection != null)
      connection.stop().timeout(5, TimeUnit.SECONDS).onErrorComplete().blockingAwait();
    try {
      executor
          .submit(
              () -> {
                if (card != null) card.close();
              })
          .get(5, TimeUnit.SECONDS);
    } catch (Exception ignored) {
      /* A stuck engine is never reused. */
    }
    executor.shutdownNow();
    Arrays.fill(master, (byte) 0);
  }
}
