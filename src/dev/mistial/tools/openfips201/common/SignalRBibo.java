// SPDX-License-Identifier: GPL-2.0-or-later
package dev.mistial.tools.openfips201.common;

import apdu4j.core.BIBO;
import apdu4j.core.BIBOException;
import com.google.gson.JsonObject;
import com.microsoft.signalr.HubConnection;
import java.util.Base64;
import java.util.concurrent.TimeUnit;

/** Bounded synchronous adapter for legacy Java host tools; never resubmits a command. */
public final class SignalRBibo implements BIBO {
  private final HubConnection connection;
  private final String endpoint;
  private final JsonObject address;
  private final String job;
  private final Thread owner = Thread.currentThread();
  private final int timeoutMs;
  private long sequence;
  private boolean closed;

  public SignalRBibo(String endpoint, int timeoutMs) throws Exception {
    if (timeoutMs <= 0 || timeoutMs > 30000)
      throw new IllegalArgumentException("Positive timeout required");
    this.timeoutMs = timeoutMs;
    this.endpoint = endpoint;
    connection =
        SignalRProtocol.connection(endpoint, SignalRProtocol.setting(endpoint, "CONTROLLER_TOKEN"));
    try {
      SignalRProtocol.start(connection);
      job = SignalRProtocol.setting(endpoint, "JOB_ID");
      address = SignalRProtocol.open(connection, SignalRProtocol.CARD, job);
      control("open");
    } catch (Exception failure) {
      connection.stop().timeout(5, TimeUnit.SECONDS).onErrorComplete().blockingAwait();
      throw failure;
    }
  }

  @Override
  public byte[] transceive(byte[] command) throws BIBOException {
    if (command == null || command.length < 4 || command.length > 65544)
      throw new BIBOException("Invalid APDU length");
    byte[] response = request("exchange", command);
    if (response.length < 2 || response.length > 65538) {
      closed = true;
      throw new BIBOException("Invalid response; card outcome uncertain");
    }
    return response;
  }

  public byte[] control(String operation) throws BIBOException {
    return request(operation, new byte[0]);
  }

  private byte[] request(String operation, byte[] command) throws BIBOException {
    if (Thread.currentThread() != owner || closed)
      throw new BIBOException("Card session is closed or used from another thread");
    JsonObject payload = new JsonObject();
    payload.addProperty("operation", operation);
    payload.addProperty("readerId", SignalRProtocol.setting(endpoint, "READER_ID"));
    payload.addProperty("cardInstanceId", SignalRProtocol.setting(endpoint, "CARD_INSTANCE_ID"));
    payload.addProperty("interfaceType", "contact");
    payload.addProperty("targetExchangeId", "00000000-0000-0000-0000-000000000000");
    payload.addProperty("command", Base64.getEncoder().encodeToString(command));
    try {
      JsonObject envelope =
          SignalRProtocol.envelope(address, SignalRProtocol.CARD, job, sequence++, payload);
      envelope.addProperty("deadline", java.time.Instant.now().plusMillis(timeoutMs).toString());
      JsonObject reply =
          SignalRProtocol.dispatch(connection, SignalRProtocol.CARD, envelope, timeoutMs);
      if (!operation.equals(reply.get("operation").getAsString())
          || !payload.get("readerId").equals(reply.get("readerId"))
          || !payload.get("cardInstanceId").equals(reply.get("cardInstanceId"))
          || !"completed".equals(reply.get("outcome").getAsString())
          || !"none".equals(reply.get("error").getAsString())) throw new IllegalStateException();
      byte[] response = Base64.getDecoder().decode(reply.get("response").getAsString());
      if ("getAtr".equals(operation)
          ? response.length < 1 || response.length > 64
          : !"exchange".equals(operation) && response.length != 0)
        throw new IllegalStateException("Malformed control response");
      if ("close".equals(operation) || "reset".equals(operation)) closed = true;
      return response;
    } catch (Exception failure) {
      closed = true;
      throw new BIBOException("Emulator delivery failed; reconcile before opening a fresh session");
    }
  }

  @Override
  public void close() {
    if (!closed) {
      try {
        control("close");
      } catch (BIBOException ignored) {
      }
    }
    closed = true;
    connection.stop().timeout(5, TimeUnit.SECONDS).onErrorComplete().blockingAwait();
  }
}
