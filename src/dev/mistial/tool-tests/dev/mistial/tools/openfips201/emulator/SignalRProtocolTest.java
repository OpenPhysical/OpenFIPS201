// SPDX-License-Identifier: GPL-2.0-or-later
package dev.mistial.tools.openfips201.emulator;

import static org.junit.jupiter.api.Assertions.*;

import dev.mistial.tools.openfips201.common.SignalRProtocol;
import org.junit.jupiter.api.Test;

class SignalRProtocolTest {
  @Test
  void rejectsUnsupportedNegotiationAndMissingRequiredCapability() {
    String success =
        "{\"$kind\":\"negotiated\",\"version\":{\"major\":1,\"minor\":0},\"capabilities\":{\"supported\":[\"domain.card.v1\",\"domain.emulator.v1\"],\"required\":[\"domain.card.v1\",\"domain.emulator.v1\"]}}";
    SignalRProtocol.validateNegotiation(
        com.google.gson.JsonParser.parseString(success).getAsJsonObject());
    assertThrows(
        IllegalStateException.class,
        () ->
            SignalRProtocol.validateNegotiation(
                com.google.gson.JsonParser.parseString(
                        success.replace("\"major\":1", "\"major\":2"))
                    .getAsJsonObject()));
    assertThrows(
        IllegalStateException.class,
        () ->
            SignalRProtocol.validateNegotiation(
                com.google.gson.JsonParser.parseString(
                        success.replace("domain.emulator.v1", "domain.unknown.v1"))
                    .getAsJsonObject()));
  }

  @Test
  void preservesDomainBytesAndExactInteger() {
    assertEquals(
        "AQID/w==",
        SignalRProtocol.parseStrict(
                "{\"payload\":{\"command\":\"AQID/w==\"},\"sequence\":9007199254740991}")
            .getAsJsonObject("payload")
            .get("command")
            .getAsString());
    assertEquals(
        9007199254740991L,
        SignalRProtocol.parseStrict("{\"sequence\":9007199254740991}").get("sequence").getAsLong());
  }

  @Test
  void rejectsDuplicateAuthorizationFieldBeforeGsonCanOverwriteIt() {
    assertThrows(
        IllegalArgumentException.class,
        () -> SignalRProtocol.parseStrict("{\"address\":{\"generation\":1,\"generation\":2}}"));
  }

  @Test
  void rejectsDuplicateCommand() {
    assertThrows(
        IllegalArgumentException.class,
        () ->
            SignalRProtocol.parseStrict(
                "{\"payload\":{\"command\":\"AAAAAA==\",\"command\":\"AQIDBA==\"}}"));
  }

  @Test
  void rejectsTrailingObject() {
    assertThrows(IllegalArgumentException.class, () -> SignalRProtocol.parseStrict("{}{}"));
  }

  @Test
  void rejectsUnexpectedArrayAndNull() {
    assertThrows(
        IllegalArgumentException.class, () -> SignalRProtocol.parseStrict("{\"payload\":[]}"));
    assertThrows(
        IllegalArgumentException.class, () -> SignalRProtocol.parseStrict("{\"payload\":null}"));
  }

  @Test
  void rejectsFractionalAndOversizedIntegers() {
    assertThrows(
        IllegalArgumentException.class, () -> SignalRProtocol.parseStrict("{\"generation\":1.5}"));
    assertThrows(
        IllegalArgumentException.class,
        () -> SignalRProtocol.parseStrict("{\"generation\":9007199254740992}"));
  }

  @Test
  void rejectsExcessiveDepth() {
    String json = "{}";
    for (int i = 0; i < 18; i++) json = "{\"a\":" + json + "}";
    final String encoded = json;
    assertThrows(IllegalArgumentException.class, () -> SignalRProtocol.parseStrict(encoded));
  }
}
