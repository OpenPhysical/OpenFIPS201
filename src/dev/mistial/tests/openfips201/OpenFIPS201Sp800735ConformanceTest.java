// SPDX-License-Identifier: GPL-2.0-or-later
package dev.mistial.tests.openfips201;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.util.concurrent.TimeUnit;
import javax.smartcardio.CommandAPDU;
import javax.smartcardio.ResponseAPDU;
import org.globalplatform.SecureChannel;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * SP 800-73-5 conformance assertions.
 *
 * <p>These tests encode normative requirements from SP 800-73-5 and are intended to fail when the
 * implementation violates them.
 */
@Timeout(value = 15, unit = TimeUnit.SECONDS)
class OpenFIPS201Sp800735ConformanceTest extends OpenFIPS201TestSupport {

  private static final boolean FIPS_MODE = Boolean.getBoolean("fips.mode");
  private static final byte SC_MASK =
      (byte) (SecureChannel.AUTHENTICATED | SecureChannel.C_DECRYPTION | SecureChannel.C_MAC);

  @Test
  void verifyMalformedPinMayReturn6A80Or63Cx() {
    assertSw(0x9000, selectApplet(), "SELECT before VERIFY conformance test");

    ResponseAPDU response = transmit(0x00, 0x20, 0x00, 0x80, hex("31323334353647FF"));
    int sw = response.getSW();
    assertTrue(
        sw == 0x6A80 || (sw & 0xFFF0) == 0x63C0,
        "SP 800-73-5 allows 6A80 or 63Cx for malformed authentication data, but got "
            + swHex(response));
  }

  @Test
  void resetRetryCounterCombinedInvalidCaseMayReturn6A80Or63Cx() {
    assertSw(0x9000, selectApplet(), "SELECT before RESET RETRY COUNTER conformance test");

    // PUK is wrong and new PIN is malformed. SP 800-73-5 explicitly allows either 6A80 or 63Cx.
    ResponseAPDU response =
        transmit(0x00, 0x2C, 0x00, 0x80, hex("303132333435363731323334353647FF"));
    int sw = response.getSW();
    assertTrue(
        sw == 0x6A80 || (sw & 0xFFF0) == 0x63C0,
        "SP 800-73-5 allows 6A80 or 63Cx for combined-invalid RESET RETRY COUNTER case, but got "
            + swHex(response));
  }

  @Test
  void pinRetryCounterMustNotBeConfigurableAboveTen() {
    assertSw(0x9000, selectApplet(), "SELECT before retry-limit conformance test");

    // SP 800-73-5 (Part 2, VERIFY/CHANGE REFERENCE DATA behavior) caps retry counters at 10.
    // This APDU attempts to configure contact and contactless PIN retries to 11.
    ResponseAPDU response = updateConfigOverMockedScp(hex("68 08 A0 06 86 01 0B 87 01 0B"));
    assertSw(0x6A80, response, "Configuring PIN retry limits above 10 must be rejected");
  }

  @Test
  void pukRetryCounterMustNotBeConfigurableAboveTen() {
    assertSw(0x9000, selectApplet(), "SELECT before retry-limit conformance test");

    // Same conformance requirement as PIN retries; attempts to set PUK retries to 11.
    ResponseAPDU response = updateConfigOverMockedScp(hex("68 08 A1 06 83 01 0B 84 01 0B"));
    assertSw(0x6A80, response, "Configuring PUK retry limits above 10 must be rejected");
  }

  @Test
  void pinMinimumLengthMustNotBeConfigurableBelowSix() {
    assertSw(0x9000, selectApplet(), "SELECT before PIN length conformance test");

    // SP 800-73-5 PIN encoding rules require at least six significant PIN bytes.
    ResponseAPDU response = updateConfigOverMockedScp(hex("68 08 A0 06 84 01 05 85 01 08"));
    assertSw(0x6A80, response, "Configuring PIN minimum length below 6 must be rejected");
  }

  @Test
  void pinMaximumLengthMustNotBeConfigurableAboveEight() {
    assertSw(0x9000, selectApplet(), "SELECT before PIN length conformance test");

    // SP 800-73-5 PIN presentation is 8 bytes with 0xFF padding, so max significant length is 8.
    ResponseAPDU response = updateConfigOverMockedScp(hex("68 08 A0 06 84 01 06 85 01 09"));
    assertSw(0x6A80, response, "Configuring PIN maximum length above 8 must be rejected");
  }

  @Test
  void resetRetryCounterWireLengthDoesNotFollowConfiguredPinLimit() {
    assertSw(0x9000, selectApplet(), "SELECT before RESET RETRY COUNTER length test");
    assertSw(
        0x9000,
        updateConfigOverMockedScp(hex("68 08 A0 06 84 01 06 85 01 07")),
        "Configure a seven-byte significant PIN limit");

    ResponseAPDU response =
        transmit(0x00, 0x2C, 0x00, 0x80, hex("3031323334353637393837363534FFFF"));
    assertSw(0x63C9, response, "RESET RETRY COUNTER must still consume two eight-byte fields");
  }

  @Test
  void changeReferenceDataWireLengthDoesNotFollowConfiguredPinLimit() {
    assertSw(0x9000, selectApplet(), "SELECT before CHANGE REFERENCE DATA length test");
    assertSw(
        0x9000,
        updateConfigOverMockedScp(hex("68 08 A0 06 84 01 06 85 01 06")),
        "Configure a six-byte significant PIN limit");

    ResponseAPDU response =
        transmit(0x00, 0x24, 0x00, 0x80, hex("313233343536FFFF363534333231FFFF"));
    assertSw(0x9000, response, "CHANGE REFERENCE DATA must consume two eight-byte fields");
  }

  @Test
  void pinHistoryRejectsReuseWithoutRuntimeAllocation() {
    assertSw(0x9000, selectApplet(), "SELECT before PIN history test");
    assertSw(
        0x9000,
        updateConfigOverMockedScp(hex("68 05 A0 03 89 01 02")),
        "Configure two-entry PIN history");
    assertSw(
        0x9000,
        transmit(0x00, 0x24, 0x00, 0x80, hex("313233343536FFFF363534333231FFFF")),
        "Change PIN to a new value");
    assertSw(
        0x9000,
        transmit(0x00, 0x24, 0x00, 0x80, hex("363534333231FFFF373839303132FFFF")),
        "Change PIN to a second new value");
    assertSw(
        0x6A80,
        transmit(0x00, 0x24, 0x00, 0x80, hex("373839303132FFFF363534333231FFFF")),
        "PIN history must reject reuse of a recent value");
  }

  @Test
  void contactlessChangeReferenceDataRequiresVciEvenWhenContactlessPinChangeIsEnabled() {
    assertSw(0x9000, selectApplet(), "SELECT before contactless PIN change config");
    assertSw(
        0x9000,
        updateConfigOverMockedScp(hex("68 05 A0 03 83 01 FF")),
        "Enable contactless PIN change");

    withContactless(
        () -> {
          assertSw(0x9000, selectApplet(), "SELECT over contactless");

          ResponseAPDU response =
              transmit(0x00, 0x24, 0x00, 0x80, hex("313233343536FFFFFF363534333231FFFFFF"));
          assertSw(
              0x6982,
              response,
              "Contactless CHANGE REFERENCE DATA for key ref 80 requires VCI, not plaintext");
        });
  }

  @Test
  void contactlessVerifyStatusAndResetRequireVci() {
    assertSw(0x9000, selectApplet(), "SELECT before contactless VERIFY policy test");
    assertSw(
        0x9000,
        updateConfigOverMockedScp(hex("68 05 A0 03 83 01 FF")),
        "Enable contactless PIN use");

    withContactless(
        () -> {
          assertSw(0x9000, selectApplet(), "SELECT over contactless");
          assertSw(
              0x6982,
              transmit(0x00, 0x20, 0x00, 0x80),
              "Contactless VERIFY status must require VCI");
          assertSw(
              0x6982,
              transmit(0x00, 0x20, 0xFF, 0x80),
              "Contactless VERIFY reset must require VCI");
        });
  }

  @Test
  void globalPinStatusAndResetRequireDiscoveryAdvertisement() {
    assertSw(0x9000, selectApplet(), "SELECT before Global PIN policy test");
    assertSw(
        0x9000,
        updateConfigOverMockedScp(hex("68 05 A0 03 81 01 FF")),
        "Enable Global PIN without provisioning Discovery");

    assertSw(
        0x6A88,
        transmit(0x00, 0x20, 0x00, 0x00),
        "Global PIN status must require Discovery advertisement");
    assertSw(
        0x6A88,
        transmit(0x00, 0x20, 0xFF, 0x00),
        "Global PIN reset must require Discovery advertisement");
  }

  @Test
  void strictContactlessPutDataAndGenerateKeyAreUnsupported() {
    assumeTrue(FIPS_MODE, "Strict command availability is enforced by the FIPS profile");
    withContactless(
        () -> {
          assertSw(0x9000, selectApplet(), "SELECT over contactless");
          assertSw(
              0x6A81,
              transmit(0x00, 0xDB, 0x3F, 0xFF, hex("5C035FC1025300")),
              "Strict contactless PUT DATA must be unsupported");
          assertSw(
              0x6A81,
              transmit(0x00, 0x47, 0x00, 0x9A, hex("AC03800111")),
              "Strict contactless GENERATE KEY must be unsupported");
        });
  }

  @Test
  void strictObjectDefinitionsEnforceStandardAccessRules() {
    assumeTrue(FIPS_MODE, "Standard object ACRs are frozen by the FIPS profile");
    assertSw(0x9000, selectApplet(), "SELECT before object ACR policy test");

    assertSw(
        0x6A80,
        updateConfigOverMockedScp(
            hex("64 12 8B 03 5F C1 07 8C 01 7F 8D 01 7F 91 01 9B 92 02 00 AA")),
        "CCC must not be contactless-readable without VCI");
    assertSw(
        0x9000,
        updateConfigOverMockedScp(
            hex("64 12 8B 03 5F C1 07 8C 01 7F 8D 01 08 91 01 9B 92 02 00 AA")),
        "CCC definition must accept its standard ACR");
  }

  @Test
  void strictProfileRejectsContactlessPukChangeAsUnsupported() {
    assertSw(0x9000, selectApplet(), "SELECT before contactless PUK policy test");
    assertSw(
        0x9000,
        updateConfigOverMockedScp(hex("68 05 A1 03 81 01 FF")),
        "Enable the relaxed-profile contactless PUK extension");

    withContactless(
        () -> {
          assertSw(0x9000, selectApplet(), "SELECT over contactless");
          // SP 800-73-5 Part 2 Section 3.2.2: "If key reference '81' is specified and the command
          // is not submitted over the contact interface, then the card command SHALL fail." The
          // contactless PUK flag does not relax this in either profile.
          assertSw(
              FIPS_MODE ? 0x6A81 : 0x6982,
              transmit(0x00, 0x24, 0x00, 0x81, hex("31323334353637383837363534333231")),
              "Contactless PUK change must fail");
        });
  }

  @Test
  void strictProfileRejectsContactlessResetRetryCounterAsUnsupported() {
    assertSw(0x9000, selectApplet(), "SELECT before contactless retry-reset policy test");
    assertSw(
        0x9000,
        updateConfigOverMockedScp(hex("680AA0038301FFA1038101FF")),
        "Enable the relaxed-profile contactless PIN and PUK extensions");

    withContactless(
        () -> {
          assertSw(0x9000, selectApplet(), "SELECT over contactless");
          // Table 2 marks RESET RETRY COUNTER "No" for contactless; the contactless PIN and PUK
          // flags do not relax this in either profile.
          assertSw(
              0x6A81,
              transmit(0x00, 0x2C, 0x00, 0x80, hex("3132333435363738363534333231FFFF")),
              "Contactless retry reset must be unsupported");
        });
  }

  @Test
  void contactlessResetRetryCounterIsUnsupportedInEveryProfile() {
    // SP 800-73-5 Part 2 Table 2 marks RESET RETRY COUNTER "No" for contactless: "The PIV Card
    // Application shall return the status word of '6A 81' (Function not supported) when it
    // receives a card command on the contactless interface marked "No" in the Contactless
    // Interface column in Table 2."
    withContactless(
        () -> {
          assertSw(0x9000, selectApplet(), "SELECT over contactless");
          assertSw(
              0x6A81,
              transmit(0x00, 0x2C, 0x00, 0x80, hex("3132333435363738363534333231FFFF")),
              "Contactless RESET RETRY COUNTER must be unsupported");
        });
    assertSw(0x9000, selectApplet(), "SELECT over contact");
    assertSw(
        0x63C9,
        transmit(0x00, 0x2C, 0x00, 0x80, hex("3031323334353637363534333231FFFF")),
        "The rejected contactless command must leave the PUK retry counter unchanged");
  }

  @Test
  void mandatoryPivCardApplicationPinCannotBeDisabled() {
    assertSw(0x9000, selectApplet(), "SELECT before PIN enablement test");

    // SP 800-73-5 Part 2 Section 3.2.1: "Key reference '80' SHALL be able to be verified by the
    // PIV Card Application VERIFY command."
    assertSw(
        0x6A80,
        updateConfigOverMockedScp(hex("68 05 A0 03 80 01 00")),
        "Disabling the mandatory PIV Card Application PIN must be rejected");
    assertSw(
        0x9000,
        updateConfigOverMockedScp(hex("68 05 A0 03 80 01 FF")),
        "Keeping the mandatory PIN enabled is accepted");
    assertSw(0x9000, selectApplet(), "SELECT after configuration");
    assertSw(
        0x9000,
        transmit(0x00, 0x20, 0x00, 0x80, hex("313233343536FFFF")),
        "Key reference 80 remains verifiable");
  }

  private ResponseAPDU updateConfigOverMockedScp(byte[] payload) {
    return withMockedScp(
        () -> {
          byte[] apdu = new byte[5 + payload.length];
          apdu[0] = (byte) 0x84; // GlobalPlatform secure-messaging CLA
          apdu[1] = (byte) 0xDB; // PUT DATA
          apdu[2] = (byte) 0xFF; // Proprietary administrative P1
          apdu[3] = (byte) 0xFF; // Proprietary administrative P2
          apdu[4] = (byte) payload.length;
          System.arraycopy(payload, 0, apdu, 5, payload.length);

          return transmit(new CommandAPDU(apdu));
        });
  }
}
