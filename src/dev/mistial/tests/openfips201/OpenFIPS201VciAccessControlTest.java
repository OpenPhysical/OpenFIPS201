// SPDX-License-Identifier: GPL-2.0-or-later
package dev.mistial.tests.openfips201;

import javacard.framework.APDU;
import javax.smartcardio.ResponseAPDU;
import org.junit.jupiter.api.Test;
import org.mockito.MockedStatic;
import org.mockito.Mockito;

/**
 * Verifies that the Virtual Contact Interface (VCI) is enforced as a contactless access condition.
 *
 * <p>NIST SP 800-73-5 Part 1 Section 5.5 defines VCI as a contactless condition satisfied by secure
 * messaging plus Discovery Object policy. Part 1 Table 2 applies that condition to contactless
 * data-object reads.
 */
class OpenFIPS201VciAccessControlTest extends OpenFIPS201TestSupport {

  private static final byte[] TEST_OBJECT_ID = {(byte) 0x5F, (byte) 0xFF, (byte) 0x02};
  private static final byte[] TEST_TAG_LIST = {
    (byte) 0x5C, (byte) 0x03, (byte) 0x5F, (byte) 0xFF, (byte) 0x02
  };
  private static final byte ACCESS_MODE_ALWAYS = (byte) 0x7F;
  private static final byte ACCESS_MODE_NEVER = (byte) 0x00;
  private static final byte ACCESS_MODE_PIN = (byte) 0x01;
  private static final byte ACCESS_MODE_VCI = (byte) 0x08;
  /** Contactless "VCI and PIN" per SP 800-73-5 Part 1 Table 2 (e.g. facial image, printed info). */
  private static final byte ACCESS_MODE_VCI_AND_PIN = (byte) (ACCESS_MODE_VCI | ACCESS_MODE_PIN);

  /**
   * Creates and populates a test data object with contact ALWAYS and the given contactless mode.
   */
  private void createObject(final byte contactlessMode) {
    withMockedScp(
        new Runnable() {
          @Override
          public void run() {
            assertSw(0x9000, selectApplet(), "SELECT before create-object");
            byte[] create =
                tlv(
                    (byte) 0x64,
                    concat(
                        tlv((byte) 0x8B, TEST_OBJECT_ID),
                        new byte[] {
                          (byte) 0x8C, (byte) 0x01, ACCESS_MODE_ALWAYS,
                          (byte) 0x8D, (byte) 0x01, contactlessMode,
                          (byte) 0x91, (byte) 0x01, (byte) 0x9B,
                          (byte) 0x92, (byte) 0x02, (byte) 0x00, (byte) 0x10
                        }));
            assertSw(0x9000, transmit(0x84, 0xDB, 0x3F, 0x00, create), "Create test object");
            assertSw(
                0x9000,
                transmit(0x84, 0xDB, 0x3F, 0xFF, concat(TEST_TAG_LIST, hex("530101"))),
                "Populate test object");
          }
        });
  }

  /**
   * Verifies that contactless read of a VCI-gated object is denied without VCI.
   *
   * <p>NIST SP 800-73-5 Part 1 Section 5.5: VCI requires a command submitted over secure messaging;
   * without VCI, the contactless access condition is not satisfied.
   */
  @Test
  void contactlessReadOfVciObjectIsDeniedWithoutVci() {
    createObject(ACCESS_MODE_VCI);

    try (MockedStatic<APDU> mockedApdu = Mockito.mockStatic(APDU.class)) {
      mockedApdu
          .when(APDU::getProtocol)
          .thenReturn((byte) (APDU.PROTOCOL_MEDIA_CONTACTLESS_TYPE_A | APDU.PROTOCOL_T1));
      assertSw(0x9000, selectApplet(), "SELECT over contactless");
      ResponseAPDU blocked = transmit(0x00, 0xCB, 0x3F, 0xFF, TEST_TAG_LIST, 0);
      assertSw(
          0x6982,
          blocked,
          "Contactless GET DATA of a VCI-gated object must fail closed before VCI is established");
    }
  }

  /**
   * Verifies that contact read of a VCI-gated object succeeds regardless of VCI state.
   *
   * <p>NIST SP 800-73-5 Part 1 Table 2 separates contact and contactless read rules; the VCI
   * condition applies to the contactless column.
   */
  @Test
  void contactReadOfVciObjectSucceeds() {
    createObject(ACCESS_MODE_VCI);

    assertSw(0x9000, selectApplet(), "SELECT over contact");
    ResponseAPDU response = transmit(0x00, 0xCB, 0x3F, 0xFF, TEST_TAG_LIST, 0);
    assertSw(0x9000, response, "The VCI condition has no effect on the contact interface");
  }

  /**
   * Verifies that contactless read of an ALWAYS-gated object succeeds without VCI.
   *
   * <p>NIST SP 800-73-5 Part 1 Table 2 allows ALWAYS contactless reads without a VCI condition.
   */
  @Test
  void contactlessReadOfAlwaysObjectStillSucceeds() {
    createObject(ACCESS_MODE_ALWAYS);

    try (MockedStatic<APDU> mockedApdu = Mockito.mockStatic(APDU.class)) {
      mockedApdu
          .when(APDU::getProtocol)
          .thenReturn((byte) (APDU.PROTOCOL_MEDIA_CONTACTLESS_TYPE_A | APDU.PROTOCOL_T1));
      assertSw(0x9000, selectApplet(), "SELECT over contactless");
      ResponseAPDU response = transmit(0x00, 0xCB, 0x3F, 0xFF, TEST_TAG_LIST, 0);
      assertSw(
          0x9000,
          response,
          "An ALWAYS object remains contactless-readable (no VCI bit, unaffected)");
    }
  }

  /**
   * Verifies that contactless "VCI and PIN" objects are denied without VCI (even before PIN).
   *
   * <p>NIST SP 800-73-5 Part 1 Table 2: Printed Information and Cardholder Facial Image require VCI
   * and PIN over contactless. SD33 contactless vectors encapsulate {@code 6982} for these objects
   * when PIN has not been verified over the secure channel.
   */
  @Test
  void contactlessReadOfVciAndPinObjectIsDeniedWithoutVci() {
    createObject(ACCESS_MODE_VCI_AND_PIN);

    try (MockedStatic<APDU> mockedApdu = Mockito.mockStatic(APDU.class)) {
      mockedApdu
          .when(APDU::getProtocol)
          .thenReturn((byte) (APDU.PROTOCOL_MEDIA_CONTACTLESS_TYPE_A | APDU.PROTOCOL_T1));
      assertSw(0x9000, selectApplet(), "SELECT over contactless");
      ResponseAPDU blocked = transmit(0x00, 0xCB, 0x3F, 0xFF, TEST_TAG_LIST, 0);
      assertSw(
          0x6982,
          blocked,
          "Contactless GET DATA of a VCI+PIN object must fail closed before VCI is established");
    }
  }

  /**
   * Verifies that contactless NEVER objects remain unreadable even when ALWAYS contact mode is set.
   *
   * <p>NIST SP 800-73-5 Part 1 Table 2 separates contact and contactless columns; NEVER in the
   * contactless column is independent of contact ALWAYS.
   */
  @Test
  void contactlessReadOfNeverObjectIsDenied() {
    createObject(ACCESS_MODE_NEVER);

    try (MockedStatic<APDU> mockedApdu = Mockito.mockStatic(APDU.class)) {
      mockedApdu
          .when(APDU::getProtocol)
          .thenReturn((byte) (APDU.PROTOCOL_MEDIA_CONTACTLESS_TYPE_A | APDU.PROTOCOL_T1));
      assertSw(0x9000, selectApplet(), "SELECT over contactless");
      ResponseAPDU blocked = transmit(0x00, 0xCB, 0x3F, 0xFF, TEST_TAG_LIST, 0);
      assertSw(0x6982, blocked, "Contactless NEVER object must not be readable");
    }
  }

  /**
   * Verifies that contactless PIN-only objects (no VCI bit) are still denied without PIN.
   *
   * <p>NIST SP 800-73-5 Part 1 Table 2: some objects require PIN over contactless without an
   * explicit VCI bit when SM is not in use.
   */
  @Test
  void contactlessReadOfPinOnlyObjectIsDeniedWithoutPin() {
    createObject(ACCESS_MODE_PIN);

    try (MockedStatic<APDU> mockedApdu = Mockito.mockStatic(APDU.class)) {
      mockedApdu
          .when(APDU::getProtocol)
          .thenReturn((byte) (APDU.PROTOCOL_MEDIA_CONTACTLESS_TYPE_A | APDU.PROTOCOL_T1));
      assertSw(0x9000, selectApplet(), "SELECT over contactless");
      ResponseAPDU blocked = transmit(0x00, 0xCB, 0x3F, 0xFF, TEST_TAG_LIST, 0);
      assertSw(0x6982, blocked, "Contactless PIN-only object requires PIN verification");
    }
  }
}
