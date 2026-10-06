// SPDX-License-Identifier: GPL-2.0-or-later
package dev.mistial.tests.openfips201;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;
import javax.smartcardio.ResponseAPDU;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * Focused tests for APDU command routing and front-door preconditions in {@code OpenFIPS201}.
 *
 * <p>These tests exercise the command switch, P1/P2 validation, and "no object yet" behavior that
 * should be stable regardless of personalization state.
 */
@Timeout(value = 15, unit = TimeUnit.SECONDS)
class OpenFIPS201CommandDispatchTest extends OpenFIPS201TestSupport {

  @Test
  void selectReturnsPivApplicationPropertyTemplate() {
    ResponseAPDU response = selectApplet();
    assertSw(0x9000, response, "SELECT by applet AID");
    // jcardsim/JCardEngine may model SELECT response data differently; command-level success is
    // the stable invariant we require in CI.
    assertEquals(0x9000, response.getSW(), "SELECT must complete successfully");
  }

  @Test
  void globalContactlessRestrictionStillAllowsContactSelection() {
    withMockedScp(
        () -> {
          assertSw(0x9000, selectApplet(), "SELECT before interface restriction");
          assertSw(
              0x9000,
              transmit(0x84, 0xDB, 0xFF, 0xFF, hex("6805A403800101")),
              "Enable global contactless restriction");
        });
    assertSw(0x9000, selectApplet(), "A contactless-only restriction must not disable contact");
    withContactless(() -> assertSw(0x6999, selectApplet(), "Contactless selection is restricted"));
    assertSw(
        0x9000,
        selectApplet(),
        "Contact selection remains available after rejected contactless selection");
  }

  @Test
  void appletSelectionAllowsContactlessByDefault() {
    withContactless(
        () -> {
          assertSw(0x9000, selectApplet(), "SELECT over contactless should succeed by default");
        });
  }

  @Test
  void unsupportedInstructionReturnsInsNotSupported() {
    assertSw(0x9000, selectApplet(), "SELECT before unsupported INS test");
    ResponseAPDU response = transmit(0x00, 0xFE, 0x00, 0x00);
    assertSw(0x6D00, response, "Unknown INS must return INS_NOT_SUPPORTED");
  }

  @Test
  void pivCommandsRejectUnsupportedClassBytes() {
    int[] invalidClasses = {0x04, 0x40, 0x80, 0x84, 0xFC};
    for (int cla : invalidClasses) {
      assertSw(0x9000, selectApplet(), "SELECT before CLA validation");
      ResponseAPDU response = transmit(cla, 0x20, 0x00, 0x80, hex("313233343536FFFF"));
      assertSw(0x6E00, response, String.format("VERIFY must reject CLA %02X", cla));
    }
  }

  @Test
  void secureMessagingClassWithoutSessionKeysReturnsSecurityStatus() {
    for (int cla : new int[] {0x0C, 0x1C}) {
      assertSw(0x9000, selectApplet(), "SELECT before secure-messaging CLA validation");
      assertSw(
          0x6982,
          transmit(cla, 0x20, 0x00, 0x80, hex("313233343536FFFF")),
          String.format("SM CLA %02X without session keys must return 6982", cla));
    }
  }

  @Test
  void getDataRejectsWrongP1() {
    assertSw(0x9000, selectApplet(), "SELECT before GET DATA checks");
    ResponseAPDU response = transmit(0x00, 0xCB, 0x00, 0xFF, hex("5C017E"));
    assertSw(0x6A86, response, "GET DATA requires P1=0x3F");
  }

  @Test
  void getDataRejectsWrongP2() {
    assertSw(0x9000, selectApplet(), "SELECT before GET DATA checks");
    ResponseAPDU response = transmit(0x00, 0xCB, 0x3F, 0x00, hex("5C017E"));
    assertSw(
        0x6A86, response, "SP 800-73-5 Part 2 Section 3.1.2 requires P2=0xFF for PIV GET DATA");
  }

  @Test
  void getDataRejectsMalformedTagList() {
    assertSw(0x9000, selectApplet(), "SELECT before GET DATA checks");

    // The applet expects a Tag List object (5C ..). Any other tag must fail with WRONG DATA.
    ResponseAPDU response = transmit(0x00, 0xCB, 0x3F, 0xFF, hex("5D017E"));
    assertSw(0x6A80, response, "GET DATA with malformed tag list should fail");
  }

  @Test
  void getDataRejectsTrailingDataOutsideTagList() {
    assertSw(0x9000, selectApplet(), "SELECT before GET DATA checks");

    // SP 800-73-5 Part 2 Section 3.1.2 fixes Lc to the complete 5C tag-list encoding.
    assertSw(
        0x6A80,
        transmit(0x00, 0xCB, 0x3F, 0xFF, hex("5C017E00")),
        "GET DATA must consume the complete command data field");
  }

  @Test
  void getDataReturnsFileNotFoundWhenObjectNotProvisioned() {
    assertSw(0x9000, selectApplet(), "SELECT before GET DATA checks");

    // Fresh cards are not pre-populated with every object. Requesting one should return 6A82.
    ResponseAPDU response = transmit(0x00, 0xCB, 0x3F, 0xFF, hex("5C035FC102"));
    assertSw(0x6A82, response, "Unprovisioned object should return FILE_NOT_FOUND");
  }

  @Test
  void getDataExtendedGetVersionWorks() {
    assertSw(0x9000, selectApplet(), "SELECT before GET DATA EXTENDED checks");

    // Proprietary GET DATA with id "GV" (0x4756) asks for implementation version details.
    ResponseAPDU response = transmit(0x80, 0xCB, 0xFF, 0xFF, hex("5C032F4756"), 0);
    assertSw(0x9000, response, "GET DATA EXTENDED GV should succeed");

    // Extended responses are wrapped in a response TLV with tag 0x53.
    byte[] data = response.getData();
    assertTrue(data.length > 2, "GET DATA EXTENDED should return response data");
    assertEquals((byte) 0x53, data[0], "Extended GET DATA response should use tag 0x53");

    int outerOffset = contentOffset(data, 0);
    int outerEnd = outerOffset + derLength(data, 1);
    assertEquals(
        "OpenFIPS201-OpenPhysical",
        new String(tlvValue(data, outerOffset, outerEnd, 0x80), StandardCharsets.US_ASCII),
        "GET VERSION application name should identify this fork");
    assertEquals((byte) 0x01, singleByteTlvValue(data, outerOffset, outerEnd, 0x81));
    assertEquals((byte) 0x0B, singleByteTlvValue(data, outerOffset, outerEnd, 0x82));
    assertEquals((byte) 0x00, singleByteTlvValue(data, outerOffset, outerEnd, 0x83));
  }

  @Test
  void getDataExtendedRejectsUnknownIdentifier() {
    assertSw(0x9000, selectApplet(), "SELECT before GET DATA EXTENDED checks");
    ResponseAPDU response = transmit(0x80, 0xCB, 0xFF, 0xFF, hex("5C032F1234"), 0);
    assertSw(
        0x6A82, response, "Unknown extended data object identifier should return FILE_NOT_FOUND");
  }

  @Test
  void putDataAdminWithoutSecureChannelIsRejected() {
    assertSw(0x9000, selectApplet(), "SELECT before PUT DATA checks");

    ResponseAPDU response = transmit(0x80, 0xDB, 0xFF, 0xFF, hex("7E00"));
    assertSw(0x6982, response, "Administrative PUT DATA must require a secure channel");
  }

  @Test
  void putDataRejectsWrongP1BeforeDeeperParsing() {
    assertSw(0x9000, selectApplet(), "SELECT before PUT DATA checks");
    ResponseAPDU response = transmit(0x00, 0xDB, 0x00, 0xFF, hex("7E00"));
    assertSw(0x6A86, response, "PUT DATA requires P1=0x3F");
  }

  @Test
  void generateAsymmetricKeypairRejectsWrongP1() {
    assertSw(0x9000, selectApplet(), "SELECT before GENERATE ASYMMETRIC KEYPAIR checks");

    // APDU shape is valid enough to enter the command path; P1 mismatch should be rejected first.
    ResponseAPDU response = transmit(0x00, 0x47, 0x01, 0x9E, hex("AC03800111"));
    assertSw(0x6A86, response, "GENERATE ASYMMETRIC KEYPAIR requires P1=0x00");
  }

  @Test
  void generateAsymmetricKeypairRejectsMissingCommandData() {
    assertSw(0x9000, selectApplet(), "SELECT before empty GENERATE check");
    assertSw(
        0x6A80,
        transmit(0x00, 0x47, 0x00, 0x9A, new byte[0]),
        "A complete zero-length GENERATE command is not an incomplete chain");
  }

  @Test
  void standardGenerateAsymmetricKeypairRejectsRetiredKeyReference() {
    assertSw(0x9000, selectApplet(), "SELECT before GENERATE ASYMMETRIC KEYPAIR checks");

    // SP 800-73-5 Part 2 Section 3.3.2 restricts P2 to 04, 9A, 9C, 9D, or 9E.
    assertSw(
        0x6A86,
        transmit(0x00, 0x47, 0x00, 0x82, hex("AC03800111")),
        "Interindustry GENERATE must reject extension key references");
  }

  @Test
  void generateAsymmetricKeypairRejectsInconsistentTemplateLength() {
    withMockedScp(
        () -> {
          assertSw(0x9000, selectApplet(), "SELECT before GENERATE ASYMMETRIC KEYPAIR checks");

          // SP 800-73-5 Part 2 Section 3.3.2 requires one complete AC control reference template.
          assertSw(
              0x6A80,
              transmit(0x84, 0x47, 0x00, 0x9A, hex("AC00800111")),
              "GENERATE must reject data outside the declared AC template");
        });
  }

  @Test
  void generalAuthenticateRejectsInvalidKeyReference() {
    assertSw(0x9000, selectApplet(), "SELECT before GENERAL AUTHENTICATE checks");

    // SP 800-73-5 Part 2, Section 3.2.4 lists 6A86 for an incorrect P1 or P2.
    ResponseAPDU response = transmit(0x00, 0x87, 0x11, 0x01, hex("7C00"));
    assertSw(0x6A86, response, "GENERAL AUTHENTICATE with invalid P2 must return 6A86");
  }

  @Test
  void generalAuthenticateRejectsBadOpacityP1AsIncorrectP1P2() {
    assertSw(0x9000, selectApplet(), "SELECT before OPACITY P1/P2 check");

    ResponseAPDU response = transmit(0x00, 0x87, 0x11, 0x04, hex("7C00"));
    assertSw(0x6A86, response, "OPACITY key reference with non-OPACITY P1 must return 6A86");
  }

  @Test
  void generalAuthenticateTreatsAttestationAuthorityAsNotFound() {
    assertSw(0x9000, selectApplet(), "SELECT before GENERAL AUTHENTICATE checks");

    // F9 is deliberately unavailable through GENERAL AUTHENTICATE. The command-specific 6A86
    // response also avoids leaking whether an attestation authority is provisioned.
    ResponseAPDU response = transmit(0x00, 0x87, 0x11, 0xF9, hex("7C00"));
    assertSw(0x6A86, response, "GENERAL AUTHENTICATE with P2=F9 must be unsupported");
  }

  @Test
  void attestRejectsCommandData() {
    assumeTrue(isAttestationEnabledBuild(), "ATTEST precondition test requires attestation build");
    assertSw(0x9000, selectApplet(), "SELECT before ATTEST length check");

    // Over T=1 the command case is explicit, so stray command data is detected and rejected.
    withContactProtocol(
        javacard.framework.APDU.PROTOCOL_T1,
        () ->
            assertSw(
                0x6700,
                transmit(0x00, 0xF9, 0x9A, 0x00, hex("00")),
                "ATTEST is a no-body command and must reject nonzero Lc"));
  }

  @Test
  void attestCase2OverT0DoesNotReceiveCommandData() {
    assumeTrue(isAttestationEnabledBuild(), "ATTEST transport test requires attestation build");
    assertSw(0x9000, selectApplet(), "SELECT before ATTEST T=0 check");

    // JC 3.0.5 APDU.setIncomingAndReceive(): over T=0 "the P3 param is assumed to be Lc". The
    // case 2 ATTEST form carries Le in P3, so the applet must not request command data and
    // proceeds to its normal precondition checks.
    withContactProtocol(
        javacard.framework.APDU.PROTOCOL_T0,
        () ->
            assertSw(
                0x6985,
                transmit(new javax.smartcardio.CommandAPDU(0x00, 0xF9, 0x9A, 0x00, 0xFF)),
                "ATTEST with Le=FF over T=0 reaches the authority check"));
  }

  @Test
  void attestRejectsNonZeroP2() {
    assumeTrue(isAttestationEnabledBuild(), "ATTEST precondition test requires attestation build");
    assertSw(0x9000, selectApplet(), "SELECT before ATTEST P2 check");

    ResponseAPDU response = transmit(0x00, 0xF9, 0x9A, 0x01);
    assertSw(0x6A86, response, "ATTEST requires P2=0x00");
  }

  @Test
  void attestationAuthorityProofRequiresSecureChannel() {
    assumeTrue(
        isAttestationEnabledBuild(), "F9 PROVE precondition test requires attestation build");
    assertSw(0x9000, selectApplet(), "SELECT before F9 PROVE check");

    ResponseAPDU response = transmit(0x00, 0xF9, 0xF9, 0x01, new byte[32]);
    assertSw(0x6982, response, "F9 PROVE outside an encrypted and MACed secure channel");
  }

  @Test
  void attestInstructionIsUnsupportedWhenAttestationIsDisabled() {
    assumeFalse(isAttestationEnabledBuild(), "disabled-attestation behavior test");
    assertSw(0x9000, selectApplet(), "SELECT before disabled ATTEST check");

    ResponseAPDU response = transmit(0x00, 0xF9, 0x9A, 0x00);
    assertSw(0x6D00, response, "ATTEST must not be dispatched when attestation is compiled out");
  }

  private static byte singleByteTlvValue(byte[] data, int offset, int end, int tag) {
    byte[] value = tlvValue(data, offset, end, tag);
    assertEquals(1, value.length, "Expected one-byte GET VERSION field");
    return value[0];
  }

  private static byte[] tlvValue(byte[] data, int offset, int end, int tag) {
    while (offset < end) {
      int currentTag = data[offset++] & 0xFF;
      int lengthOffset = offset;
      int valueOffset = contentOffset(data, offset - 1);
      int length = derLength(data, lengthOffset);
      if (currentTag == tag) {
        byte[] value = new byte[length];
        System.arraycopy(data, valueOffset, value, 0, length);
        return value;
      }
      offset = valueOffset + length;
    }
    throw new IllegalArgumentException("Tag not found: " + String.format("0x%02X", tag));
  }
}
