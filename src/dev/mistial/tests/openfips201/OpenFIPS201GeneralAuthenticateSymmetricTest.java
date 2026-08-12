// SPDX-License-Identifier: GPL-2.0-or-later
package dev.mistial.tests.openfips201;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.concurrent.TimeUnit;
import javax.smartcardio.ResponseAPDU;
import org.globalplatform.GPSystem;
import org.globalplatform.SecureChannel;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.mockito.MockedStatic;
import org.mockito.Mockito;

/** Regression coverage for symmetric GENERAL AUTHENTICATE behavior. */
@Timeout(value = 15, unit = TimeUnit.SECONDS)
class OpenFIPS201GeneralAuthenticateSymmetricTest extends OpenFIPS201TestSupport {

  private static final byte ALG_3DES = (byte) 0x03;
  private static final byte ALG_AES_128 = (byte) 0x08;
  private static final boolean FIPS_MODE = Boolean.getBoolean("fips.mode");
  private static final byte TEST_ALGORITHM = FIPS_MODE ? ALG_AES_128 : ALG_3DES;
  private static final byte KEY_REF_CARD_MANAGEMENT = (byte) 0x9B;

  /** Provisions its own 3DES 9B key, so the standard (AES-128) test card is not applied. */
  @Override
  protected boolean provisionsStandardCard() {
    return false;
  }

  @Test
  void externalAuthenticateChallengeSucceedsForProvisioned3desManagementKey() {
    provisionManagementKeyOverScp(keyMaterial((byte) 0x41), (byte) 0x14);

    assertSw(0x9000, selectApplet(), "SELECT before 3DES GENERAL AUTHENTICATE");

    // Case 2: external authenticate challenge request (7C {81 00})
    ResponseAPDU response =
        transmit(
            0x00, 0x87, TEST_ALGORITHM & 0xFF, KEY_REF_CARD_MANAGEMENT & 0xFF, hex("7C028100"));
    assertSw(0x9000, response, "GENERAL AUTHENTICATE challenge request should succeed");

    byte[] data = response.getData();
    assertEquals(
        (FIPS_MODE ? 20 : 12), data.length, "Challenge response must contain one cipher block");
    assertEquals((byte) 0x7C, data[0], "Response should use dynamic authentication template");
    assertEquals((byte) 0x81, data[2], "Response should contain challenge tag 0x81");
    assertEquals((byte) (FIPS_MODE ? 16 : 8), data[3], "Challenge length must match the cipher");
  }

  @Test
  void externalAuthenticateRequiresPermitAttribute() {
    provisionManagementKeyOverScp(keyMaterial((byte) 0x41), (byte) 0x10);

    assertSw(0x9000, selectApplet(), "SELECT before denied GENERAL AUTHENTICATE");
    assertSw(
        0x6982,
        transmit(
            0x00, 0x87, TEST_ALGORITHM & 0xFF, KEY_REF_CARD_MANAGEMENT & 0xFF, hex("7C028100")),
        "GENERAL AUTHENTICATE must require ATTR_PERMIT_EXTERNAL");
  }

  @Test
  void missingDynamicAuthenticationTemplateReturns6A80() {
    provisionManagementKeyOverScp(keyMaterial((byte) 0x41), (byte) 0x14);

    assertSw(0x9000, selectApplet(), "SELECT before malformed GENERAL AUTHENTICATE");
    assertSw(
        0x6A80,
        transmit(0x00, 0x87, TEST_ALGORITHM & 0xFF, KEY_REF_CARD_MANAGEMENT & 0xFF, hex("5300")),
        "GENERAL AUTHENTICATE requires the dynamic authentication template");
  }

  @Test
  void unrelatedCommandAbortsIncompleteGeneralAuthenticateChain() {
    setLocalPinOverScp(hex("313233343536FFFF"));
    provisionManagementKeyOverScp(keyMaterial((byte) 0x51), (byte) 0x14);
    assertSw(0x9000, selectApplet(), "SELECT before chained GENERAL AUTHENTICATE");

    assertSw(
        0x9000,
        transmit(0x10, 0x87, TEST_ALGORITHM & 0xFF, KEY_REF_CARD_MANAGEMENT & 0xFF, hex("7C02")),
        "First GENERAL AUTHENTICATE chain segment");
    assertSw(
        0x9000,
        transmit(0x00, 0x20, 0x00, 0x80, hex("313233343536FFFF")),
        "VERIFY must execute after abandoning the authentication chain");

    assertSw(
        0x6A80,
        transmit(0x00, 0x87, TEST_ALGORITHM & 0xFF, KEY_REF_CARD_MANAGEMENT & 0xFF, hex("8100")),
        "The abandoned authentication fragment must not survive");

    assertSw(
        0x9000,
        transmit(
            0x00, 0x87, TEST_ALGORITHM & 0xFF, KEY_REF_CARD_MANAGEMENT & 0xFF, hex("7C028100")),
        "The applet must accept a fresh authentication command");
  }

  private void provisionManagementKeyOverScp(byte[] keyBytes, byte attributes) {
    try (MockedStatic<GPSystem> mockedGp = Mockito.mockStatic(GPSystem.class)) {
      Mockito.when(GPSystem.getCardContentState()).thenReturn(GPSystem.APPLICATION_SELECTABLE);
      SecureChannel secureChannel = Mockito.mock(SecureChannel.class);
      Mockito.when(secureChannel.getSecurityLevel())
          .thenReturn(
              (byte)
                  (SecureChannel.AUTHENTICATED | SecureChannel.C_DECRYPTION | SecureChannel.C_MAC));
      Mockito.when(
              secureChannel.unwrap(
                  Mockito.any(byte[].class), Mockito.anyShort(), Mockito.anyShort()))
          .thenAnswer(invocation -> (short) invocation.getArgument(2));
      Mockito.when(GPSystem.getSecureChannel()).thenReturn(secureChannel);

      assertSw(0x9000, selectApplet(), "SELECT before SCP provisioning flow");

      // 66 { 8B=id, 8C=mode contact, 8D=mode contactless, 8E=mechanism, 8F=role, 90=attrs }
      byte[] createManagementKeyObject =
          new byte[] {
            (byte) 0x66,
            (byte) 0x12,
            (byte) 0x8B,
            (byte) 0x01,
            KEY_REF_CARD_MANAGEMENT,
            (byte) 0x8C,
            (byte) 0x01,
            (byte) 0x7F,
            (byte) 0x8D,
            (byte) 0x01,
            (byte) 0x00,
            (byte) 0x8E,
            (byte) 0x01,
            TEST_ALGORITHM,
            (byte) 0x8F,
            (byte) 0x01,
            (byte) 0x01,
            (byte) 0x90,
            (byte) 0x01,
            attributes
          };

      assertSw(
          0x9000,
          transmit(0x84, 0xDB, 0x3F, 0x00, createManagementKeyObject),
          "SCP create-key operation for 9B should succeed");
      assertSw(
          0x9000,
          transmit(
              0x84,
              0x24,
              TEST_ALGORITHM & 0xFF,
              KEY_REF_CARD_MANAGEMENT & 0xFF,
              keyUpdateData(keyBytes)),
          "SCP initial key import for 9B should succeed");
    }
  }

  protected static byte[] keyUpdateData(byte[] keyBytes) {
    return concat(
        new byte[] {(byte) 0x30, (byte) (keyBytes.length + 2), (byte) 0x80, (byte) keyBytes.length},
        keyBytes);
  }

  private static byte[] keyMaterial3des(byte seed) {
    byte[] key = new byte[24];
    for (int i = 0; i < key.length; i++) {
      key[i] = toOddParity((byte) (seed + i));
    }
    return key;
  }

  private static byte[] keyMaterial(byte seed) {
    if (!FIPS_MODE) return keyMaterial3des(seed);
    byte[] key = new byte[16];
    for (int i = 0; i < key.length; i++) key[i] = (byte) (seed + i);
    return key;
  }

  private static byte toOddParity(byte value) {
    int upperSevenBits = value & 0xFE;
    int ones = Integer.bitCount(upperSevenBits);
    return (byte) ((ones & 1) == 0 ? (upperSevenBits | 0x01) : upperSevenBits);
  }
}
