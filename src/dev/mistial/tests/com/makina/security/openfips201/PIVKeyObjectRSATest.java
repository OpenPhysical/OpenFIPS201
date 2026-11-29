// SPDX-License-Identifier: GPL-2.0-or-later
package com.makina.security.openfips201;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Method;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.security.RSAPrivateKey;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import pro.javacard.engine.JavaCardEngine;

class PIVKeyObjectRSATest {
  private final JavaCardEngine engine = JavaCardEngine.create();

  @Test
  void importedPublicExponentMustBe65537() throws Exception {
    try (AutoCloseable ignored = enterEngineContext()) {
      PIVKeyObjectRSA key =
          PIVKeyObjectRSA.create(
              (byte) 0x9A,
              PIVObject.ACCESS_MODE_PIN,
              (byte) (PIVObject.ACCESS_MODE_VCI | PIVObject.ACCESS_MODE_PIN),
              (byte) 0x9B,
              PIV.ID_ALG_RSA_2048,
              PIVKeyObject.ROLE_SIGN,
              PIVKeyObject.ATTR_IMPORTABLE,
              new PIVCrypto());

      key.setPublicExponent(new byte[] {0x01, 0x00, 0x01}, (short) 0, (short) 3);

      ISOException wrongValue =
          assertThrows(
              ISOException.class,
              () -> key.setPublicExponent(new byte[] {0x03}, (short) 0, (short) 1));
      assertEquals(ISO7816.SW_WRONG_DATA, wrongValue.getReason());

      ISOException wrongLength =
          assertThrows(
              ISOException.class,
              () ->
                  key.setPublicExponent(new byte[] {0x00, 0x01, 0x00, 0x01}, (short) 0, (short) 4));
      assertEquals(ISO7816.SW_WRONG_DATA, wrongLength.getReason());
    }
  }

  @Test
  void modulusAndPrivateExponentAreNotOperationalWithoutPublicExponent() throws Exception {
    try (AutoCloseable ignored = enterEngineContext()) {
      PIVKeyObjectRSA key =
          PIVKeyObjectRSA.create(
              (byte) 0x9D,
              PIVObject.ACCESS_MODE_PIN,
              (byte) (PIVObject.ACCESS_MODE_VCI | PIVObject.ACCESS_MODE_PIN),
              (byte) 0x9B,
              PIV.ID_ALG_RSA_2048,
              PIVKeyObject.ROLE_KEY_ESTABLISH,
              PIVKeyObject.ATTR_IMPORTABLE,
              new PIVCrypto());
      byte[] modulus = new byte[256];
      byte[] privateExponent = new byte[256];
      modulus[0] = (byte) 0x80;
      modulus[255] = (byte) 0x03;
      privateExponent[255] = (byte) 0x03;
      key.updateElement((byte) 0x81, modulus, (short) 0, (short) 256);
      key.completesImportedKeyPair((byte) 0x81);
      key.updateElement((byte) 0x83, privateExponent, (short) 0, (short) 256);
      key.completesImportedKeyPair((byte) 0x83);

      assertTrue(key.hasPrivateMaterial());
      assertFalse(key.isInitialised(), "An incomplete import must not be operational");
    }
  }

  /** SP 800-78-5 Section 3.1 Table 1: an RSA-2048 key has a full 2048-bit modulus. */
  @Test
  void shortModulusIsRejected() throws Exception {
    try (AutoCloseable ignored = enterEngineContext()) {
      PIVKeyObjectRSA key =
          PIVKeyObjectRSA.create(
              (byte) 0x9D,
              PIVObject.ACCESS_MODE_PIN,
              (byte) (PIVObject.ACCESS_MODE_VCI | PIVObject.ACCESS_MODE_PIN),
              (byte) 0x9B,
              PIV.ID_ALG_RSA_2048,
              PIVKeyObject.ROLE_KEY_ESTABLISH,
              PIVKeyObject.ATTR_IMPORTABLE,
              new PIVCrypto());
      byte[] modulus = new byte[256];
      modulus[1] = (byte) 0xFF;
      modulus[255] = (byte) 0x03;

      ISOException thrown =
          assertThrows(
              ISOException.class,
              () -> key.updateElement((byte) 0x81, modulus, (short) 0, (short) 256));
      assertEquals(ISO7816.SW_WRONG_DATA, thrown.getReason());
    }
  }

  /**
   * JC 3.0.5 ALG_RSA_NOPAD providers may omit leading zero bytes; sign and keyAgreement must
   * right-align and zero-pad raw outputs to the full RSA block length.
   */
  @Test
  void shortProviderRsaOutputsAreZeroPaddedToBlockLength() throws Exception {
    try (AutoCloseable ignored = enterEngineContext()) {
      PIVCrypto crypto = Mockito.mock(PIVCrypto.class);
      Mockito.when(
              crypto.doSign(
                  Mockito.nullable(RSAPrivateKey.class),
                  Mockito.any(byte[].class),
                  Mockito.anyShort(),
                  Mockito.anyShort(),
                  Mockito.any(byte[].class),
                  Mockito.anyShort()))
          .thenAnswer(
              inv -> {
                byte[] out = inv.getArgument(4);
                short outOff = inv.getArgument(5);
                out[outOff] = (byte) 0x02;
                out[outOff + 253] = (byte) 0x5A;
                return (short) 254;
              });
      Mockito.when(
              crypto.doKeyTransport(
                  Mockito.nullable(RSAPrivateKey.class),
                  Mockito.any(byte[].class),
                  Mockito.anyShort(),
                  Mockito.anyShort(),
                  Mockito.any(byte[].class),
                  Mockito.anyShort()))
          .thenAnswer(
              inv -> {
                byte[] out = inv.getArgument(4);
                short outOff = inv.getArgument(5);
                out[outOff] = (byte) 0x02;
                out[outOff + 254] = (byte) 0xA5;
                return (short) 255;
              });

      PIVKeyObjectRSA key =
          PIVKeyObjectRSA.create(
              (byte) 0x9D,
              PIVObject.ACCESS_MODE_PIN,
              (byte) (PIVObject.ACCESS_MODE_VCI | PIVObject.ACCESS_MODE_PIN),
              (byte) 0x9B,
              PIV.ID_ALG_RSA_2048,
              PIVKeyObject.ROLE_KEY_ESTABLISH,
              PIVKeyObject.ATTR_IMPORTABLE,
              crypto);

      byte[] in = new byte[256];
      byte[] signOut = new byte[260];
      assertEquals(256, key.sign(in, (short) 0, (short) 256, signOut, (short) 4));
      assertEquals((byte) 0x00, signOut[4]);
      assertEquals((byte) 0x00, signOut[5]);
      assertEquals((byte) 0x02, signOut[6]);
      assertEquals((byte) 0x5A, signOut[259]);

      byte[] ktOut = new byte[260];
      assertEquals(256, key.keyAgreement(in, (short) 0, (short) 256, ktOut, (short) 4, null));
      assertEquals((byte) 0x00, ktOut[4]);
      assertEquals((byte) 0x02, ktOut[5]);
      assertEquals((byte) 0xA5, ktOut[259]);

      // CS2 and CS7 SM buffers must both accommodate wrapped RSA-3072 GENERAL AUTHENTICATE (~418B).
      assertTrue(
          PIV.LENGTH_SM_RESPONSE >= 448,
          "SM response/command buffer must fit wrapped RSA-3072 commands in CS2 and CS7");
    }
  }

  private AutoCloseable enterEngineContext() throws Exception {
    Method asCurrent = engine.getClass().getMethod("asCurrent");
    return (AutoCloseable) asCurrent.invoke(engine);
  }
}
