// SPDX-License-Identifier: GPL-2.0-or-later
package com.makina.security.openfips201;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import javacard.framework.APDU;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import org.globalplatform.SecureChannel;
import org.junit.jupiter.api.Test;
import org.mockito.MockedStatic;
import org.mockito.Mockito;

class ChainBufferObjectTest {
  @Test
  void unpublishedFinalFragmentDoesNotRequireBulkCommitCapacity() {
    try (MockedStatic<JCSystem> system = Mockito.mockStatic(JCSystem.class);
        MockedStatic<javacard.framework.Util> util =
            Mockito.mockStatic(javacard.framework.Util.class, Mockito.CALLS_REAL_METHODS)) {
      mockTransientStorage(system);
      // The emulator implements non-atomic copy by delegating to arrayCopy. Model the
      // Java Card distinction explicitly so a BUFFER_FULL double tests the product call site.
      util.when(
              () ->
                  javacard.framework.Util.arrayCopyNonAtomic(
                      Mockito.any(byte[].class),
                      Mockito.anyShort(),
                      Mockito.any(byte[].class),
                      Mockito.anyShort(),
                      Mockito.anyShort()))
          .thenAnswer(
              call -> {
                byte[] source = call.getArgument(0);
                short sourceOffset = call.getArgument(1);
                byte[] destination = call.getArgument(2);
                short destinationOffset = call.getArgument(3);
                short length = call.getArgument(4);
                System.arraycopy(source, sourceOffset, destination, destinationOffset, length);
                return (short) (destinationOffset + length);
              });
      util.when(
              () ->
                  javacard.framework.Util.arrayCopy(
                      Mockito.any(byte[].class),
                      Mockito.anyShort(),
                      Mockito.any(byte[].class),
                      Mockito.anyShort(),
                      Mockito.anyShort()))
          .thenThrow(
              new javacard.framework.TransactionException(
                  javacard.framework.TransactionException.BUFFER_FULL));
      ChainBuffer chain = new ChainBuffer();
      PIVDataObject object = dataObject();
      chain.setIncomingObject(object, (short) 4);
      byte[] command = {(byte) 0, (byte) 0xDB, (byte) 0xFF, (byte) 0xFF, 4, 1, 2, 3, 4};
      assertEquals(
          0x9000,
          assertThrows(
                      ISOException.class,
                      () ->
                          chain.processIncomingObject(
                              command, (short) 5, (short) 4, ChainBuffer.PROTECTION_SCP))
                  .getReason()
              & 0xFFFF);
      assertArrayEquals(new byte[] {1, 2, 3, 4}, object.content);
    }
  }

  @Test
  void objectChainPublishesOnlyAfterItsFinalFrame() {
    // SP 800-73-5 Part 2, Section 3.1.1 requires chained command data to be
    // accumulated as one command; incomplete state must not become visible.
    try (MockedStatic<JCSystem> mocked = Mockito.mockStatic(JCSystem.class)) {
      mockTransientStorage(mocked);

      ChainBuffer chain = new ChainBuffer();
      PIVDataObject object = dataObject();
      chain.setIncomingObject(object, (short) 4);

      byte[] first = {(byte) 0x10, (byte) 0xDB, (byte) 0xFF, (byte) 0xFF, 0x02, 0x11, 0x22};
      ISOException firstStatus =
          assertThrows(
              ISOException.class,
              () ->
                  chain.processIncomingObject(
                      first, (short) 5, (short) 2, ChainBuffer.PROTECTION_SCP));
      assertEquals(0x9000, firstStatus.getReason() & 0xFFFF);
      assertFalse(object.isInitialised(), "A partial chain must not publish the object");
      mocked.verify(JCSystem::commitTransaction, Mockito.never());

      byte[] last = {0x00, (byte) 0xDB, (byte) 0xFF, (byte) 0xFF, 0x02, 0x33, 0x44};
      ISOException finalStatus =
          assertThrows(
              ISOException.class,
              () ->
                  chain.processIncomingObject(
                      last, (short) 5, (short) 2, ChainBuffer.PROTECTION_SCP));
      assertEquals(0x9000, finalStatus.getReason() & 0xFFFF);
      assertArrayEquals(new byte[] {0x11, 0x22, 0x33, 0x44}, object.content);
      assertEquals(4, object.getLength());
      mocked.verify(JCSystem::beginTransaction);
      mocked.verify(JCSystem::commitTransaction);
    }
  }

  @Test
  void objectChainRejectsTransportProtectionChanges() {
    // SP 800-73-5 Part 2, Section 4.1 binds secure-messaging protection to
    // the complete command, so a later frame cannot downgrade its transport.
    try (MockedStatic<JCSystem> mocked = Mockito.mockStatic(JCSystem.class)) {
      mockTransientStorage(mocked);

      ChainBuffer chain = new ChainBuffer();
      chain.setIncomingObject(dataObject(), (short) 4);
      byte[] first = {(byte) 0x10, (byte) 0xDB, (byte) 0xFF, (byte) 0xFF, 0x02, 0x11, 0x22};
      assertEquals(
          0x9000,
          assertThrows(
                      ISOException.class,
                      () ->
                          chain.processIncomingObject(
                              first, (short) 5, (short) 2, ChainBuffer.PROTECTION_SCP))
                  .getReason()
              & 0xFFFF);

      byte[] last = {0x00, (byte) 0xDB, (byte) 0xFF, (byte) 0xFF, 0x02, 0x33, 0x44};
      assertEquals(
          0x6982,
          assertThrows(
                      ISOException.class,
                      () ->
                          chain.processIncomingObject(
                              last, (short) 5, (short) 2, ChainBuffer.PROTECTION_PLAIN))
                  .getReason()
              & 0xFFFF);
    }
  }

  @Test
  void emptyIntermediateObjectFrameLeavesChainUnchanged() {
    // ISO/IEC 7816-4 Section 5.3.3: an empty frame with b5 set is still part of the chain. It must
    // be consumed with 9000 rather than dispatched as a new command that fails mid-chain.
    try (MockedStatic<JCSystem> mocked = Mockito.mockStatic(JCSystem.class)) {
      mockTransientStorage(mocked);
      ChainBuffer chain = new ChainBuffer();
      PIVDataObject object = dataObject();
      chain.setIncomingObject(object, (short) 4);

      byte[] first = {(byte) 0x10, (byte) 0xDB, (byte) 0xFF, (byte) 0xFF, 0x02, 0x11, 0x22};
      assertEquals(0x9000, objectStatus(chain, first, (short) 2));
      byte[] empty = {(byte) 0x10, (byte) 0xDB, (byte) 0xFF, (byte) 0xFF, 0x00};
      assertEquals(0x9000, objectStatus(chain, empty, (short) 0));
      byte[] last = {0x00, (byte) 0xDB, (byte) 0xFF, (byte) 0xFF, 0x02, 0x33, 0x44};
      assertEquals(0x9000, objectStatus(chain, last, (short) 2));
      assertArrayEquals(new byte[] {0x11, 0x22, 0x33, 0x44}, object.content);
    }
  }

  @Test
  void apduChainLinkWithDifferentHeaderReturnsLastCommandExpected() {
    // ISO/IEC 7816-4 Section 5.3.3: "All CLA bytes of the commands shall be the same, except for
    // bit b5" and "All INS P1 P2 bytes of the commands shall be the same." A mismatching link is
    // rejected with '6883' and the chain is discarded.
    byte[][] mismatches = {
      {(byte) 0x80, (byte) 0x87, 0x11, (byte) 0x9A, 0x01, 0x02}, // CLA
      {0x00, (byte) 0x47, 0x11, (byte) 0x9A, 0x01, 0x02}, // INS
      {0x00, (byte) 0x87, 0x07, (byte) 0x9A, 0x01, 0x02}, // P1
      {0x00, (byte) 0x87, 0x11, (byte) 0x9C, 0x01, 0x02}, // P2
      {(byte) 0x90, (byte) 0x87, 0x11, (byte) 0x9A, 0x01, 0x02}, // CLA, middle link
    };
    for (byte[] link : mismatches) {
      try (MockedStatic<JCSystem> mocked = Mockito.mockStatic(JCSystem.class)) {
        mockTransientStorage(mocked);
        ChainBuffer chain = new ChainBuffer();
        byte[] out = new byte[16];
        byte[] first = {(byte) 0x10, (byte) 0x87, 0x11, (byte) 0x9A, 0x01, 0x01};
        assertEquals(0, chain.processIncomingAPDU(first, (short) 5, (short) 1, out, (short) 0));
        assertEquals(0x6883, apduStatus(chain, link, out));

        // The chain was discarded: the next command is processed on its own.
        byte[] single = {0x00, (byte) 0x87, 0x11, (byte) 0x9A, 0x01, 0x03};
        assertEquals(1, chain.processIncomingAPDU(single, (short) 5, (short) 1, out, (short) 0));
        assertEquals(0x03, out[0]);
      }
    }
  }

  @Test
  void checkIncomingApduAbandonsChainForAnotherInstruction() {
    try (MockedStatic<JCSystem> mocked = Mockito.mockStatic(JCSystem.class)) {
      mockTransientStorage(mocked);
      ChainBuffer chain = new ChainBuffer();
      byte[] out = new byte[16];
      byte[] first = {(byte) 0x10, (byte) 0x87, 0x00, (byte) 0x9A, 0x01, 0x01};
      assertEquals(0, chain.processIncomingAPDU(first, (short) 5, (short) 1, out, (short) 0));
      assertTrue(chain.isIncomingApduActive());

      // Same CLA, P1 and P2, different INS: not a continuation of the GENERAL AUTHENTICATE chain.
      byte[] other = {0x00, (byte) 0x47, 0x00, (byte) 0x9A, 0x01, 0x02};
      chain.checkIncomingAPDU(other);
      assertFalse(chain.isIncomingApduActive());
      assertEquals(1, chain.processIncomingAPDU(other, (short) 5, (short) 1, out, (short) 0));
      assertEquals(0x02, out[0]);
    }
  }

  @Test
  void everyReassemblyOverrunReportsWrongLength() {
    try (MockedStatic<JCSystem> mocked = Mockito.mockStatic(JCSystem.class)) {
      mockTransientStorage(mocked);
      ChainBuffer chain = new ChainBuffer();
      byte[] out = new byte[3];
      byte[] single = {0x00, (byte) 0x87, 0x00, (byte) 0x9A, 0x04, 1, 2, 3, 4};
      byte[] chained = {(byte) 0x10, (byte) 0x87, 0x00, (byte) 0x9A, 0x04, 1, 2, 3, 4};
      byte[] two = {(byte) 0x10, (byte) 0x87, 0x00, (byte) 0x9A, 0x02, 1, 2};
      byte[] lastTwo = {0x00, (byte) 0x87, 0x00, (byte) 0x9A, 0x02, 3, 4};

      assertEquals(0x6700, apduStatus(chain, single, out));
      assertEquals(0x6700, apduStatus(chain, chained, out));
      assertEquals(0, chain.processIncomingAPDU(two, (short) 5, (short) 2, out, (short) 0));
      assertEquals(0x6700, apduStatus(chain, lastTwo, out));
      assertFalse(chain.isIncomingApduActive());
    }
  }

  @Test
  void bytesRemainingStatusWordUsesShortLeEncoding() {
    // ISO/IEC 7816-4 Section 5.6: SW2 of '61XX' is used "as short L e field", where '00' is 256.
    assertEquals(0x6101, ChainBuffer.bytesRemainingStatusWord((short) 1) & 0xFFFF);
    assertEquals(0x61FF, ChainBuffer.bytesRemainingStatusWord((short) 255) & 0xFFFF);
    assertEquals(0x6100, ChainBuffer.bytesRemainingStatusWord((short) 256) & 0xFFFF);
    assertEquals(0x6100, ChainBuffer.bytesRemainingStatusWord((short) 4000) & 0xFFFF);
  }

  @Test
  void processOutgoingScpWrapsEmptyAndLargeResponsesAndFragmentsContinuation() {
    try (MockedStatic<JCSystem> mocked = Mockito.mockStatic(JCSystem.class)) {
      mockTransientStorage(mocked);
      ChainBuffer chain = new ChainBuffer();
      SecureChannel channel = Mockito.mock(SecureChannel.class);
      Mockito.when(channel.wrap(Mockito.any(byte[].class), Mockito.anyShort(), Mockito.anyShort()))
          .thenAnswer(
              call -> {
                byte[] buf = call.getArgument(0);
                short off = call.getArgument(1);
                short len = call.getArgument(2);
                short sw =
                    (short) (((buf[off + len - 2] & 0xFF) << 8) | (buf[off + len - 1] & 0xFF));
                // Simulate 8-byte R-MAC inserted before the trailing SW.
                short macLen = 8;
                short plainLen = (short) (len - 2);
                for (short i = 0; i < macLen; i++) {
                  buf[off + plainLen + i] = (byte) (0xA0 + i);
                }
                buf[off + plainLen + macLen] = (byte) (sw >>> 8);
                buf[off + plainLen + macLen + 1] = (byte) sw;
                return (short) (len + macLen);
              });

      // 1. No outgoing payload: wraps status word in APDU buffer without disturbing state.
      APDU emptyApdu = mockApdu(new byte[261], (byte) 0x84, (byte) 0xCB, (short) 256);
      assertEquals(
          0x9000,
          assertThrows(
                      ISOException.class,
                      () -> chain.processOutgoingScp(emptyApdu, channel, ISO7816.SW_NO_ERROR))
                  .getReason()
              & 0xFFFF);
      assertFalse(chain.isScpResponseActive());

      // 2. Large outgoing payload (> APDU buffer): uses global array and fragments via GET
      // RESPONSE.
      byte[] large = new byte[300];
      for (int i = 0; i < large.length; i++) {
        large[i] = (byte) i;
      }
      chain.setOutgoing(large, (short) 0, (short) large.length, false);
      assertFalse(chain.isScpResponseActive());
      APDU firstApdu = mockApdu(new byte[261], (byte) 0x84, (byte) 0xCB, (short) 256);
      assertEquals(
          0x6134,
          assertThrows(
                      ISOException.class,
                      () -> chain.processOutgoingScp(firstApdu, channel, ISO7816.SW_NO_ERROR))
                  .getReason()
              & 0xFFFF);
      assertTrue(chain.isScpResponseActive());

      // 3. GET RESPONSE continuation delivers the remaining 52 bytes and finishes with 9000.
      APDU getResp =
          mockApdu(new byte[261], (byte) 0x00, OpenFIPS201.INS_GP_GET_RESPONSE, (short) 256);
      assertEquals(
          0x9000,
          assertThrows(
                      ISOException.class,
                      () -> chain.processOutgoingScp(getResp, channel, ISO7816.SW_NO_ERROR))
                  .getReason()
              & 0xFFFF);
      assertFalse(chain.isScpResponseActive());

      // 4. GET RESPONSE when no SCP response is active fails with 6985.
      assertEquals(
          0x6985,
          assertThrows(
                      ISOException.class,
                      () -> chain.processOutgoingScp(getResp, channel, ISO7816.SW_NO_ERROR))
                  .getReason()
              & 0xFFFF);
    }
  }

  @Test
  void processOutgoingScpRejectsOversizePlaintextAndInvalidWrapOutput() {
    try (MockedStatic<JCSystem> mocked = Mockito.mockStatic(JCSystem.class)) {
      mockTransientStorage(mocked);
      ChainBuffer chain = new ChainBuffer();
      SecureChannel channel = Mockito.mock(SecureChannel.class);
      APDU apdu = mockApdu(new byte[261], (byte) 0x84, (byte) 0xCB, (short) 256);

      // Oversize plaintext (> MAX_SCP_RESPONSE - 34) resets security and throws 6A84.
      byte[] tooLarge = new byte[1200];
      chain.setOutgoing(tooLarge, (short) 0, (short) tooLarge.length, false);
      assertEquals(
          0x6A84,
          assertThrows(
                      ISOException.class,
                      () -> chain.processOutgoingScp(apdu, channel, ISO7816.SW_NO_ERROR))
                  .getReason()
              & 0xFFFF);
      Mockito.verify(channel).resetSecurity();

      // GET RESPONSE when outgoing is active but not backed by scpResponse throws 6985.
      chain.setOutgoing(new byte[16], (short) 0, (short) 16, false);
      APDU getResp =
          mockApdu(new byte[261], (byte) 0x00, OpenFIPS201.INS_GP_GET_RESPONSE, (short) 256);
      assertEquals(
          0x6985,
          assertThrows(
                      ISOException.class,
                      () -> chain.processOutgoingScp(getResp, channel, ISO7816.SW_NO_ERROR))
                  .getReason()
              & 0xFFFF);

      // Wrap returning < 2 bytes, > MAX_SCP_RESPONSE, or mismatched SW resets security and throws
      // 6A80.
      short[] badWrappedLengths = {1, 2000};
      for (short badLen : badWrappedLengths) {
        SecureChannel badChannel = Mockito.mock(SecureChannel.class);
        Mockito.when(
                badChannel.wrap(Mockito.any(byte[].class), Mockito.anyShort(), Mockito.anyShort()))
            .thenReturn(badLen);
        assertEquals(
            0x6A80,
            assertThrows(
                        ISOException.class,
                        () -> chain.processOutgoingScp(apdu, badChannel, ISO7816.SW_NO_ERROR))
                    .getReason()
                & 0xFFFF);
        Mockito.verify(badChannel).resetSecurity();
      }

      SecureChannel wrongSwChannel = Mockito.mock(SecureChannel.class);
      Mockito.when(
              wrongSwChannel.wrap(
                  Mockito.any(byte[].class), Mockito.anyShort(), Mockito.anyShort()))
          .thenAnswer(
              call -> {
                byte[] buf = call.getArgument(0);
                short off = call.getArgument(1);
                buf[off] = (byte) 0x69;
                buf[off + 1] = (byte) 0x82;
                return (short) 2;
              });
      assertEquals(
          0x6A80,
          assertThrows(
                      ISOException.class,
                      () -> chain.processOutgoingScp(apdu, wrongSwChannel, ISO7816.SW_NO_ERROR))
                  .getReason()
              & 0xFFFF);
      Mockito.verify(wrongSwChannel).resetSecurity();
    }
  }

  private static APDU mockApdu(byte[] buffer, byte cla, byte ins, short le) {
    buffer[ISO7816.OFFSET_CLA] = cla;
    buffer[ISO7816.OFFSET_INS] = ins;
    buffer[ISO7816.OFFSET_P1] = 0x00;
    buffer[ISO7816.OFFSET_P2] = 0x00;
    APDU apdu = Mockito.mock(APDU.class);
    Mockito.when(apdu.getBuffer()).thenReturn(buffer);
    Mockito.when(apdu.setOutgoing()).thenReturn(le);
    return apdu;
  }

  private static int objectStatus(ChainBuffer chain, byte[] command, short length) {
    return assertThrows(
                ISOException.class,
                () ->
                    chain.processIncomingObject(
                        command, (short) 5, length, ChainBuffer.PROTECTION_SCP))
            .getReason()
        & 0xFFFF;
  }

  private static int apduStatus(ChainBuffer chain, byte[] command, byte[] out) {
    short length = (short) (command.length - 5);
    return assertThrows(
                ISOException.class,
                () -> chain.processIncomingAPDU(command, (short) 5, length, out, (short) 0))
            .getReason()
        & 0xFFFF;
  }

  /** Returns a data object whose fixed capacity equals the four-byte test payload. */
  private static PIVDataObject dataObject() {
    return new PIVDataObject(
        new byte[] {0x01},
        (short) 0,
        (short) 1,
        PIVObject.ACCESS_MODE_ALWAYS,
        PIVObject.ACCESS_MODE_ALWAYS,
        (byte) 0x9B,
        (short) 4);
  }

  private static void mockTransientStorage(MockedStatic<JCSystem> system) {
    system
        .when(() -> JCSystem.makeTransientObjectArray(Mockito.anyShort(), Mockito.anyByte()))
        .thenAnswer(call -> new Object[(short) call.getArgument(0)]);
    system
        .when(() -> JCSystem.makeTransientShortArray(Mockito.anyShort(), Mockito.anyByte()))
        .thenAnswer(call -> new short[(short) call.getArgument(0)]);
    system
        .when(() -> JCSystem.makeTransientByteArray(Mockito.anyShort(), Mockito.anyByte()))
        .thenAnswer(call -> new byte[(short) call.getArgument(0)]);
    system
        .when(
            () ->
                JCSystem.makeGlobalArray(Mockito.eq(JCSystem.ARRAY_TYPE_BYTE), Mockito.anyShort()))
        .thenAnswer(call -> new byte[(short) call.getArgument(1)]);
  }
}
