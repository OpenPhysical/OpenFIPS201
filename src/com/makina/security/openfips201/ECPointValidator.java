// SPDX-License-Identifier: GPL-2.0-or-later
// The MIT notice below applies to the original upstream portions. See LICENSE.md.
/******************************************************************************
 * MIT License
 *
 * Project: OpenFIPS201
 * Copyright: (c) 2017 Commonwealth of Australia
 ******************************************************************************/

package com.makina.security.openfips201;

import javacard.framework.JCSystem;
import javacard.framework.Util;

/**
 * Validates uncompressed prime-field EC points before scalar multiplication.
 *
 * <p>This is the single definition of the uncompressed encoding {@code 04 || X || Y} (ANSI X9.62,
 * SEC 1 Section 2.3.3) and of the SP 800-56A Section 5.6.2.3.3 partial public-key validation used
 * by OPACITY (SP 800-73-5 Part 2 Table 16 step C4) and generic ECDH.
 */
final class ECPointValidator {
  /** Leading octet of an uncompressed point encoding. */
  static final byte POINT_UNCOMPRESSED = (byte) 0x04;

  private static final short MAX_FIELD_LENGTH = (short) 48;
  private static final short SLOT_COUNT = (short) 7;
  static final short WORKSPACE_LENGTH = (short) (MAX_FIELD_LENGTH * SLOT_COUNT);

  private static final short SLOT_X = (short) 0;
  private static final short SLOT_Y = (short) 1;
  private static final short SLOT_Y2 = (short) 2;
  private static final short SLOT_X2 = (short) 3;
  private static final short SLOT_RHS = (short) 4;
  private static final short SLOT_ACC = (short) 5;
  private static final short SLOT_TMP = (short) 6;

  private final byte[] workspace;

  ECPointValidator() {
    workspace = JCSystem.makeTransientByteArray(WORKSPACE_LENGTH, JCSystem.CLEAR_ON_DESELECT);
  }

  ECPointValidator(byte[] workspace) {
    this.workspace = workspace;
  }

  /**
   * Returns the length of an uncompressed point on a curve whose field elements are {@code
   * fieldLength} octets long.
   */
  static short encodedLength(short fieldLength) {
    return (short) (fieldLength * (short) 2 + (short) 1);
  }

  boolean isValid(byte[] encoded, short offset, short length, ECParams params) {
    byte[] modulus = params.getP();
    short fieldLength = (short) modulus.length;
    if (length != encodedLength(fieldLength) || encoded[offset] != POINT_UNCOMPRESSED) {
      return false;
    }

    short x = slot(SLOT_X);
    short y = slot(SLOT_Y);
    short y2 = slot(SLOT_Y2);
    short x2 = slot(SLOT_X2);
    short rhs = slot(SLOT_RHS);

    Util.arrayCopyNonAtomic(encoded, (short) (offset + 1), workspace, x, fieldLength);
    Util.arrayCopyNonAtomic(encoded, (short) (offset + 1 + fieldLength), workspace, y, fieldLength);

    if (compare(workspace, x, modulus, (short) 0, fieldLength) >= 0
        || compare(workspace, y, modulus, (short) 0, fieldLength) >= 0) {
      clearWorkspace();
      return false;
    }

    multiply(workspace, y, workspace, y, workspace, y2, modulus, fieldLength);
    multiply(workspace, x, workspace, x, workspace, x2, modulus, fieldLength);
    multiply(workspace, x2, workspace, x, workspace, rhs, modulus, fieldLength);
    if (isMinusThree(params.getA(), modulus, fieldLength)) {
      // The NIST prime curves P-256 and P-384 have a = p - 3, so a*x = -3x (mod p) needs two
      // modular additions and one subtraction instead of a bit-serial multiplication.
      addMod(workspace, x, workspace, x, workspace, x2, modulus, fieldLength);
      addMod(workspace, x2, workspace, x, workspace, x2, modulus, fieldLength);
      negateMod(workspace, x2, modulus, fieldLength);
    } else {
      multiply(params.getA(), (short) 0, workspace, x, workspace, x2, modulus, fieldLength);
    }
    addMod(workspace, rhs, workspace, x2, workspace, rhs, modulus, fieldLength);
    addMod(workspace, rhs, params.getB(), (short) 0, workspace, rhs, modulus, fieldLength);

    boolean valid = compare(workspace, y2, workspace, rhs, fieldLength) == 0;
    clearWorkspace();
    return valid;
  }

  private short slot(short index) {
    return (short) (index * MAX_FIELD_LENGTH);
  }

  private void multiply(
      byte[] left,
      short leftOffset,
      byte[] right,
      short rightOffset,
      byte[] output,
      short outputOffset,
      byte[] modulus,
      short length) {
    short acc = slot(SLOT_ACC);
    short tmp = slot(SLOT_TMP);
    Util.arrayFillNonAtomic(workspace, acc, length, (byte) 0);

    for (short i = 0; i < length; i++) {
      byte value = right[(short) (rightOffset + i)];
      for (byte bit = (byte) 0x80; bit != (byte) 0; bit = (byte) ((bit & 0xFF) >>> 1)) {
        addMod(workspace, acc, workspace, acc, workspace, tmp, modulus, length);
        Util.arrayCopyNonAtomic(workspace, tmp, workspace, acc, length);
        if ((value & bit) != (byte) 0) {
          addMod(workspace, acc, left, leftOffset, workspace, tmp, modulus, length);
          Util.arrayCopyNonAtomic(workspace, tmp, workspace, acc, length);
        }
      }
    }
    Util.arrayCopyNonAtomic(workspace, acc, output, outputOffset, length);
  }

  private void addMod(
      byte[] left,
      short leftOffset,
      byte[] right,
      short rightOffset,
      byte[] output,
      short outputOffset,
      byte[] modulus,
      short length) {
    short carry = 0;
    for (short i = (short) (length - 1); i >= 0; i--) {
      short sum =
          (short)
              ((left[(short) (leftOffset + i)] & 0xFF)
                  + (right[(short) (rightOffset + i)] & 0xFF)
                  + carry);
      output[(short) (outputOffset + i)] = (byte) sum;
      carry = (short) (sum >>> 8);
    }

    if (carry != 0 || compare(output, outputOffset, modulus, (short) 0, length) >= 0) {
      short borrow = 0;
      for (short i = (short) (length - 1); i >= 0; i--) {
        short difference =
            (short) ((output[(short) (outputOffset + i)] & 0xFF) - (modulus[i] & 0xFF) - borrow);
        output[(short) (outputOffset + i)] = (byte) difference;
        borrow = difference < 0 ? (short) 1 : (short) 0;
      }
    }
  }

  /** Returns whether {@code a + 3 == p}, comparing the {@code length}-octet big-endian values. */
  private static boolean isMinusThree(byte[] a, byte[] modulus, short length) {
    short carry = (short) 3;
    for (short i = (short) (length - 1); i >= 0; i--) {
      short sum = (short) ((a[i] & 0xFF) + carry);
      if ((byte) sum != modulus[i]) return false;
      carry = (short) (sum >>> 8);
    }
    return carry == 0;
  }

  /** Replaces the reduced value at {@code offset} with its additive inverse modulo {@code p}. */
  private void negateMod(byte[] value, short offset, byte[] modulus, short length) {
    boolean zero = true;
    for (short i = 0; i < length; i++) {
      if (value[(short) (offset + i)] != (byte) 0) zero = false;
    }
    if (zero) return;
    short borrow = 0;
    for (short i = (short) (length - 1); i >= 0; i--) {
      short difference =
          (short) ((modulus[i] & 0xFF) - (value[(short) (offset + i)] & 0xFF) - borrow);
      value[(short) (offset + i)] = (byte) difference;
      borrow = difference < 0 ? (short) 1 : (short) 0;
    }
  }

  private short compare(
      byte[] left, short leftOffset, byte[] right, short rightOffset, short length) {
    for (short i = 0; i < length; i++) {
      short a = (short) (left[(short) (leftOffset + i)] & 0xFF);
      short b = (short) (right[(short) (rightOffset + i)] & 0xFF);
      if (a < b) return (short) -1;
      if (a > b) return (short) 1;
    }
    return (short) 0;
  }

  private void clearWorkspace() {
    Util.arrayFillNonAtomic(workspace, (short) 0, WORKSPACE_LENGTH, (byte) 0);
  }
}
