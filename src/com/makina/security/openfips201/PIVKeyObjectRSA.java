// SPDX-License-Identifier: GPL-2.0-or-later
// The MIT notice below applies to the original upstream portions. See LICENSE.md.
/******************************************************************************
 * MIT License
 *
 * Project: OpenFIPS201
 * Copyright: (c) 2017 Commonwealth of Australia
 * Author: Kim O'Sullivan - Makina (kim@makina.com.au)
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 ******************************************************************************/

package com.makina.security.openfips201;

import javacard.framework.CardRuntimeException;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;
import javacard.security.KeyBuilder;
import javacard.security.KeyPair;
import javacard.security.RSAPrivateKey;
import javacard.security.RSAPublicKey;

final class PIVKeyObjectRSA extends PIVKeyObjectPKI {

  // RSA Modulus Element
  private static final byte ELEMENT_RSA_N = (byte) 0x81;

  // RSA Public Exponent
  private static final byte ELEMENT_RSA_E = (byte) 0x82;

  // RSA Private Exponent
  private static final byte ELEMENT_RSA_D = (byte) 0x83;

  // NOTE: Currently RSA CRT keys are not used, this is a placeholder
  // private final byte ELEMENT_RSA_P = (byte) 0x91; // RSA Prime Exponent P
  // private final byte ELEMENT_RSA_Q = (byte) 0x92; // RSA Prime Exponent Q
  // private final byte ELEMENT_RSA_DP = (byte) 0x93; // RSA D mod P - 1
  // private final byte ELEMENT_RSA_DQ = (byte) 0x94; // RSA D mod Q - 1
  // private final byte ELEMENT_RSA_PQ = (byte) 0x95; // RSA Inverse Q

  // The list of ASN.1 tags for the public components
  private static final byte CONST_TAG_MODULUS = (byte) 0x81; // RSA - The modulus
  private static final byte CONST_TAG_EXPONENT = (byte) 0x82; // RSA - The public exponent
  private static final short CONST_LENGTH_EXPONENT = (short) 3; // RSA - The public exponent length
  private static final byte EXPONENT_FIRST_BYTE = (byte) 0x01;

  // The key values
  protected RSAPrivateKey privateKey;
  protected RSAPublicKey publicKey;
  private KeyPair keyPair;

  private PIVKeyObjectRSA(
      byte id,
      byte modeContact,
      byte modeContactless,
      byte adminKey,
      byte mechanism,
      byte role,
      byte attributes,
      PIVCrypto crypto) {
    super(id, modeContact, modeContactless, adminKey, mechanism, role, attributes, crypto);
    allocatePrivate();
    allocatePublic();
  }

  static PIVKeyObjectRSA create(
      byte id,
      byte modeContact,
      byte modeContactless,
      byte adminKey,
      byte mechanism,
      byte role,
      byte attributes,
      PIVCrypto crypto) {
    validateRoleAttributes(role, attributes);
    return new PIVKeyObjectRSA(
        id, modeContact, modeContactless, adminKey, mechanism, role, attributes, crypto);
  }

  /**
   * Updates the elements of the keypair with new values.
   *
   * <p>Notes:
   *
   * <ul>
   *   <li>If the card does not support ObjectDeletion, repeatedly calling this method may exhaust
   *       NV RAM.
   *   <li>Updating only one element may render the card in a non-deterministic state
   * </ul>
   *
   * @param element the element to update
   * @param buffer containing the updated element
   * @param offset first byte of the element in the buffer
   * @param length the length og the element
   */
  @Override
  void updateElement(byte element, byte[] buffer, short offset, short length) throws ISOException {

    switch (element) {

        // RSA Modulus Element
      case ELEMENT_RSA_N:
        setModulus(buffer, offset, length);
        break;

        // RSA Public Exponent
      case ELEMENT_RSA_E:
        setPublicExponent(buffer, offset, length);
        break;

        // RSA Private Exponent
      case ELEMENT_RSA_D:
        setPrivateExponent(buffer, offset, length);
        break;

        // Clear all key parts
      case ELEMENT_CLEAR:
        clear();
        break;

      default:
        ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        break;
    }
  }

  /** Clears and reallocates a private key. */
  private void allocatePrivate() {
    if (privateKey == null) {
      privateKey =
          (RSAPrivateKey)
              KeyBuilder.buildKey(KeyBuilder.TYPE_RSA_PRIVATE, getKeyLengthBits(), false);
      allocateKeyPair();
    }
  }

  /** Clears and if necessary reallocates a public key. */
  private void allocatePublic() {
    if (publicKey == null) {
      publicKey =
          (RSAPublicKey) KeyBuilder.buildKey(KeyBuilder.TYPE_RSA_PUBLIC, getKeyLengthBits(), false);
      allocateKeyPair();
    }
  }

  private void allocateKeyPair() {
    if (keyPair == null && publicKey != null && privateKey != null) {
      keyPair = new KeyPair(publicKey, privateKey);
    }
  }

  /**
   * @return true if the privateKey exists and is initialized.
   */
  @Override
  boolean hasPrivateMaterial() {
    return (privateKey != null && privateKey.isInitialized());
  }

  @Override
  void clear() {
    // Unpublish before wiping, so a power loss during the wipe leaves an unusable key.
    clearOrigin();
    resetImportedPairReady();
    resetImportedParts();
    publicKey.clearKey();
    privateKey.clearKey();
  }

  @Override
  byte importPartForElement(byte element) {
    if (element == ELEMENT_RSA_N) return (byte) 1;
    if (element == ELEMENT_RSA_E) return (byte) 2;
    if (element == ELEMENT_RSA_D) return (byte) 4;
    return (byte) 0;
  }

  @Override
  byte requiredImportParts() {
    return (byte) 7;
  }

  /**
   * Writes the private exponent of RSA the key pair to the buffer
   *
   * @param buffer The destination buffer to write to
   * @param offset The starting offset to write to
   * @param length The length of the exponent to write
   */
  private void setPrivateExponent(byte[] buffer, short offset, short length) {
    if (privateKey == null) allocatePrivate();
    privateKey.setExponent(buffer, offset, length);
  }

  /**
   * SP 800-78-5 Section 3.1: "RSA keys must be generated using a public exponent of 65537."
   *
   * @return True if the buffer holds exactly the big-endian encoding '01 00 01'
   */
  static boolean isPivPublicExponent(byte[] buffer, short offset, short length) {
    return length == CONST_LENGTH_EXPONENT
        && buffer[offset] == EXPONENT_FIRST_BYTE
        && buffer[(short) (offset + 1)] == (byte) 0x00
        && buffer[(short) (offset + 2)] == EXPONENT_FIRST_BYTE;
  }

  /**
   * Writes the public exponent of RSA the key pair to the buffer
   *
   * @param buffer The destination buffer to write to
   * @param offset The starting offset to write to
   * @param length The length of the exponent to write
   */
  void setPublicExponent(byte[] buffer, short offset, short length) {
    if (!isPivPublicExponent(buffer, offset, length)) {
      ISOException.throwIt(ISO7816.SW_WRONG_DATA);
    }
    if (publicKey == null) allocatePublic();
    publicKey.setExponent(buffer, offset, length);
  }

  /**
   * Writes the modulus of RSA the key pair to the buffer
   *
   * @param buffer The destination buffer to write to
   * @param offset The starting offset to write to
   * @param length The length of the modulus to write
   */
  void setModulus(byte[] buffer, short offset, short length) {
    if (length != getKeyLengthBytes()) ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
    // SP 800-78-5 Section 3.1 Table 1 allows "RSA (2048 or 3072 bits)": the modulus must use the
    // slot's full bit length, so its most significant bit is set. A shorter modulus left-padded
    // with zero bytes is refused here instead of failing later inside the provider.
    if ((buffer[offset] & (byte) 0x80) == 0) ISOException.throwIt(ISO7816.SW_WRONG_DATA);

    if (privateKey == null) allocatePrivate();
    privateKey.setModulus(buffer, offset, length);

    if (publicKey == null) allocatePublic();
    publicKey.setModulus(buffer, offset, length);
  }

  /**
   * Signs the passed precomputed hash
   *
   * @param inBuffer contains the precomputed hash
   * @param inOffset the location of the first byte of the hash
   * @param inLength the length og the computed hash
   * @param outBuffer the buffer to contain the signature
   * @param outOffset the location of the first byte of the signature
   * @return the length of the signature
   */
  @Override
  short sign(byte[] inBuffer, short inOffset, short inLength, byte[] outBuffer, short outOffset)
      throws ISOException {
    return padBlock(
        outBuffer,
        outOffset,
        crypto.doSign(privateKey, inBuffer, inOffset, inLength, outBuffer, outOffset));
  }

  /* Implements RSA Key Transport, which is just a private decrypt operation */
  @Override
  short keyAgreement(
      byte[] inBuffer,
      short inOffset,
      short inLength,
      byte[] outBuffer,
      short outOffset,
      ECPointValidator validator) {
    // PIVCrypto.doKeyTransport rejects a block whose length differs from the modulus length.
    return padBlock(
        outBuffer,
        outOffset,
        crypto.doKeyTransport(privateKey, inBuffer, inOffset, inLength, outBuffer, outOffset));
  }

  /**
   * Restores leading zero bytes that some Java Card 3.0.5 {@code ALG_RSA_NOPAD} providers strip
   * from raw RSA outputs.
   */
  private short padBlock(byte[] outBuffer, short outOffset, short resultLength) {
    short blockLength = getBlockLength();
    if (resultLength > (short) 0 && resultLength < blockLength) {
      short pad = (short) (blockLength - resultLength);
      Util.arrayCopyNonAtomic(
          outBuffer, outOffset, outBuffer, (short) (outOffset + pad), resultLength);
      Util.arrayFillNonAtomic(outBuffer, outOffset, pad, (byte) 0);
      return blockLength;
    }
    return resultLength;
  }

  @Override
  short generate(TLVWriter writer, byte[] outBuffer, short outOffset) throws CardRuntimeException {

    try {
      // Clear any key material
      clear();

      // Allocate both parts (this only occurs if it hasn't already been allocated)
      allocatePrivate();
      allocatePublic();

      outBuffer[outOffset] = EXPONENT_FIRST_BYTE;
      outBuffer[(short) (outOffset + 1)] = (byte) 0x00;
      outBuffer[(short) (outOffset + 2)] = EXPONENT_FIRST_BYTE;
      publicKey.setExponent(outBuffer, outOffset, CONST_LENGTH_EXPONENT);
      keyPair.genKeyPair();

      if (FipsPolicy.ENABLED && !pairwiseConsistencyTest(outBuffer, outOffset)) {
        // A generated pair that fails its consistency test is an internal fault: ISO/IEC 7816-4
        // Table 6 '6F00' (no precise diagnosis).
        ISOException.throwIt(ISO7816.SW_UNKNOWN);
      }

      // Create the TLV response with the appropriate expected length for public key + header
      if (getMechanism() == PIV.ID_ALG_RSA_1024) {
        // We can fit within a 2-byte length (128-255)
        writer.init(outBuffer, outOffset, TLV.LENGTH_2BYTE_MAX, CONST_TAG_RESPONSE);
      } else { // Mechanism == PIV.ID_ALG_RSA_2048
        // We require a 3-byte length (255-32767)
        writer.init(outBuffer, outOffset, TLV.LENGTH_3BYTE_MAX, CONST_TAG_RESPONSE);
      }

      // Modulus
      writer.writeTag(CONST_TAG_MODULUS);
      writer.writeLength(getKeyLengthBytes());

      // The modulus data must be written manually because of how RSAPublicKey works
      outOffset = writer.getOffset();
      outOffset += (publicKey).getModulus(outBuffer, outOffset);
      writer.setOffset(outOffset); // Move the current position forward

      // Exponent
      writer.writeTag(CONST_TAG_EXPONENT);
      writer.writeLength(CONST_LENGTH_EXPONENT);

      outOffset = writer.getOffset();
      outOffset += (publicKey).getExponent(outBuffer, outOffset);
      writer.setOffset(outOffset); // Move the current position forward

      // Done, return the response length
      return writer.finish();
    } catch (CardRuntimeException ex) {
      // At this point we are in a nondeterministic state so we will
      // clear both the public and private keys if they exist. The original exception is rethrown
      // so an ISOException (such as the 6F00 consistency failure) keeps its status word: JCRE
      // 3.0.5 Section 3.3 returns ISO7816.SW_UNKNOWN for "any other exception".
      clear();
      throw ex;
    }
  }

  @Override
  boolean pairwiseConsistencyTest(byte[] scratch, short offset) {
    short blockLength = getBlockLength();
    short transformedOffset = (short) (offset + blockLength);
    Util.arrayFillNonAtomic(scratch, offset, blockLength, (byte) 0);
    scratch[(short) (offset + blockLength - 1)] = (byte) 0x5A;
    short transformedLength =
        crypto.doSign(privateKey, scratch, offset, blockLength, scratch, transformedOffset);
    short recoveredLength =
        crypto.doRsaPublic(
            publicKey, scratch, transformedOffset, transformedLength, scratch, offset);
    if (recoveredLength <= (short) 0
        || recoveredLength > blockLength
        || scratch[(short) (offset + recoveredLength - 1)] != (byte) 0x5A) {
      return false;
    }
    // ALG_RSA_NOPAD providers may omit leading zero bytes from the recovered block. Verify the
    // returned numeric value instead of requiring one provider-specific output encoding.
    for (short index = 0; index < (short) (recoveredLength - 1); index++) {
      if (scratch[(short) (offset + index)] != (byte) 0) return false;
    }
    return true;
  }

  /**
   * @return the block length of the key.
   */
  @Override
  short getBlockLength() {
    // RSA blocks are the same length as their keys
    return getKeyLengthBytes();
  }

  /**
   * @return The length, in bytes, of the key
   */
  @Override
  short getKeyLengthBits() throws ISOException {
    return keyLengthBitsForMechanism(getMechanism());
  }

  static short keyLengthBitsForMechanism(byte mechanism) throws ISOException {
    switch (mechanism) {
      case PIV.ID_ALG_RSA_1024:
        return KeyBuilder.LENGTH_RSA_1024;

      case PIV.ID_ALG_RSA_2048:
        return KeyBuilder.LENGTH_RSA_2048;

      case PIV.ID_ALG_RSA_3072:
        return KeyBuilder.LENGTH_RSA_3072;

      default:
        // ISO/IEC 7816-4 Table 7 '6A81' (function not supported): not an RSA mechanism.
        ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
        return (short) 0; // Keep compiler happy
    }
  }

  // #if ATTESTATION_ENABLED
  @Override
  short writeSubjectPublicKeyInfo(DERWriter writer, byte[] outBuffer, short outOffset)
      throws ISOException {
    if (publicKey == null || !publicKey.isInitialized()) {
      ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
      return (short) 0x00;
    }

    writer.init(outBuffer, outOffset);
    writer.begin((byte) 0x30);
    writer.begin((byte) 0x30);
    writer.writeTlv(
        (byte) 0x06, OID_RSA_ENCRYPTION, (short) 0x00, (short) OID_RSA_ENCRYPTION.length);
    writer.write((byte) 0x05);
    writer.write((byte) 0x00);
    writer.end();

    short bitStringLengthOffset;
    short rsaPublicKeyStart;
    writer.write((byte) 0x03);
    bitStringLengthOffset = writer.getOffset();
    writer.writeLength((short) 0x00);
    writer.write((byte) 0x00);
    rsaPublicKeyStart = writer.getOffset();

    writer.begin((byte) 0x30);
    // RSAPublicKey writes directly into the output buffer. Leave room for the INTEGER tag,
    // maximum DER length, and optional positive-integer prefix before encoding from that buffer.
    short modulusOffset = (short) (writer.getOffset() + 0x05);
    short modulusLength = publicKey.getModulus(outBuffer, modulusOffset);
    writer.writePositiveInteger(outBuffer, modulusOffset, modulusLength);
    short exponentOffset = (short) (writer.getOffset() + 0x05);
    short exponentLength = publicKey.getExponent(outBuffer, exponentOffset);
    writer.writePositiveInteger(outBuffer, exponentOffset, exponentLength);
    writer.end();

    short end = writer.getOffset();
    short bitStringContentLength = (short) (end - rsaPublicKeyStart + 1);
    short lengthBytes = TLV.encodedLengthSize(bitStringContentLength);
    short oldContentOffset = (short) (bitStringLengthOffset + 1);
    short newContentOffset = (short) (bitStringLengthOffset + lengthBytes);
    if (newContentOffset != oldContentOffset) {
      Util.arrayCopyNonAtomic(
          outBuffer,
          oldContentOffset,
          outBuffer,
          newContentOffset,
          (short) (end - oldContentOffset));
      end += (short) (newContentOffset - oldContentOffset);
      writer.setOffset(end);
    }
    writer.setOffset(bitStringLengthOffset);
    writer.writeLength(bitStringContentLength);
    writer.setOffset(end);
    writer.end();
    return (short) (writer.getOffset() - outOffset);
  }

  private static final byte[] OID_RSA_ENCRYPTION = {
    (byte) 0x2A,
    (byte) 0x86,
    (byte) 0x48,
    (byte) 0x86,
    (byte) 0xF7,
    (byte) 0x0D,
    (byte) 0x01,
    (byte) 0x01,
    (byte) 0x01
  };
  // #endif
}
