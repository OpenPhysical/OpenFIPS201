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

import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;

/** Provides common functionality for all PIV objects (data and security) */
abstract class PIVObject {

  //
  // Access Rule for Read/Usage (SP800-73-4 3.5)
  // NOTES:
  // - This is a control flag bitmap, so multiple access rules can be combined.
  // - NEVER and ALWAYS are special values, not considered part of the bitmap and cannot be
  //   combined with any other values.

  // The object may be read / key may be used under no circumstances
  static final byte ACCESS_MODE_NEVER = (byte) 0x00;

  // The object may be accessed only after PIN authentication
  static final byte ACCESS_MODE_PIN = (byte) 0x01;

  // The object may be accessed only IMMEDIATELY after PIN authentication
  static final byte ACCESS_MODE_PIN_ALWAYS = (byte) 0x02;

  // The object may be accessed after OCC authentication
  static final byte ACCESS_MODE_OCC = (byte) 0x04;

  // The object may be accessed only when the Virtual Contact Interface (VCI) is established.
  // SP 800-73-5 Part 1 Section 5.5 defines VCI as a contactless security condition; contact
  // access is unaffected. It may be combined with PIN/OCC to express "VCI and PIN" etc.
  static final byte ACCESS_MODE_VCI = (byte) 0x08;

  // The object may be managed to by a user who has satisfied the access conditions
  // NOTES:
  // - For data objects, this is used by PUT DATA to permit writing
  // - For key objects, this permits GENERATE ASSYMMETRIC KEYPAIR only.
  static final byte ACCESS_MODE_USER_ADMIN = (byte) 0x10;

  // The object may be accessed ALWAYS
  static final byte ACCESS_MODE_ALWAYS = (byte) 0x7F; // Special value rather than a bitmap

  // The default administrative key reference
  static final byte DEFAULT_ADMIN_KEY = (byte) 0x9B;

  protected static final short HEADER_ID = (short) 0;
  protected static final short HEADER_MODE_CONTACT = (short) 1;
  protected static final short HEADER_MODE_CONTACTLESS = (short) 2;
  protected static final short HEADER_ADMIN_KEY = (short) 3;

  // The common persistent header contains exactly the four fields above. Derived classes request
  // their own additional bytes explicitly so layout changes remain reviewable.
  protected static final short LENGTH_HEADER = (short) 4;

  private PIVObject nextObject;
  protected final byte[] header;

  // Data objects are addressed by 1-3 byte PIV object identifiers. Key objects use single-byte
  // key references, so HEADER_ID remains the final byte for callers that address a key.
  protected final byte[] idBytes;

  /**
   * Constructs an instance of the base PIVObject object.
   *
   * @param id The object identifier
   * @param modeContact The access conditions for the contact interface.
   * @param modeContactless The access conditions for the contact interface.
   * @param adminKey The access conditions for the contact interface.
   * @param extendedHeaders The number of additional headers to allocate (used by derived classes)
   */
  protected PIVObject(
      byte id, byte modeContact, byte modeContactless, byte adminKey, short extendedHeaders) {

    header = new byte[(short) (LENGTH_HEADER + extendedHeaders)];
    idBytes = new byte[(short) 0x03];
    idBytes[(short) 0x02] = id;

    // If the administrative key is not specified, use the default (9B) key.
    if (adminKey == (byte) 0) {
      adminKey = PIVObject.DEFAULT_ADMIN_KEY;
    }

    header[HEADER_ID] = id;
    header[HEADER_MODE_CONTACT] = modeContact;
    header[HEADER_MODE_CONTACTLESS] = modeContactless;
    header[HEADER_ADMIN_KEY] = adminKey;
  }

  protected PIVObject(
      byte[] idBuffer,
      short idOffset,
      short idLength,
      byte modeContact,
      byte modeContactless,
      byte adminKey,
      short extendedHeaders) {

    header = new byte[(short) (LENGTH_HEADER + extendedHeaders)];
    idBytes = new byte[(short) 0x03];
    setId(idBuffer, idOffset, idLength);

    // If the administrative key is not specified, use the default (9B) key.
    if (adminKey == (byte) 0) {
      adminKey = PIVObject.DEFAULT_ADMIN_KEY;
    }

    header[HEADER_ID] = idBytes[(short) 0x02];
    header[HEADER_MODE_CONTACT] = modeContact;
    header[HEADER_MODE_CONTACTLESS] = modeContactless;
    header[HEADER_ADMIN_KEY] = adminKey;
  }

  private void setId(byte[] idBuffer, short idOffset, short idLength) {
    if (idLength < (short) 0x01 || idLength > (short) 0x03) {
      ISOException.throwIt(ISO7816.SW_WRONG_DATA);
    }

    short destination = (short) (idBytes.length - idLength);
    Util.arrayCopyNonAtomic(idBuffer, idOffset, idBytes, destination, idLength);
  }

  /**
   * Compares the requested identifier value to the current object's id
   *
   * @param id The id to search for
   * @return True if the object matches
   */
  boolean match(byte id) {
    return (header[HEADER_ID] == id);
  }

  boolean matchSingleByteId(byte id) {
    return idBytes[(short) 0] == (byte) 0
        && idBytes[(short) 1] == (byte) 0
        && idBytes[(short) 2] == id;
  }

  boolean match(byte[] idBuffer, short idOffset, short idLength) {
    if (idLength < (short) 0x01 || idLength > (short) 0x03) {
      return false;
    }

    // Short forms such as "7E" are compared against the right-aligned ID, but they must not alias
    // an object whose stored leading bytes are non-zero, such as "5F FF 7E".
    short compareOffset = (short) (idBytes.length - idLength);
    for (short i = (short) 0x00; i < compareOffset; i++) {
      if (idBytes[i] != (byte) 0x00) return false;
    }
    return Util.arrayCompare(idBytes, compareOffset, idBuffer, idOffset, idLength) == (byte) 0x00;
  }

  /**
   * Returns the current object's identifier value
   *
   * @return The object identifier
   */
  byte getId() {
    return header[HEADER_ID];
  }

  /**
   * Returns the ACCESS MODE conditions for the contact interface
   *
   * @return The access mode for the contact interface
   */
  byte getModeContact() {
    return header[HEADER_MODE_CONTACT];
  }

  /**
   * Returns the ACCESS MODE conditions for the contactless interface
   *
   * @return The access mode for the contactless interface
   */
  byte getModeContactless() {
    return header[HEADER_MODE_CONTACTLESS];
  }

  byte getAdminKey() {
    return header[HEADER_ADMIN_KEY];
  }

  final PIVObject getNext() {
    return nextObject;
  }

  final void setNext(PIVObject next) {
    nextObject = next;
  }

  /** Requests object deletion if supported by the card. */
  protected void runGc() {
    // Note that this will only execute on the next call the Applet.process()
    if (JCSystem.isObjectDeletionSupported()) {
      JCSystem.requestObjectDeletion();
    }
  }

  /**
   * Clears all data and/or key values and marks the object as uninitialised.
   *
   * <p>Note: If the card does not support ObjectDeletion, repeatedly calling this method may
   * exhaust NV RAM.
   */
  abstract void clear();

  /**
   * @return returns true if the object has been initialized
   */
  abstract boolean isInitialised();
}
