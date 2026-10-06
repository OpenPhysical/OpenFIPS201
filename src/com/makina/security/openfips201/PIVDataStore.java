// SPDX-License-Identifier: GPL-2.0-or-later
// The MIT notice below applies to the original upstream portions. See LICENSE.md.
/******************************************************************************
 * MIT License
 *
 * Project: OpenFIPS201
 * Copyright: (c) 2017 Commonwealth of Australia
 ******************************************************************************/

package com.makina.security.openfips201;

import javacard.framework.ISOException;
import javacard.framework.JCSystem;

/** Owns the persistent directory of PIV data-object definitions. */
final class PIVDataStore {

  private PIVDataObject first;

  PIVDataObject find(byte[] idBuffer, short idOffset, short idLength) {
    PIVDataObject object = first;
    while (object != null) {
      if (object.match(idBuffer, idOffset, idLength)) return object;
      object = (PIVDataObject) object.getNext();
    }
    return null;
  }

  PIVDataObject findSingleByte(byte id) {
    PIVDataObject object = first;
    while (object != null) {
      if (object.matchSingleByteId(id)) return object;
      object = (PIVDataObject) object.getNext();
    }
    return null;
  }

  void create(
      byte[] idBuffer,
      short idOffset,
      short idLength,
      byte modeContact,
      byte modeContactless,
      byte adminKey,
      short capacity) {
    if (find(idBuffer, idOffset, idLength) != null) {
      ISOException.throwIt(PIV.SW_OBJECT_EXISTS);
    }

    PIVDataObject object =
        new PIVDataObject(
            idBuffer, idOffset, idLength, modeContact, modeContactless, adminKey, capacity);
    object.setNext(first);
    first = object;
  }

  void delete(byte[] idBuffer, short idOffset, short idLength) {
    PIVDataObject previous = null;
    PIVDataObject object = first;
    while (object != null && !object.match(idBuffer, idOffset, idLength)) {
      previous = object;
      object = (PIVDataObject) object.getNext();
    }
    if (object == null) {
      // ISO/IEC 7816-4 Table 7 '6A88' (referenced data or DO not found).
      ISOException.throwIt(PIV.SW_REFERENCE_NOT_FOUND);
      return;
    }

    JCSystem.beginTransaction();
    if (previous == null) {
      first = (PIVDataObject) object.getNext();
    } else {
      previous.setNext(object.getNext());
    }
    object.setNext(null);
    JCSystem.commitTransaction();

    object.clear();
    object.runGc();
  }

  // #if ATTESTATION_ENABLED
  /**
   * Erases every defined data object's value without deleting its directory entry.
   *
   * <p>Attestation-authority rotation uses this operation before the new authority becomes active,
   * so card data issued under another authority cannot remain published.
   */
  void clearContents() {
    PIVDataObject object = first;
    while (object != null) {
      object.clear();
      object = (PIVDataObject) object.getNext();
    }
  }
  // #endif

  /**
   * Erases every unpublished data-object replacement after deselection or reset recovery.
   *
   * <p>This operation leaves published object contents unchanged.
   */
  void abortPendingUpdates() {
    PIVDataObject object = first;
    while (object != null) {
      object.abortUpdate();
      object = (PIVDataObject) object.getNext();
    }
  }
}
