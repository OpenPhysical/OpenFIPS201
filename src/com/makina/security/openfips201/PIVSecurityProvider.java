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
import javacard.framework.PINException;
import javacard.framework.Util;
import javacard.security.AESKey;
import javacard.security.CryptoException;
import javacard.security.KeyBuilder;

/**
 * Provides all security and cryptographic services required by PIV, including the storage of PIN
 * and KEY objects, as well as cryptographic primitives.
 */
final class PIVSecurityProvider {

  private final PIVCrypto crypto;
  private final ECCurveRegistry curves;

  /** Compares the entire requested range without returning early on a mismatch. */
  static boolean arrayEqualsConstantTime(
      byte[] first, short firstOffset, byte[] second, short secondOffset, short length) {
    short difference = 0;
    for (short index = 0; index < length; index++) {
      difference |=
          (short)
              ((first[(short) (firstOffset + index)] ^ second[(short) (secondOffset + index)])
                  & 0xFF);
    }
    return difference == 0;
  }

  //
  // Constants - Security Flags
  //

  // If non-zero, the current communications interface is contactless
  private static final short STATE_IS_CONTACTLESS = (short) 0;

  // If non-zero, a valid GP Secure Channel authentication with CENC+CMAC is established
  private static final short STATE_IS_SECURE_CHANNEL = (short) 1;

  // If non-zero, a PIN verification occurred prior to the last GENERAL AUTHENTICATE command
  private static final short STATE_PIN_ALWAYS = (short) 2;

  // If non-zero, indicates the last key that was successfully authenticated
  private static final short STATE_AUTH_KEY = (short) 3;

  private static final short STATE_ADMIN_PROTECTION = (short) 4;
  private static final short STATE_ADMIN_INTERFACE = (short) 5;
  private static final short LENGTH_TRANSIENT_STATE = (short) 6;

  //
  // Constants - Security Counters
  //
  private static final short STATE_HISTORY_NEXT = (short) 0;
  private static final short STATE_LOCAL_PIN_PROVISIONED = (short) 1;
  private static final short STATE_PUK_PROVISIONED = (short) 2;
  private static final short STATE_GLOBAL_HISTORY_NEXT = (short) 3;
  private static final short LENGTH_PERSISTENT_STATE = (short) 4;

  // One PIN history entry: AES-128 encryption under pinHistoryKey of SHA-256(padded PIN).
  private static final short LENGTH_PIN_HISTORY_ENTRY = (short) 32;

  //
  // Persistent Objects
  //

  // PERSISTENT - PIN objects
  private final PIVPIN cardPIN; // 80 - Card Application PIN
  private final PIVPIN cardPUK; // 81 - PIN Unlocking Key (PUK)
  private final PIVPIN globalPIN; // 00 - Global PIN
  private final byte[] pinHistory;
  private final byte[] pinHistoryOccupied;
  private final byte[] pinHistoryCandidate;

  // PERSISTENT - Per-card secret that keys the PIN history entries. Generated at install and never
  // exported, so a copy of the history array alone does not permit testing candidate PIN values.
  private final AESKey pinHistoryKey;

  // PERSISTENT - Counters related to security operations
  private final byte[] persistentState;

  // PERSISTENT - Key objects (linked list)
  private PIVKeyObject firstKey;

  //
  // Transient Objects
  //

  // TRANSIENT - Security Status Flags
  private final byte[] transientState;

  private static final byte FLAG_FALSE = (byte) 0;
  private static final byte FLAG_TRUE = (byte) 0xFF;

  PIVSecurityProvider(PIVCrypto crypto, ECCurveRegistry curves) {
    this.crypto = crypto;
    this.curves = curves;

    // Create our internal state. SP 800-73-5 Part 2 Section 3.1.1 leaves "all security status
    // indicators" unchanged when PIV is reselected, while JCRE 3.0.5 Section 5.1 clears
    // CLEAR_ON_DESELECT objects even when the SELECT "Reselects the same applet". The flags are
    // therefore CLEAR_ON_RESET; PIV.deselect() clears them on a genuine deselect, and the interface
    // and secure-channel flags are re-established by select() and by every process() call.
    transientState =
        JCSystem.makeTransientByteArray(LENGTH_TRANSIENT_STATE, JCSystem.CLEAR_ON_RESET);
    persistentState = new byte[LENGTH_PERSISTENT_STATE];

    //
    // Create our PIN objects
    //

    // TODO: Change this to be made when the applet transitions to the PERSONALISED state and state
    // the limitation that it can only be set once. This is because OwnerPIN won't let you change it

    // Mandatory
    cardPIN = new PIVOwnerPIN(Config.LIMIT_PIN_MAX_RETRIES, Config.LIMIT_PIN_MAX_LENGTH);

    // Mandatory. The PUK is exactly Config.LENGTH_PUK bytes, so that is also its maximum size.
    cardPUK = new PIVOwnerPIN(Config.LIMIT_PUK_MAX_RETRIES, Config.LENGTH_PUK);

    // Optional - But we still have to create it because it can be enabled at runtime
    globalPIN = new PIVCVMPIN();

    // Keep history storage compact and allocate it at install time. Command processing must not
    // create persistent objects on Java Card. Local PIN occupies [0..LIMIT_PIN_HISTORY) and
    // Global PIN occupies [LIMIT_PIN_HISTORY..2*LIMIT_PIN_HISTORY) so neither evicts the other.
    pinHistory =
        new byte
            [(short) ((short) (Config.LIMIT_PIN_HISTORY * (short) 2) * LENGTH_PIN_HISTORY_ENTRY)];
    pinHistoryOccupied = new byte[(short) (Config.LIMIT_PIN_HISTORY * (short) 2)];
    pinHistoryCandidate =
        JCSystem.makeTransientByteArray(LENGTH_PIN_HISTORY_ENTRY, JCSystem.CLEAR_ON_DESELECT);
    pinHistoryKey =
        (AESKey) KeyBuilder.buildKey(KeyBuilder.TYPE_AES, KeyBuilder.LENGTH_AES_128, false);
    crypto.doGenerateRandom(pinHistoryCandidate, (short) 0, PIVCrypto.LENGTH_BLOCK_AES);
    pinHistoryKey.setKey(pinHistoryCandidate, (short) 0);
    zeroise(pinHistoryCandidate, (short) 0, LENGTH_PIN_HISTORY_ENTRY);
  }

  void clearApplicationVerification() {
    // SP 800-73-5 Part 2 Section 3.1.1 clears application security status on deselect.
    // Global PIN validation is ICC-wide and must survive a PIV application deselect.
    if (cardPIN.isValidated()) cardPIN.reset();
    if (cardPUK.isValidated()) cardPUK.reset();
  }

  void setAuthenticatedKey(byte key) {
    transientState[STATE_AUTH_KEY] = key;
  }

  /** The dispatcher calls this only after verifying the command's transport protection. */
  boolean bindAdministrativeProtection(byte protection) {
    if (transientState[STATE_ADMIN_PROTECTION] == protection) return false;
    transientState[STATE_ADMIN_PROTECTION] = protection;
    clearAuthenticatedKey();
    return true;
  }

  /** Keep physical interface identity separate from configurable contactless access rules. */
  boolean bindAdministrativeInterface(boolean contactless) {
    byte value = contactless ? FLAG_TRUE : FLAG_FALSE;
    if (transientState[STATE_ADMIN_INTERFACE] == value) return false;
    transientState[STATE_ADMIN_INTERFACE] = value;
    clearAuthenticatedKey();
    return true;
  }

  void clearAuthenticatedKey() {
    // Reset any authenticated keys
    // NOTE: We do NOT reset the secure channel, which is controlled from the applet
    transientState[STATE_AUTH_KEY] = (byte) 0;
  }

  /**
   * Sets the security status of one key reference to FALSE, leaving any other credential's status
   * unchanged.
   *
   * @param id The key reference whose authenticated status is cleared
   */
  void clearAuthenticatedKey(byte id) {
    if (transientState[STATE_AUTH_KEY] == id) clearAuthenticatedKey();
  }

  boolean getIsPINAlways(boolean globalPinAuthorized) {
    return (transientState[STATE_PIN_ALWAYS] == FLAG_TRUE
        && pinIsValidated(cardPIN, globalPIN, globalPinAuthorized));
  }

  void markPINAlways() {
    transientState[STATE_PIN_ALWAYS] = FLAG_TRUE;
  }

  void clearPINAlways() {
    transientState[STATE_PIN_ALWAYS] = FLAG_FALSE;
  }

  private boolean consumePINAlways(boolean globalPinAuthorized) {
    boolean active = getIsPINAlways(globalPinAuthorized);
    clearPINAlways();
    return active;
  }

  boolean getIsPINVerified(boolean globalPinAuthorized) {
    return pinIsValidated(cardPIN, globalPIN, globalPinAuthorized);
  }

  static boolean pinIsValidated(
      PIVPIN applicationPin, PIVPIN globalPin, boolean globalPinAuthorized) {
    // SP 800-73-5 Part 1 Section 3.3.2: Global PIN security status participates in PIV access
    // control only when the stored Discovery Object advertises Global PIN use.
    return applicationPin.isValidated() || (globalPinAuthorized && globalPin.isValidated());
  }

  /**
   * Gets the current flag for whether the communications interface is contactless
   *
   * @return True if the current communications interface is contactless
   */
  boolean getIsContactless() {
    return (transientState[STATE_IS_CONTACTLESS] == FLAG_TRUE);
  }

  /**
   * Sets the current flag for whether the communications interface is contactless
   *
   * @param value The new value to set
   */
  void setIsContactless(boolean value) {
    transientState[STATE_IS_CONTACTLESS] = value ? FLAG_TRUE : FLAG_FALSE;
  }

  /**
   * Gets the current flag for the GlobalPlatform Secure Channel Status
   *
   * @return True if there is a current GlobalPlatform Secure Channel with CENC+CMAC
   */
  boolean getIsSecureChannel() {
    return (transientState[STATE_IS_SECURE_CHANNEL] == FLAG_TRUE);
  }

  /**
   * Sets the current flag for the GlobalPlatform Secure Channel Status
   *
   * @param value The new value to set
   */
  void setIsSecureChannel(boolean value) {
    transientState[STATE_IS_SECURE_CHANNEL] = value ? FLAG_TRUE : FLAG_FALSE;
  }

  /**
   * Maps the default algorithm reference to the mechanism it denotes. SP 800-78-5 Table 9 assigns
   * "'00'" to "3 Key Triple DES – ECB (deprecated)", the same algorithm as {@link
   * PIV#ID_ALG_TDEA_3KEY}.
   */
  static byte normalizeMechanism(byte mechanism) {
    return mechanism == PIV.ID_ALG_DEFAULT ? PIV.ID_ALG_TDEA_3KEY : mechanism;
  }

  PIVKeyObject selectKey(byte id, byte mechanism) {
    mechanism = normalizeMechanism(mechanism);

    PIVKeyObject key = selectKey(id);
    if (key != null && key.match(id, mechanism)) return key;

    return null;
  }

  PIVKeyObject selectKey(byte id) {

    PIVKeyObject key = firstKey;

    // Traverse the linked list
    while (key != null) {
      if (key.match(id)) return key;
      key = (PIVKeyObject) key.getNext();
    }

    return null;
  }

  boolean keyExists(byte id) {
    return selectKey(id) != null;
  }

  boolean hasUsableManagementKey() {
    PIVKeyObject key = selectKey(PIVObject.DEFAULT_ADMIN_KEY);
    return key != null && key.hasRole(PIVKeyObject.ROLE_AUTHENTICATE) && key.isInitialised();
  }

  /**
   * Adds a key to the internal key store
   *
   * @param id The key reference identifier
   * @param modeContact The access mode for the contact interface
   * @param modeContactless The access mode for the contactless interface
   * @param adminKey The administrative key for this key object
   * @param mechanism The cryptographic mechanism
   * @param role The key role / privileges control bitmap
   * @param attributes The optional key attributes
   */
  void createKey(
      byte id,
      byte modeContact,
      byte modeContactless,
      byte adminKey,
      byte mechanism,
      byte role,
      byte attributes) {

    mechanism = normalizeMechanism(mechanism);

    if (!FipsPolicy.allowsKeyDefinition(
        id, modeContact, modeContactless, mechanism, role, attributes)) {
      ISOException.throwIt(ISO7816.SW_WRONG_DATA);
    }

    if (keyExists(id)) {
      ISOException.throwIt(PIV.SW_OBJECT_EXISTS);
    }

    if (!crypto.supportsKeyRole(mechanism, role)) {
      ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
    }

    // Create our new key. Its key containers are built here, at definition time. JC 3.0.5 API
    // KeyBuilder.buildKey throws CryptoException.NO_SUCH_ALGORITHM "if the requested algorithm
    // associated with the specified type, size of key and key encryption interface is not
    // supported", which reports the unsupported key length as an unsupported mechanism. The
    // partially built object is never linked into the key store.
    PIVKeyObject key;
    try {
      key =
          PIVKeyObject.create(
              id,
              modeContact,
              modeContactless,
              adminKey,
              mechanism,
              role,
              attributes,
              crypto,
              curves);
    } catch (CryptoException e) {
      if (JCSystem.isObjectDeletionSupported()) JCSystem.requestObjectDeletion();
      if (e.getReason() == CryptoException.NO_SUCH_ALGORITHM) {
        ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
      }
      throw e;
    }

    // Add it to our linked list
    // NOTE: If this is the first key added, just set our firstKey. Otherwise add it to the head
    // to save a traversal (inspired by having no good answer to Steve Paik's question why we
    // add it to the end).
    if (firstKey == null) {
      firstKey = key;
    } else {
      // Insert at the head of the list
      key.setNext(firstKey);
      firstKey = key;
    }
  }

  /** Atomically removes a key from the store, then wipes its detached key material. */
  void deleteKey(byte id, byte mechanism) {
    // The attestation authority is immutable for the life of the applet instance; only deleting
    // the instance removes it.
    if (id == PIV.ID_KEY_ATTESTATION) ISOException.throwIt(ISO7816.SW_WRONG_DATA);
    mechanism = normalizeMechanism(mechanism);

    PIVKeyObject previous = null;
    PIVKeyObject key = firstKey;
    while (key != null && !key.match(id, mechanism)) {
      previous = key;
      key = (PIVKeyObject) key.getNext();
    }
    if (key == null) {
      // ISO/IEC 7816-4 Table 7 '6A88' (referenced data or DO not found).
      ISOException.throwIt(PIV.SW_REFERENCE_NOT_FOUND);
      return;
    }

    if (transientState[STATE_AUTH_KEY] == id) {
      clearAuthenticatedKey();
    }

    JCSystem.beginTransaction();
    if (previous == null) {
      firstKey = (PIVKeyObject) key.getNext();
    } else {
      previous.setNext(key.getNext());
    }
    key.setNext(null);
    JCSystem.commitTransaction();

    key.clear();
    key.runGc();
  }

  // #if ATTESTATION_ENABLED
  void clearKeyMaterialExcept(byte retainedId) {
    PIVKeyObject key = firstKey;
    while (key != null) {
      if (key.getId() != retainedId) {
        key.clear();
      }
      key = (PIVKeyObject) key.getNext();
    }
    // Keep linked-list definitions in place; only sensitive material and authenticated key state
    // are cleared so provisioning profiles do not need to recreate object metadata.
    clearAuthenticatedKey();
  }
  // #endif

  /**
   * Validates the current security conditions for administering the specified object.
   *
   * @param object The object to check permissions for
   * @param vciEstablished True if the Virtual Contact Interface (secure messaging) is established
   * @return True of the access mode check passed
   */
  boolean checkAccessModeAdmin(
      PIVObject object, boolean vciEstablished, boolean globalPinAuthorized) {

    //
    // This check can pass by any of the following conditions being true:
    // 1) The STATE_IS_SECURE_CHANNEL flag is set
    // 2) The object admin key is the last successfully authenticated key
    // 3) The object has the USER_ADMIN flag set and passes normal read access conditions, with
    //    the exception of objects that can ALWAYS be read.
    //

    boolean result = false;

    byte mode;
    if (getIsContactless()) {
      mode = object.getModeContactless();
    } else {
      mode = object.getModeContact();
    }

    //
    // ACCESS CONDITION 1 - Secure Channel (God Mode)
    //
    if (getIsSecureChannel()) {
      result = true;
    }

    //
    // ACCESS CONDITION 2 - Administrative Key
    //
    if (object.getAdminKey() == transientState[STATE_AUTH_KEY]) {
      result = true;
    }

    //
    // ACCESS CONDITION 3 - User Administration Privilege
    //
    if ((mode != PIVObject.ACCESS_MODE_ALWAYS)
        && ((mode & PIVObject.ACCESS_MODE_USER_ADMIN) == PIVObject.ACCESS_MODE_USER_ADMIN)
        && checkAccessModeObject(object, vciEstablished, globalPinAuthorized)) {
      result = true;
    }

    // Now that we have performed a security check, clear the pinAlways flag
    // NOTE: This incidentally always runs with access condition 3 above.
    clearPINAlways();

    // Done
    return result;
  }

  /** Returns whether SCP or the specified administrative key currently authorizes management. */
  boolean checkAccessModeAdmin(byte adminKey) {
    return getIsSecureChannel() || transientState[STATE_AUTH_KEY] == adminKey;
  }

  /**
   * Validates the current security conditions for access to a given data or key object
   *
   * @param object The object to check permissions for
   * @param vciEstablished True if the Virtual Contact Interface (secure messaging) is established
   * @return True of the access mode check passed
   */
  boolean checkAccessModeObject(
      PIVObject object, boolean vciEstablished, boolean globalPinAuthorized) {

    boolean valid = false;
    boolean pinAlways = consumePINAlways(globalPinAuthorized);

    // Select the appropriate access mode to check
    final boolean contactless = (transientState[STATE_IS_CONTACTLESS] == FLAG_TRUE);
    byte mode;
    if (contactless) {
      mode = object.getModeContactless();
    } else {
      mode = object.getModeContact();
    }

    // Check for special ALWAYS condition, which ignores PIN_ALWAYS and VCI
    if (mode == PIVObject.ACCESS_MODE_ALWAYS) {
      valid = true;
    } else {
      // SP 800-73-5 Part 1 Section 5.5 defines VCI as a contactless security condition;
      // contact-interface rules do not depend on VCI state.
      final boolean vciRequired =
          contactless && (mode & PIVObject.ACCESS_MODE_VCI) == PIVObject.ACCESS_MODE_VCI;

      if (!vciRequired || vciEstablished) {
        // Check for PIN and GLOBAL PIN
        if ((mode & PIVObject.ACCESS_MODE_PIN) == PIVObject.ACCESS_MODE_PIN
            || (mode & PIVObject.ACCESS_MODE_PIN_ALWAYS) == PIVObject.ACCESS_MODE_PIN_ALWAYS) {
          // At least one PIN type must be both Enabled and Validated or we fail
          // NOTE: We don't check if they are enabled here, because if they weren't they could
          // never be valid.
          if (pinIsValidated(cardPIN, globalPIN, globalPinAuthorized)) {
            valid = true;
          }
        } else if (vciRequired && (mode & PIVObject.ACCESS_MODE_OCC) == 0) {
          // VCI-only condition (no PIN/OCC): satisfied once VCI is established.
          valid = true;
        }

        // Check for PIN_ALWAYS
        if (((mode & PIVObject.ACCESS_MODE_PIN_ALWAYS) == PIVObject.ACCESS_MODE_PIN_ALWAYS)
            && !pinAlways) {
          valid = false;
        }
      }
    }

    // Done
    return valid;
  }

  PIVPIN getPIN(byte id) {

    switch (id) {
      case PIV.ID_CVM_LOCAL_PIN:
        return cardPIN;

      case PIV.ID_CVM_GLOBAL_PIN:
        return globalPIN;

      case PIV.ID_CVM_PUK:
        return cardPUK;

      default:
        return null; // Keep compiler happy
    }
  }

  void clearBootstrapCvmProvisioningState() {
    persistentState[STATE_LOCAL_PIN_PROVISIONED] = FLAG_FALSE;
    persistentState[STATE_PUK_PROVISIONED] = FLAG_FALSE;
  }

  /**
   * Returns whether the PUK holds issuer-set reference data. Until then the PUK holds the random
   * value set at install, which no command may accept as reset retry counter authentication data.
   */
  boolean isPukProvisioned() {
    return persistentState[STATE_PUK_PROVISIONED] == FLAG_TRUE;
  }

  // #if FIPS_MODE
  boolean areMandatoryCvmsProvisioned() {
    return persistentState[STATE_LOCAL_PIN_PROVISIONED] == FLAG_TRUE
        && persistentState[STATE_PUK_PROVISIONED] == FLAG_TRUE;
  }

  /**
   * Returns whether the asymmetric key {@code id} holds usable key material generated on the card.
   *
   * @param id key reference
   */
  boolean hasGeneratedAsymmetricKey(byte id) {
    PIVKeyObject key = selectKey(id);
    return key instanceof PIVKeyObjectPKI
        && ((PIVKeyObjectPKI) key).isInitialised()
        && key.isGenerated();
  }

  boolean hasUsableAsymmetricKey(byte id) {
    PIVKeyObject key = firstKey;
    while (key != null) {
      if (key.getId() == id
          && key instanceof PIVKeyObjectPKI
          && ((PIVKeyObjectPKI) key).isInitialised()) {
        return true;
      }
      key = (PIVKeyObject) key.getNext();
    }
    return false;
  }
  // #endif

  /**
   * Replaces the reference data of a PIN or PUK and records PIN history.
   *
   * <p>PIN history (an OpenFIPS201 extension; {@code historyCount} entries, ignored for the PUK)
   * rejects a value already present with '69 84' before any state changes. The reference data,
   * provisioning flag and history entry are then written in one transaction. JC 3.0.5 API {@code
   * OwnerPIN.update}: "If a transaction is in progress, the new pin and try counter update must be
   * conditional i.e the copy operation must use the transaction facility." A platform refusal of
   * the update (Global PIN without the CVM Management privilege) leaves all state unchanged and
   * returns '6A 81'.
   */
  void updatePIN(byte id, byte[] buffer, short offset, byte length, byte historyCount) {

    PIVPIN pin;
    short provisionedFlag;
    short historyBase = (short) 0;
    short historyNextSlot = STATE_HISTORY_NEXT;

    switch (id) {
      case PIV.ID_CVM_LOCAL_PIN:
        pin = cardPIN;
        provisionedFlag = STATE_LOCAL_PIN_PROVISIONED;
        break;

      case PIV.ID_CVM_GLOBAL_PIN:
        pin = globalPIN;
        provisionedFlag = (short) -1;
        historyBase = Config.LIMIT_PIN_HISTORY;
        historyNextSlot = STATE_GLOBAL_HISTORY_NEXT;
        break;

      case PIV.ID_CVM_PUK:
        // No history matching for the PUK
        pin = cardPUK;
        provisionedFlag = STATE_PUK_PROVISIONED;
        historyCount = (byte) 0;
        break;

      default:
        ISOException.throwIt(PIV.SW_REFERENCE_NOT_FOUND);
        return; // Keep compiler happy
    }

    boolean ownTransaction = JCSystem.getTransactionDepth() == (byte) 0;
    try {
      if (historyCount > (byte) 0) {
        encodePinHistoryEntry(buffer, offset, length);

        // Entries beyond historyCount are never consulted. Every slot is compared so the timing
        // does not depend on the matching position.
        boolean matched = false;
        for (byte i = 0; i < historyCount; i++) {
          short slot = (short) (historyBase + i);
          if (pinHistoryOccupied[slot] != FLAG_FALSE
              && arrayEqualsConstantTime(
                  pinHistory,
                  (short) (slot * LENGTH_PIN_HISTORY_ENTRY),
                  pinHistoryCandidate,
                  (short) 0,
                  LENGTH_PIN_HISTORY_ENTRY)) {
            matched = true;
          }
        }
        // A reused PIN is new reference data that fails the issuer's PIN criteria. SP 800-73-5
        // Part 2 Sections 3.2.2 and 3.2.3: such new reference data "SHALL return the status word
        // '6A 80'" and leaves the reference data and retry counter unchanged.
        if (matched) ISOException.throwIt(ISO7816.SW_WRONG_DATA);
      }

      if (ownTransaction) JCSystem.beginTransaction();
      try {
        pin.update(buffer, offset, length);
      } catch (PINException e) {
        ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
      }
      if (provisionedFlag >= (short) 0) persistentState[provisionedFlag] = FLAG_TRUE;

      if (historyCount > (byte) 0) {
        // Move/Roll to the next position we will write to
        byte next = persistentState[historyNextSlot];
        if (next >= historyCount) next = (byte) 0;
        short slot = (short) (historyBase + next);
        Util.arrayCopy(
            pinHistoryCandidate,
            (short) 0,
            pinHistory,
            (short) (slot * LENGTH_PIN_HISTORY_ENTRY),
            LENGTH_PIN_HISTORY_ENTRY);
        pinHistoryOccupied[slot] = FLAG_TRUE;
        next = (byte) ((byte) (next + (byte) 1) % historyCount);
        persistentState[historyNextSlot] = next;
      }
      if (ownTransaction) JCSystem.commitTransaction();
    } finally {
      if (ownTransaction && JCSystem.getTransactionDepth() != (byte) 0) {
        JCSystem.abortTransaction();
      }
      zeroise(pinHistoryCandidate, (short) 0, LENGTH_PIN_HISTORY_ENTRY);
    }
  }

  /**
   * Writes the PIN history entry for a padded PIN value into {@code pinHistoryCandidate}: AES-128
   * encryption under the per-card {@code pinHistoryKey} of SHA-256 of the value. Equal PIN values
   * give equal entries, while testing a candidate PIN against a stored entry requires the key.
   */
  private void encodePinHistoryEntry(byte[] buffer, short offset, byte length) {
    crypto.doSha256(buffer, offset, length, pinHistoryCandidate, (short) 0);
    crypto.doAesEcbEncrypt(
        pinHistoryKey,
        pinHistoryCandidate,
        (short) 0,
        LENGTH_PIN_HISTORY_ENTRY,
        pinHistoryCandidate,
        (short) 0);
  }

  /**
   * Performs a comprehensive erase of the target buffer
   *
   * @param buffer The buffer to clear
   * @param offset The starting offset of the buffer
   * @param length The length within the buffer to clear
   */
  static void zeroise(byte[] buffer, short offset, short length) {
    // Java Card persistent arrays are logical storage, not directly addressable magnetic media.
    // One complete overwrite establishes the required zeroized state without tripling EEPROM wear
    // and APDU execution time; repeated patterns provide no portable physical-erasure guarantee.
    Util.arrayFillNonAtomic(buffer, offset, length, (byte) 0x00);
  }
}
