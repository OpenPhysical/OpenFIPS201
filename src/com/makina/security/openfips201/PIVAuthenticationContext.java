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

/** Owns transient GENERAL AUTHENTICATE state and guarantees complete reset zeroisation. */
final class PIVAuthenticationContext {
  private final byte[] state;

  PIVAuthenticationContext(short length) {
    state = JCSystem.makeTransientByteArray(length, JCSystem.CLEAR_ON_DESELECT);
  }

  private PIVAuthenticationContext(byte[] storage) {
    state = storage;
  }

  static PIVAuthenticationContext createForTest(short length) {
    return new PIVAuthenticationContext(new byte[length]);
  }

  byte[] buffer() {
    return state;
  }

  void reset() {
    PIVSecurityProvider.zeroise(state, (short) 0, (short) state.length);
  }
}
