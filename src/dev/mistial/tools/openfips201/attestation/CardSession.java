// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright: (c) 2026 OpenPhysical
package dev.mistial.tools.openfips201.attestation;

import apdu4j.core.CommandAPDU;
import apdu4j.core.ResponseAPDU;

interface CardSession extends AutoCloseable {
  ResponseAPDU transmit(CommandAPDU command);

  @Override
  void close();
}
