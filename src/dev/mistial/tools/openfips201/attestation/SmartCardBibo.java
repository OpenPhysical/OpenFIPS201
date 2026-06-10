// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright: (c) 2026 OpenPhysical
package dev.mistial.tools.openfips201.attestation;

import apdu4j.core.BIBO;
import apdu4j.core.BIBOException;
import javax.smartcardio.Card;
import javax.smartcardio.CardChannel;

final class SmartCardBibo implements BIBO {
  private final Card card;
  private final CardChannel channel;

  SmartCardBibo(Card card) {
    this.card = card;
    this.channel = card.getBasicChannel();
  }

  @Override
  public byte[] transceive(byte[] command) throws BIBOException {
    try {
      return channel.transmit(new javax.smartcardio.CommandAPDU(command)).getBytes();
    } catch (Exception e) {
      throw new BIBOException("PC/SC transceive failed", e);
    }
  }

  @Override
  public void close() {
    try {
      card.disconnect(false);
    } catch (Exception ignored) {
      // Ignore secondary cleanup failures during process shutdown.
    }
  }
}
