// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright: (c) 2026 OpenPhysical
package dev.mistial.tools.openfips201.provisioning;

import dev.mistial.tools.openfips201.common.BerTlvWriter;
import dev.mistial.tools.openfips201.common.ByteArrays;
import java.math.BigInteger;

/** Minimal BER-TLV helpers shared by conformance provisioning APDU builders. */
public final class AdminTlv {
  private AdminTlv() {}

  public static byte[] tlv(int tag, byte[] value) {
    return BerTlvWriter.encode(tag, value);
  }

  public static byte[] concat(byte[]... parts) {
    return ByteArrays.concat(parts);
  }

  /** Unsigned fixed-width encoding of a BigInteger (big-endian, zero-padded or trimmed). */
  public static byte[] fixed(BigInteger value, int length) {
    return ByteArrays.unsignedFixed(value, length);
  }

  public static byte[] copyOf(byte[] value) {
    return ByteArrays.copyOfNullable(value);
  }
}
