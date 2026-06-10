// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright: (c) 2026 OpenPhysical
package dev.mistial.tools.openfips201.attestation;

final class F9Profile {
  final byte[] publicPoint;
  final byte[] privateScalar;
  final byte[] subjectDer;
  final byte[] validityDer;

  F9Profile(byte[] publicPoint, byte[] privateScalar, byte[] subjectDer, byte[] validityDer) {
    this.publicPoint = publicPoint;
    this.privateScalar = privateScalar;
    this.subjectDer = subjectDer;
    this.validityDer = validityDer;
  }

  void clearPrivateScalarCopy() {
    AttestationSupport.clear(privateScalar);
  }
}
