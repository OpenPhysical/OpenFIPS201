// SPDX-License-Identifier: GPL-2.0-or-later
package com.makina.security.openfips201;

import static org.junit.jupiter.api.Assertions.*;

import java.lang.reflect.Method;
import org.globalplatform.CVM;
import org.globalplatform.GPSystem;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import pro.javacard.engine.JavaCardEngine;

/** Management authentication belongs to one verified transport context, not to the relay. */
class AdministrativeAuthorizationContextTest {
  private AutoCloseable context;
  private MockedStatic<GPSystem> gp;
  private PIVSecurityProvider provider;

  @BeforeEach
  void setup() throws Exception {
    JavaCardEngine engine = JavaCardEngine.create();
    Method current = engine.getClass().getMethod("asCurrent");
    current.setAccessible(true);
    context = (AutoCloseable) current.invoke(engine);
    gp = Mockito.mockStatic(GPSystem.class);
    CVM cvm = Mockito.mock(CVM.class);
    gp.when(() -> GPSystem.getCVM(GPSystem.CVM_GLOBAL_PIN)).thenReturn(cvm);
    provider = new PIVSecurityProvider(new PIVCrypto(), null);
  }

  @AfterEach
  void cleanup() throws Exception {
    gp.close();
    context.close();
  }

  @Test
  void everyProtectionTransitionRevokesAuthentication() {
    byte[] kinds = {
      ChainBuffer.PROTECTION_PLAIN, ChainBuffer.PROTECTION_PIV_SM, ChainBuffer.PROTECTION_SCP
    };
    for (byte source : kinds) {
      for (byte destination : kinds) {
        provider.bindAdministrativeProtection(source);
        provider.setAuthenticatedKey((byte) 0x9B);
        assertEquals(source != destination, provider.bindAdministrativeProtection(destination));
        assertEquals(source == destination, provider.checkAccessModeAdmin((byte) 0x9B));
      }
    }
  }

  @Test
  void physicalInterfaceChangesRevokeAuthenticationAndDoNotReviveIt() {
    provider.setAuthenticatedKey((byte) 0x9B);
    assertTrue(provider.bindAdministrativeInterface(true));
    assertFalse(provider.checkAccessModeAdmin((byte) 0x9B));
    provider.bindAdministrativeInterface(false);
    assertFalse(provider.checkAccessModeAdmin((byte) 0x9B));
  }

  @Test
  void sameInterfaceAndPlaintextAuthenticationRemainUsable() {
    provider.bindAdministrativeProtection(ChainBuffer.PROTECTION_PLAIN);
    provider.setAuthenticatedKey((byte) 0x9B);
    assertFalse(provider.bindAdministrativeInterface(false));
    assertFalse(provider.bindAdministrativeProtection(ChainBuffer.PROTECTION_PLAIN));
    assertTrue(provider.checkAccessModeAdmin((byte) 0x9B));
  }

  @Test
  void managementTransitionPreservesOrdinaryPinValidationAndRetryBudget() {
    byte[] pin = {1, 2, 3, 4, 5, 6, (byte) 0xFF, (byte) 0xFF};
    provider.updatePIN(PIV.ID_CVM_LOCAL_PIN, pin, (short) 0, (byte) 8, (byte) 0);
    PIVPIN local = provider.getPIN(PIV.ID_CVM_LOCAL_PIN);
    assertTrue(local.check(pin, (short) 0, (byte) 8));
    byte retries = local.getTriesRemaining();
    provider.setAuthenticatedKey((byte) 0x9B);
    provider.bindAdministrativeProtection(ChainBuffer.PROTECTION_PIV_SM);
    assertTrue(local.isValidated());
    assertEquals(retries, local.getTriesRemaining());
    assertFalse(provider.checkAccessModeAdmin((byte) 0x9B));
  }
}
