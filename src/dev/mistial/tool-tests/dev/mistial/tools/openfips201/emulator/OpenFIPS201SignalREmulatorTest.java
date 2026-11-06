// SPDX-License-Identifier: GPL-2.0-or-later
package dev.mistial.tools.openfips201.emulator;

import static org.junit.jupiter.api.Assertions.*;

import apdu4j.core.BIBOException;
import apdu4j.core.CommandAPDU;
import dev.mistial.tools.openfips201.applet.AppletInstallRequest;
import dev.mistial.tools.openfips201.applet.AppletInstallService;
import dev.mistial.tools.openfips201.common.*;
import java.nio.file.Paths;
import java.util.EnumSet;
import org.junit.jupiter.api.Test;
import pro.javacard.gp.GPSecureChannelVersion;
import pro.javacard.gp.GPSession;
import pro.javacard.gp.keys.PlaintextKeys;

@org.junit.jupiter.api.Tag("transport-integration")
@org.junit.jupiter.api.Timeout(value = 120, unit = java.util.concurrent.TimeUnit.SECONDS)
class OpenFIPS201SignalREmulatorTest {
  @Test
  void installsAndUsesScp03ThroughActualTlsRelayThenRetiresResetSession() throws Exception {
    try (SignalREmulatorFixture fixture =
        SignalREmulatorFixture.start(PlaintextKeys.DEFAULT_KEY())) {
      install(fixture);
      try (SignalRBibo card = new SignalRBibo(fixture.endpoint(), 10000)) {
        assertTrue(card.control("getAtr").length > 0);
        GPSession gp =
            GPSession.connect(card, new pro.javacard.capfile.AID(GlobalPlatformSession.PIV_AID));
        PlaintextKeys keys = PlaintextKeys.fromMasterKey(PlaintextKeys.DEFAULT_KEY());
        keys.setVersion(0);
        gp.openSecureChannel(
            keys,
            new GPSecureChannelVersion(GPSecureChannelVersion.SCP.SCP03, 0),
            null,
            EnumSet.of(GPSession.APDUMode.MAC, GPSession.APDUMode.ENC));
        assertEquals(
            0x6A82,
            gp.transmit(new CommandAPDU(0, 0xCB, 0x3F, 0xFF, new byte[] {0x5C, 1, 0x7E}, 256))
                .getSW());
        assertEquals(0, card.control("reset").length);
        assertThrows(BIBOException.class, () -> card.transceive(new byte[] {0, 0, 0, 0}));
      }
      try (SignalRBibo fresh = new SignalRBibo(fixture.endpoint(), 10000)) {
        assertTrue(fresh.control("getAtr").length > 0);
      }
    }
  }

  @Test
  void isolatesTwoSimultaneousEmulators() throws Exception {
    try (SignalREmulatorFixture first = SignalREmulatorFixture.start(PlaintextKeys.DEFAULT_KEY());
        SignalREmulatorFixture second = SignalREmulatorFixture.start(PlaintextKeys.DEFAULT_KEY())) {
      assertNotEquals(first.endpoint(), second.endpoint());
      install(first);
      try (SignalRBibo card = new SignalRBibo(second.endpoint(), 10000)) {
        byte[] command = new CommandAPDU(0, 0xA4, 4, 0, GlobalPlatformSession.PIV_AID).getBytes();
        assertNotEquals(0x9000, new apdu4j.core.ResponseAPDU(card.transceive(command)).getSW());
      }
    }
  }

  private static void install(SignalREmulatorFixture fixture) throws Exception {
    AppletInstallRequest request = new AppletInstallRequest();
    request.capPath = Paths.get(System.getProperty("cap.path"));
    request.packageAid = "A00000030800001000";
    request.appletAid = "A000000308000010000100";
    request.instanceAid = request.appletAid;
    request.loadCap = false;
    request.deleteExisting = false;
    try (GlobalPlatformSession session =
        GlobalPlatformSession.open(
            fixture.target(), GlobalPlatformSession.ISD_AID, ScpConfig.defaultTestScp03())) {
      new AppletInstallService().install(session, request);
    }
  }
}
