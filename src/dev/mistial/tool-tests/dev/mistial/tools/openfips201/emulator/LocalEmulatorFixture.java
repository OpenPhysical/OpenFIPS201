// SPDX-License-Identifier: GPL-2.0-or-later
package dev.mistial.tools.openfips201.emulator;

import apdu4j.core.BIBO;
import dev.mistial.tools.openfips201.common.CardTarget;
import java.util.UUID;
import javacard.framework.AID;
import pro.javacard.engine.JavaCardEngine;
import pro.javacard.engine.globalplatform.SCPConfig;

/** Self-contained in-process JavaCardEngine test fixture with no external relay dependency. */
public final class LocalEmulatorFixture implements AutoCloseable {
  private final String id;
  private final JavaCardEngine engine;
  private boolean closed;

  private LocalEmulatorFixture(String id, JavaCardEngine engine) {
    this.id = id;
    this.engine = engine;
  }

  public static LocalEmulatorFixture start(byte[] master, EmulatedApplet... applets) {
    EmulatedApplet[] toLoad =
        applets.length == 0 ? new EmulatedApplet[] {EmulatedApplet.PIV} : applets;
    JavaCardEngine engine =
        new JavaCardEngine.Builder().withSCP(new SCPConfig.SCP03(master.clone(), false)).build();
    for (EmulatedApplet applet : toLoad) {
      byte[] pkg = applet.packageAid();
      byte[] aid = applet.appletAid();
      engine.loadApplet(
          new AID(pkg, (short) 0, (byte) pkg.length),
          new AID(aid, (short) 0, (byte) aid.length),
          applet.appletClass);
    }
    String id = UUID.randomUUID().toString();
    LocalEmulatorFixture fixture = new LocalEmulatorFixture(id, engine);
    CardTarget.registerInProcessEmulator(id, fixture::openBibo);
    return fixture;
  }

  public BIBO openBibo() {
    if (closed) {
      throw new IllegalStateException("LocalEmulatorFixture is closed: " + id);
    }
    return engine.connect("*", true);
  }

  public String targetString() {
    return "emulator:" + id;
  }

  public CardTarget target() {
    return CardTarget.parse(targetString());
  }

  @Override
  public void close() {
    if (closed) return;
    closed = true;
    CardTarget.unregisterInProcessEmulator(id);
  }
}
