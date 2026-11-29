// SPDX-License-Identifier: GPL-2.0-or-later
package com.makina.security.openfips201;

import apdu4j.core.BIBO;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.Deque;
import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import pro.javacard.engine.JavaCardEngine;

/**
 * Enters a {@link JavaCardEngine} thread context with a selected applet context active so white-box
 * tests can allocate {@code CLEAR_ON_DESELECT} transient arrays under JCRE 3.0.5 Section 5.1.2.
 */
final class TestAppletContext {
  private static final byte[] DUMMY_AID_BYTES = {(byte) 0xF0, 0x00, 0x00, 0x00, 0x01, 0x01};
  private static final AID DUMMY_AID =
      new AID(DUMMY_AID_BYTES, (short) 0, (byte) DUMMY_AID_BYTES.length);

  private TestAppletContext() {}

  public static final class DummyApplet extends Applet {
    public static void install(byte[] bArray, short bOffset, byte bLength) {
      new DummyApplet().register();
    }

    @Override
    public void process(APDU apdu) {}
  }

  @SuppressWarnings("unchecked")
  static AutoCloseable enter(JavaCardEngine engine) throws Exception {
    if (engine.getApplet(DUMMY_AID) == null) {
      engine.installApplet(DUMMY_AID, DummyApplet.class);
    }
    try (BIBO session = engine.connect()) {
      byte[] select = new byte[5 + DUMMY_AID_BYTES.length];
      select[1] = (byte) 0xA4;
      select[2] = 0x04;
      select[4] = (byte) DUMMY_AID_BYTES.length;
      System.arraycopy(DUMMY_AID_BYTES, 0, select, 5, DUMMY_AID_BYTES.length);
      byte[] resp = session.transceive(select);
      int sw =
          resp.length >= 2
              ? (((resp[resp.length - 2] & 0xFF) << 8) | (resp[resp.length - 1] & 0xFF))
              : 0;
      if (sw != 0x9000) {
        throw new IllegalStateException(
            String.format("Unable to select white-box test applet: SW=%04X", sw));
      }
    }
    Field selectedField = findField(engine.getClass(), "selected");
    Object selected = selectedField.get(engine);
    Field stackField = findField(engine.getClass(), "contextStack");
    Deque<Object> stack = (Deque<Object>) stackField.get(engine);
    Method asCurrent = engine.getClass().getMethod("asCurrent");
    asCurrent.setAccessible(true);
    AutoCloseable current = (AutoCloseable) asCurrent.invoke(engine);
    stack.push(selected);
    return () -> {
      try {
        if (!stack.isEmpty() && stack.peek() == selected) {
          stack.pop();
        }
      } finally {
        current.close();
      }
    };
  }

  private static Field findField(Class<?> type, String name) throws NoSuchFieldException {
    for (Class<?> c = type; c != null; c = c.getSuperclass()) {
      try {
        Field f = c.getDeclaredField(name);
        f.setAccessible(true);
        return f;
      } catch (NoSuchFieldException ignored) {
        // Check superclass.
      }
    }
    throw new NoSuchFieldException(name);
  }
}
