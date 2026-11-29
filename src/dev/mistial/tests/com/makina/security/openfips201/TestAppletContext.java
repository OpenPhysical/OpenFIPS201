// SPDX-License-Identifier: GPL-2.0-or-later
package com.makina.security.openfips201;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.Deque;
import pro.javacard.engine.JavaCardEngine;

/**
 * Enters a {@link JavaCardEngine} thread context with a selected applet context active so white-box
 * tests can allocate {@code CLEAR_ON_DESELECT} transient arrays under JCRE 3.0.5 Section 5.1.2
 * without opening a competing {@code engine.connect()} session.
 */
final class TestAppletContext {
  private TestAppletContext() {}

  @SuppressWarnings("unchecked")
  static AutoCloseable enter(JavaCardEngine engine) throws Exception {
    Field selectedField = findField(engine.getClass(), "selected");
    Object previousSelected = selectedField.get(engine);
    Object activeSelected = previousSelected;
    boolean restoreSelected = false;
    if (activeSelected == null) {
      Field gpField = findField(engine.getClass(), "globalPlatform");
      Object gp = gpField.get(engine);
      activeSelected = gp.getClass().getMethod("isd").invoke(gp);
      selectedField.set(engine, activeSelected);
      restoreSelected = true;
    }
    final Object pushed = activeSelected;
    final boolean shouldRestore = restoreSelected;
    Field stackField = findField(engine.getClass(), "contextStack");
    Deque<Object> stack = (Deque<Object>) stackField.get(engine);
    Method asCurrent = engine.getClass().getMethod("asCurrent");
    asCurrent.setAccessible(true);
    AutoCloseable current = (AutoCloseable) asCurrent.invoke(engine);
    stack.push(pushed);
    return () -> {
      try {
        if (!stack.isEmpty() && stack.peek() == pushed) {
          stack.pop();
        }
        if (shouldRestore) {
          selectedField.set(engine, previousSelected);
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
