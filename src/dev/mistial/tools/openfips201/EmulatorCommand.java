// SPDX-License-Identifier: GPL-2.0-or-later
package dev.mistial.tools.openfips201;

import dev.mistial.tools.openfips201.common.HexUtil;
import dev.mistial.tools.openfips201.emulator.EmulatedApplet;
import dev.mistial.tools.openfips201.emulator.SignalREmulatorClient;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import pro.javacard.gp.keys.PlaintextKeys;

/** SignalR-backed jCardEngine server commands. */
@Command(
    name = "emulator",
    mixinStandardHelpOptions = true,
    description = "Run the applet in the local SignalR emulator.",
    subcommands = EmulatorCommand.Serve.class)
final class EmulatorCommand implements Callable<Integer> {
  @Override
  public Integer call() {
    CommandLine.usage(this, System.err);
    return 2;
  }

  @Command(
      name = "serve",
      mixinStandardHelpOptions = true,
      description = "Serve an emulator over SignalR.")
  static final class Serve implements Callable<Integer> {
    @Option(names = "--endpoint", required = true)
    String endpoint;

    @Option(names = "--scp03-key", description = "SCP03 master key hex; defaults to GP test key.")
    String scp03Key;

    @Option(
        names = "--applet",
        defaultValue = "piv",
        description = "Applet package to register: piv (OpenFIPS201) or sam (Issuer SAM).")
    String applet;

    @Override
    public Integer call() throws Exception {
      byte[] key = scp03Key == null ? PlaintextKeys.DEFAULT_KEY() : HexUtil.parse(scp03Key);
      final EmulatedApplet emulated = EmulatedApplet.named(applet);
      try (SignalREmulatorClient server = new SignalREmulatorClient(key, emulated)) {
        server.run(
            endpoint,
            bound -> {
              System.out.println(
                  "OpenFIPS201 emulator ("
                      + applet.toLowerCase(java.util.Locale.ROOT)
                      + ") serving on "
                      + bound);
              Runtime.getRuntime().addShutdownHook(new Thread(server::stop));
            });
      }
      return 0;
    }
  }
}
