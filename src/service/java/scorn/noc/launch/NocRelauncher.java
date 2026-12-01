package scorn.noc.launch;

import cpw.mods.modlauncher.Launcher;
import cpw.mods.modlauncher.api.IEnvironment;
import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.nio.charset.Charset;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Fallback Layer 1 relauncher that re-spawns the current JVM with noc_stage1.dll
 * attached via -agentpath (Agent_OnLoad) at the very front of the argument list.
 */
final class NocRelauncher {
    private static final Logger LOGGER = LoggerFactory.getLogger(NocRelauncher.class);
    private static final int COMMAND_LINE_FALLBACK_THRESHOLD = 16000;

    private NocRelauncher() {}

    static String policy() {
        return System.getProperty("noc.relaunchPolicy", "auto").trim().toLowerCase(Locale.ROOT);
    }

    static boolean alreadyRelaunched() {
        return Boolean.parseBoolean(System.getProperty("noc.relaunched", "false")) || EarlyBridge.isAgentBoot();
    }

    static boolean isDedicatedServer() {
        Optional<String> target = Optional.ofNullable(Launcher.INSTANCE)
                .map(Launcher::environment)
                .flatMap(env -> env.getProperty(IEnvironment.Keys.LAUNCHTARGET.get()));
        if (target.isPresent()) {
            String value = target.get().toLowerCase(Locale.ROOT);
            if (value.contains("server")) {
                return true;
            }
            if (value.contains("client")) {
                return false;
            }
        }
        String[] args = readModLauncherArguments();
        if (args != null) {
            for (int i = 0; i < args.length; i++) {
                String arg = args[i];
                if ("--launchTarget".equals(arg) && i + 1 < args.length) {
                    String value = args[i + 1].toLowerCase(Locale.ROOT);
                    if (value.contains("server")) return true;
                    if (value.contains("client")) return false;
                } else if (arg != null && arg.startsWith("--launchTarget=")) {
                    String value = arg.substring("--launchTarget=".length()).toLowerCase(Locale.ROOT);
                    if (value.contains("server")) return true;
                    if (value.contains("client")) return false;
                }
            }
        }
        String sunCmd = System.getProperty("sun.java.command", "").toLowerCase(Locale.ROOT);
        return sunCmd.contains("forgeserver") || sunCmd.contains("forgegametestserver");
    }

    static boolean relaunchAllowedForDist() {
        return !isDedicatedServer() || Boolean.parseBoolean(System.getProperty("noc.relaunchServer", "true"));
    }

    static boolean hasCompetingAgentArgs() {
        List<String> inputArgs = ManagementFactory.getRuntimeMXBean().getInputArguments();
        for (String arg : inputArgs) {
            String lower = arg.toLowerCase(Locale.ROOT);
            if (lower.startsWith("-javaagent:")
                    || lower.startsWith("-agentlib:")
                    || lower.startsWith("-agentpath:")) {
                return true;
            }
        }
        return false;
    }

    static String preNativeReason(String source) {
        String activePolicy = policy();
        if ("never".equals(activePolicy) || alreadyRelaunched() || !relaunchAllowedForDist()) {
            return null;
        }
        if ("always".equals(activePolicy)) {
            return "policy-always";
        }
        if (!"immediate-window".equals(source) && !"transformer-discovery".equals(source)) {
            return "entry-" + (source == null || source.isEmpty() ? "unknown" : source);
        }
        if (hasCompetingAgentArgs()) {
            return "competing-jvm-agent";
        }
        return null;
    }

    static String postGuardReason(int anomalyFlags) {
        if (anomalyFlags == 0 || "never".equals(policy()) || alreadyRelaunched() || !relaunchAllowedForDist()) {
            return null;
        }
        return "native-anomaly-" + anomalyFlags;
    }

    static void relaunchAndWaitOrExit(Path gameDirectory, String stage1Name, String reason) {
        boolean waitChild = Boolean.parseBoolean(System.getProperty("noc.relaunchWait", "true"));
        try {
            Path resolvedGameDir = gameDirectory != null ? gameDirectory : Path.of("").toAbsolutePath().normalize();
            Path stage1Path = NocModLocator.ensureVerifiedStage1LoadedForCli(resolvedGameDir, stage1Name);
            String[] rawArgs = EarlyBridge.readRawCommandLineArgs();
            List<String> command = buildChildCommand(resolvedGameDir, stage1Path, rawArgs);
            LOGGER.warn("Nocturne Layer 1 relaunching with -agentpath reason={} server={} wait={}",
                    reason, isDedicatedServer(), waitChild);

            ProcessBuilder builder = new ProcessBuilder(command);
            if (waitChild) {
                builder.inheritIO();
            } else {
                builder.redirectInput(ProcessBuilder.Redirect.DISCARD);
                builder.redirectOutput(ProcessBuilder.Redirect.INHERIT);
                builder.redirectError(ProcessBuilder.Redirect.INHERIT);
            }
            Process child = builder.start();
            if (!waitChild) {
                System.exit(0);
                return;
            }
            EarlyBridge.bindRelaunchChildLifetime(child.pid());
            boolean interrupted = false;
            while (true) {
                try {
                    int exitCode = child.waitFor();
                    if (interrupted) {
                        Thread.currentThread().interrupt();
                    }
                    System.exit(exitCode);
                    return;
                } catch (InterruptedException ignored) {
                    interrupted = true;
                }
            }
        } catch (LinkageError | Exception error) {
            throw new IllegalStateException("Nocturne Layer 1 relaunch failed (" + reason + ")", error);
        }
    }

    private static List<String> buildChildCommand(Path gameDirectory, Path stage1Path, String[] rawArgs)
            throws IOException {
        String javaExe = ProcessHandle.current().info().command()
                .orElseGet(() -> Path.of(System.getProperty("java.home"), "bin", "java.exe").toString());
        String agentArg = "-agentpath:" + stage1Path.toAbsolutePath().normalize();

        List<String> directTokens = extractVerbatimChildTokens(gameDirectory, rawArgs);
        if (directTokens != null) {
            List<String> command = new ArrayList<>(directTokens.size() + 3);
            command.add(javaExe);
            command.add(agentArg);
            command.add("-Dnoc.relaunched=true");
            command.addAll(directTokens);
            return command;
        }

        List<String> fallbackArgs = reconstructExpandedArgs();
        List<String> command = new ArrayList<>();
        command.add(javaExe);
        command.add(agentArg);
        command.add("-Dnoc.relaunched=true");
        int approxLen = agentArg.length() + 32;
        for (String token : fallbackArgs) {
            approxLen += token.length() + 3;
        }
        if (approxLen > COMMAND_LINE_FALLBACK_THRESHOLD) {
            Path argDir = gameDirectory.resolve("noc-native");
            Files.createDirectories(argDir);
            Path argFile = Files.createTempFile(argDir, "noc-relaunch-", ".args");
            argFile.toFile().deleteOnExit();
            StringBuilder body = new StringBuilder();
            for (String token : fallbackArgs) {
                body.append(quoteJavaArgFileToken(token)).append('\n');
            }
            Files.writeString(argFile, body.toString(), Charset.defaultCharset());
            command.add("@" + argFile.toAbsolutePath().normalize());
        } else {
            command.addAll(fallbackArgs);
        }
        return command;
    }

    private static List<String> extractVerbatimChildTokens(Path gameDirectory, String[] rawArgs) {
        if (rawArgs == null || rawArgs.length <= 1) {
            return null;
        }
        Path cwd = Path.of("").toAbsolutePath().normalize();
        List<String> tokens = new ArrayList<>(rawArgs.length - 1);
        for (int i = 1; i < rawArgs.length; i++) {
            String token = rawArgs[i];
            if (token == null || token.isEmpty()) {
                continue;
            }
            if (isOwnedRelaunchOption(token)) {
                continue;
            }
            if (token.startsWith("@") && token.length() > 1) {
                String ref = token.substring(1);
                Path candidate = Path.of(ref);
                if (!candidate.isAbsolute()) {
                    Path underCwd = cwd.resolve(ref).normalize();
                    Path underGame = gameDirectory.resolve(ref).normalize();
                    if (!Files.isRegularFile(underCwd) && !Files.isRegularFile(underGame)) {
                        return null;
                    }
                } else if (!Files.isRegularFile(candidate)) {
                    return null;
                }
            }
            tokens.add(token);
        }
        return tokens.isEmpty() ? null : tokens;
    }

    private static List<String> reconstructExpandedArgs() {
        List<String> args = new ArrayList<>();
        for (String jvmArg : ManagementFactory.getRuntimeMXBean().getInputArguments()) {
            if (!isOwnedRelaunchOption(jvmArg)) {
                args.add(jvmArg);
            }
        }
        String cp = System.getProperty("java.class.path", "");
        if (!cp.isEmpty()) {
            args.add("-cp");
            args.add(cp);
        }
        String sunCmd = System.getProperty("sun.java.command", "").trim();
        if (sunCmd.isEmpty()) {
            throw new IllegalStateException("Missing sun.java.command for relaunch fallback");
        }
        int split = sunCmd.indexOf(' ');
        String mainClass = split < 0 ? sunCmd : sunCmd.substring(0, split);
        args.add(mainClass);

        String[] handlerArgs = readModLauncherArguments();
        if (handlerArgs != null) {
            for (String gameArg : handlerArgs) {
                args.add(gameArg);
            }
        } else if (split >= 0) {
            for (String token : sunCmd.substring(split + 1).trim().split("\\s+")) {
                if (!token.isEmpty()) {
                    args.add(token);
                }
            }
        }
        return args;
    }

    private static String[] readModLauncherArguments() {
        try {
            if (Launcher.INSTANCE == null) {
                return null;
            }
            var handlerField = Launcher.class.getDeclaredField("argumentHandler");
            handlerField.setAccessible(true);
            Object handler = handlerField.get(Launcher.INSTANCE);
            if (handler == null) {
                return null;
            }
            var argsField = handler.getClass().getDeclaredField("args");
            argsField.setAccessible(true);
            Object value = argsField.get(handler);
            return value instanceof String[] arr ? arr : null;
        } catch (ReflectiveOperationException | RuntimeException ignored) {
            return null;
        }
    }

    private static boolean isOwnedRelaunchOption(String token) {
        if (token.startsWith("-Dnoc.relaunched=")) {
            return true;
        }
        String lower = token.toLowerCase(Locale.ROOT);
        return lower.startsWith("-agentpath:") && lower.contains("noc_stage1");
    }

    private static String quoteJavaArgFileToken(String value) {
        StringBuilder sb = new StringBuilder(value.length() + 4);
        sb.append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '\\' -> sb.append("\\\\");
                case '"' -> sb.append("\\\"");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                case '\f' -> sb.append("\\f");
                default -> sb.append(c);
            }
        }
        sb.append('"');
        return sb.toString();
    }
}
