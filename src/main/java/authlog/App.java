package authlog;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Year;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;

/** Command line entry point. Run with --help for usage. */
public final class App {

    static final String USAGE = """
            Usage: java -jar auth-log-analyzer.jar [options] <log file>...

            Reads Linux SSH auth logs and Windows Security event CSV exports,
            then reports brute force, password spraying and suspicious logins.

            Options
              --format auto|linux|windows   File format (default auto, .csv means windows)
              --year YYYY                   Year for syslog timestamps (default this year)
              --out DIR                     Write events.csv and alerts.csv to DIR
              --bf-threshold N              Failures from one IP that count as brute force (default 10)
              --bf-window DURATION          Window for brute force, e.g. 10m (default 10m)
              --spray-users N               Accounts tried from one IP that count as spraying (default 5)
              --spray-window DURATION       Window for spraying (default 30m)
              --saf-failures N              Failures before a success that make it suspicious (default 5)
              --saf-window DURATION         Look-back for those failures (default 30m)
              --business-hours HH-HH        Working day for off-hours alerts (default 06-20)
              --fail-on-high                Exit with code 3 when any HIGH alert is raised
              --help                        Show this help

            Durations take s, m or h, for example 90s, 15m or 2h.
            """;

    private App() {
    }

    public static void main(String[] args) {
        System.exit(run(args, System.out, System.err));
    }

    static int run(String[] args, PrintStream out, PrintStream err) {
        try {
            Options opt = Options.parse(args);
            if (opt.help) {
                out.print(USAGE);
                return 0;
            }
            List<AuthEvent> events = new ArrayList<>();
            List<String> names = new ArrayList<>();
            for (Path file : opt.files) {
                events.addAll(read(file, opt));
                names.add(file.getFileName().toString());
            }
            events.sort(Comparator.comparing(AuthEvent::time));
            List<Alert> alerts = new Detector(opt.config()).detect(events);
            Report.printSummary(out, names, events, alerts);
            if (opt.outDir != null) {
                Files.createDirectories(opt.outDir);
                Report.writeEvents(opt.outDir.resolve("events.csv"), events);
                Report.writeAlerts(opt.outDir.resolve("alerts.csv"), alerts);
                out.printf("%nWrote %s and %s%n", opt.outDir.resolve("events.csv"), opt.outDir.resolve("alerts.csv"));
            }
            boolean high = alerts.stream().anyMatch(a -> a.severity() == Alert.Severity.HIGH);
            return opt.failOnHigh && high ? 3 : 0;
        } catch (IllegalArgumentException e) {
            err.println("Error. " + e.getMessage());
            err.println();
            err.print(USAGE);
            return 1;
        } catch (IOException e) {
            err.println("Error. " + e.getMessage());
            return 1;
        }
    }

    private static List<AuthEvent> read(Path file, Options opt) throws IOException {
        if (!Files.isReadable(file)) {
            throw new IOException("Cannot read " + file);
        }
        String format = opt.format;
        if (format.equals("auto")) {
            format = file.toString().toLowerCase(Locale.ROOT).endsWith(".csv") ? "windows" : "linux";
        }
        LogParser parser = format.equals("windows") ? new WindowsEventCsvParser() : new LinuxAuthLogParser(opt.year);
        try (BufferedReader reader = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            return parser.parse(reader);
        }
    }

    /** Parsed command line. */
    static final class Options {
        String format = "auto";
        int year = Year.now().getValue();
        Path outDir;
        boolean failOnHigh;
        boolean help;
        List<Path> files = new ArrayList<>();
        Detector.Config d = Detector.Config.defaults();
        int bfThreshold = d.bruteForceThreshold();
        Duration bfWindow = d.bruteForceWindow();
        int sprayUsers = d.sprayUsers();
        Duration sprayWindow = d.sprayWindow();
        int safFailures = d.safFailures();
        Duration safWindow = d.safWindow();
        int businessStart = d.businessStart();
        int businessEnd = d.businessEnd();

        Detector.Config config() {
            return new Detector.Config(bfThreshold, bfWindow, sprayUsers, sprayWindow,
                    safFailures, safWindow, businessStart, businessEnd);
        }

        static Options parse(String[] args) {
            Options o = new Options();
            for (int i = 0; i < args.length; i++) {
                String a = args[i];
                switch (a) {
                    case "--help", "-h" -> o.help = true;
                    case "--fail-on-high" -> o.failOnHigh = true;
                    case "--format" -> {
                        o.format = value(args, ++i, a);
                        if (!List.of("auto", "linux", "windows").contains(o.format)) {
                            throw new IllegalArgumentException("--format must be auto, linux or windows");
                        }
                    }
                    case "--year" -> o.year = positive(value(args, ++i, a), a);
                    case "--out" -> o.outDir = Path.of(value(args, ++i, a));
                    case "--bf-threshold" -> o.bfThreshold = positive(value(args, ++i, a), a);
                    case "--bf-window" -> o.bfWindow = duration(value(args, ++i, a), a);
                    case "--spray-users" -> o.sprayUsers = positive(value(args, ++i, a), a);
                    case "--spray-window" -> o.sprayWindow = duration(value(args, ++i, a), a);
                    case "--saf-failures" -> o.safFailures = positive(value(args, ++i, a), a);
                    case "--saf-window" -> o.safWindow = duration(value(args, ++i, a), a);
                    case "--business-hours" -> {
                        String v = value(args, ++i, a);
                        String[] parts = v.split("-");
                        if (parts.length != 2) {
                            throw new IllegalArgumentException("--business-hours takes HH-HH, for example 07-19");
                        }
                        o.businessStart = hour(parts[0], a);
                        o.businessEnd = hour(parts[1], a);
                        if (o.businessStart >= o.businessEnd) {
                            throw new IllegalArgumentException("--business-hours must start before it ends");
                        }
                    }
                    default -> {
                        if (a.startsWith("--")) {
                            throw new IllegalArgumentException("Unknown option " + a);
                        }
                        o.files.add(Path.of(a));
                    }
                }
            }
            if (!o.help && o.files.isEmpty()) {
                throw new IllegalArgumentException("Give at least one log file");
            }
            return o;
        }

        private static String value(String[] args, int i, String option) {
            if (i >= args.length) {
                throw new IllegalArgumentException(option + " needs a value");
            }
            return args[i];
        }

        private static int positive(String v, String option) {
            try {
                int n = Integer.parseInt(v);
                if (n <= 0) {
                    throw new NumberFormatException();
                }
                return n;
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException(option + " takes a positive whole number");
            }
        }

        private static int hour(String v, String option) {
            try {
                int h = Integer.parseInt(v);
                if (h < 0 || h > 24) {
                    throw new NumberFormatException();
                }
                return h;
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException(option + " takes hours from 00 to 24");
            }
        }

        static Duration duration(String v, String option) {
            if (v.matches("\\d+[smh]")) {
                long n = Long.parseLong(v.substring(0, v.length() - 1));
                if (n > 0) {
                    return switch (v.charAt(v.length() - 1)) {
                        case 's' -> Duration.ofSeconds(n);
                        case 'm' -> Duration.ofMinutes(n);
                        default -> Duration.ofHours(n);
                    };
                }
            }
            throw new IllegalArgumentException(option + " takes a duration such as 90s, 15m or 2h");
        }
    }
}
