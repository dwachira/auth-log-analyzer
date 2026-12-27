package authlog;

import java.io.IOException;
import java.io.PrintStream;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.format.DateTimeFormatter;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/** Prints the console summary and writes the CSV files used by the Power BI dashboard. */
public final class Report {

    static final DateTimeFormatter TS = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    private static final DateTimeFormatter SHORT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm");

    private Report() {
    }

    /** Alert ids are stable for a given input, A-0001 being the earliest. */
    public static String alertId(int index) {
        return String.format("A-%04d", index + 1);
    }

    public static void printSummary(PrintStream out, List<String> files, List<AuthEvent> events, List<Alert> alerts) {
        long failures = events.stream().filter(AuthEvent::failed).count();
        long ips = events.stream().map(AuthEvent::sourceIp).distinct().count();
        out.println("Auth log analysis");
        out.printf("  Files        %s%n", String.join(", ", files));
        out.printf("  Events       %d (%d failed, %d successful)%n", events.size(), failures, events.size() - failures);
        if (!events.isEmpty()) {
            var first = events.stream().map(AuthEvent::time).min(Comparator.naturalOrder()).orElseThrow();
            var last = events.stream().map(AuthEvent::time).max(Comparator.naturalOrder()).orElseThrow();
            out.printf("  Time range   %s to %s%n", first.format(SHORT), last.format(SHORT));
        }
        out.printf("  Source IPs   %d%n", ips);
        out.println();

        Map<Alert.Severity, Long> bySeverity = new EnumMap<>(Alert.Severity.class);
        for (Alert.Severity s : Alert.Severity.values()) {
            bySeverity.put(s, alerts.stream().filter(a -> a.severity() == s).count());
        }
        out.printf("Alerts         %d (high %d, medium %d, low %d)%n", alerts.size(),
                bySeverity.get(Alert.Severity.HIGH), bySeverity.get(Alert.Severity.MEDIUM),
                bySeverity.get(Alert.Severity.LOW));
        if (alerts.isEmpty()) {
            return;
        }
        out.printf("  %-7s %-7s %-23s %-16s %-12s %-17s %6s%n",
                "ID", "LEVEL", "TYPE", "SOURCE IP", "USER", "FIRST SEEN", "EVENTS");
        for (int i = 0; i < alerts.size(); i++) {
            Alert a = alerts.get(i);
            out.printf("  %-7s %-7s %-23s %-16s %-12s %-17s %6d%n",
                    alertId(i), a.severity(), a.type(), a.sourceIp(), truncate(a.user(), 12),
                    a.firstSeen().format(SHORT), a.eventCount());
        }
        out.println();
        Map<String, Long> topFailing = events.stream().filter(AuthEvent::failed)
                .collect(Collectors.groupingBy(AuthEvent::sourceIp, Collectors.counting()));
        out.println("Top failing source IPs");
        topFailing.entrySet().stream()
                .sorted(Map.Entry.<String, Long>comparingByValue().reversed().thenComparing(Map.Entry.comparingByKey()))
                .limit(5)
                .forEach(e -> out.printf("  %-16s %d%n", e.getKey(), e.getValue()));
    }

    public static void writeEvents(Path file, List<AuthEvent> events) throws IOException {
        try (Writer w = Files.newBufferedWriter(file, StandardCharsets.UTF_8)) {
            w.write("timestamp,host,source,user,source_ip,outcome,method\n");
            for (AuthEvent e : events) {
                w.write(Csv.join(e.time().format(TS), e.host(), e.source(), e.user(), e.sourceIp(),
                        e.outcome(), e.method()));
                w.write('\n');
            }
        }
    }

    public static void writeAlerts(Path file, List<Alert> alerts) throws IOException {
        try (Writer w = Files.newBufferedWriter(file, StandardCharsets.UTF_8)) {
            w.write("alert_id,type,severity,source_ip,user,first_seen,last_seen,event_count,distinct_users,description\n");
            for (int i = 0; i < alerts.size(); i++) {
                Alert a = alerts.get(i);
                w.write(Csv.join(alertId(i), a.type(), a.severity(), a.sourceIp(), a.user(),
                        a.firstSeen().format(TS), a.lastSeen().format(TS), a.eventCount(),
                        a.distinctUsers(), a.description()));
                w.write('\n');
            }
        }
    }

    private static String truncate(String s, int max) {
        return s.length() <= max ? s : s.substring(0, max - 1) + "~";
    }
}
