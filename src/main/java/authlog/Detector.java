package authlog;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.Collectors;

/** Applies the detection rules to a set of authentication events. */
public final class Detector {

    /**
     * Rule settings.
     *
     * @param bruteForceThreshold failures from one address within the window that raise an alert
     * @param bruteForceWindow    window for counting those failures
     * @param sprayUsers          distinct account names tried from one address that raise an alert
     * @param sprayWindow         window for counting those names
     * @param safFailures         failures before a success that make the success suspicious
     * @param safWindow           how far back to look for those failures
     * @param businessStart       first hour of the working day, 0 to 23
     * @param businessEnd         hour the working day ends, 1 to 24
     */
    public record Config(int bruteForceThreshold, Duration bruteForceWindow,
                         int sprayUsers, Duration sprayWindow,
                         int safFailures, Duration safWindow,
                         int businessStart, int businessEnd) {

        public static Config defaults() {
            return new Config(10, Duration.ofMinutes(10), 5, Duration.ofMinutes(30),
                    5, Duration.ofMinutes(30), 6, 20);
        }
    }

    private final Config config;

    public Detector(Config config) {
        this.config = config;
    }

    /** Runs every rule and returns the alerts, earliest first. */
    public List<Alert> detect(List<AuthEvent> events) {
        List<AuthEvent> sorted = events.stream()
                .sorted(Comparator.comparing(AuthEvent::time))
                .toList();
        Map<String, List<AuthEvent>> failuresByIp = sorted.stream()
                .filter(AuthEvent::failed)
                .collect(Collectors.groupingBy(AuthEvent::sourceIp, TreeMap::new, Collectors.toList()));

        List<Alert> alerts = new ArrayList<>();
        failuresByIp.forEach((ip, failures) -> {
            alerts.addAll(bruteForce(ip, failures));
            alerts.addAll(passwordSpray(ip, failures));
        });
        alerts.addAll(successAfterFailures(sorted, failuresByIp));
        alerts.addAll(offHours(sorted));
        alerts.sort(Comparator.comparing(Alert::firstSeen)
                .thenComparing(Alert::severity)
                .thenComparing(Alert::sourceIp));
        return alerts;
    }

    private List<Alert> bruteForce(String ip, List<AuthEvent> failures) {
        List<Alert> out = new ArrayList<>();
        for (List<AuthEvent> burst : bursts(failures, config.bruteForceWindow())) {
            int peak = peakCount(burst, config.bruteForceWindow());
            if (peak >= config.bruteForceThreshold()) {
                Set<String> users = users(burst);
                out.add(new Alert(Alert.Type.BRUTE_FORCE, Alert.Severity.MEDIUM, ip,
                        users.size() == 1 ? users.iterator().next() : "-",
                        burst.get(0).time(), burst.get(burst.size() - 1).time(),
                        burst.size(), users.size(),
                        String.format("%d failed logins from %s, with %d inside %d minutes",
                                burst.size(), ip, peak, config.bruteForceWindow().toMinutes())));
            }
        }
        return out;
    }

    private List<Alert> passwordSpray(String ip, List<AuthEvent> failures) {
        List<Alert> out = new ArrayList<>();
        for (List<AuthEvent> burst : bursts(failures, config.sprayWindow())) {
            int peak = peakDistinctUsers(burst, config.sprayWindow());
            if (peak >= config.sprayUsers()) {
                out.add(new Alert(Alert.Type.PASSWORD_SPRAY, Alert.Severity.MEDIUM, ip, "-",
                        burst.get(0).time(), burst.get(burst.size() - 1).time(),
                        burst.size(), users(burst).size(),
                        String.format("%s tried %d different accounts inside %d minutes",
                                ip, peak, config.sprayWindow().toMinutes())));
            }
        }
        return out;
    }

    private List<Alert> successAfterFailures(List<AuthEvent> sorted, Map<String, List<AuthEvent>> failuresByIp) {
        List<Alert> out = new ArrayList<>();
        for (AuthEvent success : sorted) {
            if (success.failed()) {
                continue;
            }
            List<AuthEvent> failures = failuresByIp.getOrDefault(success.sourceIp(), List.of());
            LocalDateTime from = success.time().minus(config.safWindow());
            List<AuthEvent> before = failures.stream()
                    .filter(f -> !f.time().isBefore(from) && !f.time().isAfter(success.time()))
                    .toList();
            if (before.size() >= config.safFailures()) {
                out.add(new Alert(Alert.Type.SUCCESS_AFTER_FAILURES, Alert.Severity.HIGH,
                        success.sourceIp(), success.user(),
                        before.get(0).time(), success.time(),
                        before.size() + 1, users(before).size(),
                        String.format("%s signed in from %s after %d failed attempts. Confirm with the account owner.",
                                success.user(), success.sourceIp(), before.size())));
            }
        }
        return out;
    }

    private List<Alert> offHours(List<AuthEvent> sorted) {
        List<Alert> out = new ArrayList<>();
        for (AuthEvent e : sorted) {
            int hour = e.time().getHour();
            boolean outside = hour < config.businessStart() || hour >= config.businessEnd();
            if (!e.failed() && outside) {
                out.add(new Alert(Alert.Type.OFF_HOURS_LOGIN, Alert.Severity.LOW,
                        e.sourceIp(), e.user(), e.time(), e.time(), 1, 1,
                        String.format("%s signed in on %s at %s, outside %02d:00 to %02d:00",
                                e.user(), e.host(), e.time().toLocalTime(),
                                config.businessStart(), config.businessEnd())));
            }
        }
        return out;
    }

    /** Splits time-ordered events wherever the gap between two of them is longer than the window. */
    static List<List<AuthEvent>> bursts(List<AuthEvent> events, Duration window) {
        List<List<AuthEvent>> bursts = new ArrayList<>();
        List<AuthEvent> current = new ArrayList<>();
        for (AuthEvent e : events) {
            if (!current.isEmpty()
                    && Duration.between(current.get(current.size() - 1).time(), e.time()).compareTo(window) > 0) {
                bursts.add(current);
                current = new ArrayList<>();
            }
            current.add(e);
        }
        if (!current.isEmpty()) {
            bursts.add(current);
        }
        return bursts;
    }

    /** Largest number of events that fit inside any one window. */
    static int peakCount(List<AuthEvent> events, Duration window) {
        int best = 0;
        int start = 0;
        for (int end = 0; end < events.size(); end++) {
            while (Duration.between(events.get(start).time(), events.get(end).time()).compareTo(window) > 0) {
                start++;
            }
            best = Math.max(best, end - start + 1);
        }
        return best;
    }

    /** Largest number of distinct account names inside any one window. */
    static int peakDistinctUsers(List<AuthEvent> events, Duration window) {
        Map<String, Integer> counts = new HashMap<>();
        int best = 0;
        int start = 0;
        for (int end = 0; end < events.size(); end++) {
            counts.merge(events.get(end).user(), 1, Integer::sum);
            while (Duration.between(events.get(start).time(), events.get(end).time()).compareTo(window) > 0) {
                counts.computeIfPresent(events.get(start).user(), (k, v) -> v == 1 ? null : v - 1);
                start++;
            }
            best = Math.max(best, counts.size());
        }
        return best;
    }

    private static Set<String> users(List<AuthEvent> events) {
        Set<String> users = new HashSet<>();
        events.forEach(e -> users.add(e.user()));
        return users;
    }
}
