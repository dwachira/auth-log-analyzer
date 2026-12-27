package authlog;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class DetectorTest {

    private static final LocalDateTime T0 = LocalDateTime.of(2026, 12, 20, 10, 0);
    private final Detector detector = new Detector(Detector.Config.defaults());

    private static AuthEvent fail(int secondsAfter, String user, String ip) {
        return new AuthEvent(T0.plusSeconds(secondsAfter), "web01", "linux", user, ip,
                AuthEvent.Outcome.FAILURE, "password");
    }

    private static AuthEvent ok(LocalDateTime time, String user, String ip) {
        return new AuthEvent(time, "web01", "linux", user, ip, AuthEvent.Outcome.SUCCESS, "password");
    }

    private static List<Alert> ofType(List<Alert> alerts, Alert.Type type) {
        return alerts.stream().filter(a -> a.type() == type).toList();
    }

    @Test
    void bruteForceFiresAtThresholdButNotBelow() {
        List<AuthEvent> nine = new ArrayList<>();
        for (int i = 0; i < 9; i++) {
            nine.add(fail(i * 30, "root", "203.0.113.45"));
        }
        assertTrue(ofType(detector.detect(nine), Alert.Type.BRUTE_FORCE).isEmpty());

        List<AuthEvent> ten = new ArrayList<>(nine);
        ten.add(fail(9 * 30, "root", "203.0.113.45"));
        List<Alert> alerts = ofType(detector.detect(ten), Alert.Type.BRUTE_FORCE);
        assertEquals(1, alerts.size());
        assertEquals(10, alerts.get(0).eventCount());
        assertEquals("root", alerts.get(0).user());
        assertEquals(Alert.Severity.MEDIUM, alerts.get(0).severity());
    }

    @Test
    void slowAttemptsSpreadOverHoursDoNotCountAsBruteForce() {
        List<AuthEvent> slow = new ArrayList<>();
        for (int i = 0; i < 12; i++) {
            slow.add(fail(i * 15 * 60, "root", "203.0.113.45"));
        }
        assertTrue(ofType(detector.detect(slow), Alert.Type.BRUTE_FORCE).isEmpty());
    }

    @Test
    void passwordSprayNeedsManyDifferentAccounts() {
        List<AuthEvent> events = new ArrayList<>();
        String[] users = {"akinyi", "kamau", "otieno", "wanjiru", "njeri", "mutua"};
        for (int i = 0; i < users.length; i++) {
            events.add(fail(i * 120, users[i], "198.51.100.77"));
        }
        List<Alert> alerts = ofType(detector.detect(events), Alert.Type.PASSWORD_SPRAY);
        assertEquals(1, alerts.size());
        assertEquals(6, alerts.get(0).distinctUsers());
    }

    @Test
    void successAfterRepeatedFailuresIsHigh() {
        List<AuthEvent> events = new ArrayList<>();
        for (int i = 0; i < 6; i++) {
            events.add(fail(i * 60, "jmwangi", "203.0.113.99"));
        }
        events.add(ok(T0.plusMinutes(7), "jmwangi", "203.0.113.99"));
        List<Alert> alerts = ofType(detector.detect(events), Alert.Type.SUCCESS_AFTER_FAILURES);
        assertEquals(1, alerts.size());
        assertEquals(Alert.Severity.HIGH, alerts.get(0).severity());
        assertEquals("jmwangi", alerts.get(0).user());
        assertEquals(7, alerts.get(0).eventCount());
    }

    @Test
    void successFromAnotherAddressIsNotLinked() {
        List<AuthEvent> events = new ArrayList<>();
        for (int i = 0; i < 6; i++) {
            events.add(fail(i * 60, "jmwangi", "203.0.113.99"));
        }
        events.add(ok(T0.plusMinutes(7), "jmwangi", "10.0.0.8"));
        assertTrue(ofType(detector.detect(events), Alert.Type.SUCCESS_AFTER_FAILURES).isEmpty());
    }

    @Test
    void offHoursLoginIsLow() {
        List<Alert> alerts = detector.detect(List.of(
                ok(LocalDateTime.of(2026, 12, 20, 2, 13), "ochieng", "10.0.0.9"),
                ok(LocalDateTime.of(2026, 12, 20, 9, 0), "ochieng", "10.0.0.9")));
        List<Alert> off = ofType(alerts, Alert.Type.OFF_HOURS_LOGIN);
        assertEquals(1, off.size());
        assertEquals(Alert.Severity.LOW, off.get(0).severity());
    }

    @Test
    void peakCountUsesSlidingWindow() {
        List<AuthEvent> events = List.of(fail(0, "a", "x"), fail(300, "a", "x"), fail(599, "a", "x"), fail(900, "a", "x"));
        assertEquals(3, Detector.peakCount(events, Duration.ofMinutes(10)));
    }
}
