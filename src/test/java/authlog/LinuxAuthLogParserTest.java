package authlog;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.io.BufferedReader;
import java.io.StringReader;
import java.time.LocalDateTime;
import java.util.List;
import org.junit.jupiter.api.Test;

class LinuxAuthLogParserTest {

    private final LinuxAuthLogParser parser = new LinuxAuthLogParser(2026);

    @Test
    void readsFailedPasswordForInvalidUser() {
        AuthEvent e = parser.parseLine(
                "Dec 20 03:14:07 web01 sshd[2211]: Failed password for invalid user admin from 203.0.113.45 port 51122 ssh2");
        assertEquals(LocalDateTime.of(2026, 12, 20, 3, 14, 7), e.time());
        assertEquals("web01", e.host());
        assertEquals("admin", e.user());
        assertEquals("203.0.113.45", e.sourceIp());
        assertEquals(AuthEvent.Outcome.FAILURE, e.outcome());
        assertEquals("password", e.method());
    }

    @Test
    void readsAcceptedPublicKeyWithPaddedDay() {
        AuthEvent e = parser.parseLine(
                "Dec  5 08:02:11 web01 sshd[3120]: Accepted publickey for deploy from 192.0.2.10 port 40122 ssh2: RSA SHA256:abc");
        assertEquals(LocalDateTime.of(2026, 12, 5, 8, 2, 11), e.time());
        assertEquals("deploy", e.user());
        assertEquals(AuthEvent.Outcome.SUCCESS, e.outcome());
        assertEquals("publickey", e.method());
    }

    @Test
    void readsRfc3339Timestamps() {
        AuthEvent e = parser.parseLine(
                "2026-12-20T03:14:07.123456+03:00 files01 sshd[99]: Failed password for root from 198.51.100.7 port 2222 ssh2");
        assertEquals(LocalDateTime.of(2026, 12, 20, 3, 14, 7, 123_456_000), e.time());
        assertEquals("files01", e.host());
        assertEquals("root", e.user());
    }

    @Test
    void ignoresOtherLines() {
        assertNull(parser.parseLine("Dec 20 03:14:07 web01 CRON[123]: pam_unix(cron:session): session opened for user root"));
        assertNull(parser.parseLine("Dec 20 03:14:06 web01 sshd[2211]: Invalid user admin from 203.0.113.45 port 51122"));
        assertNull(parser.parseLine("not a log line"));
    }

    @Test
    void parsesWholeFile() throws Exception {
        String log = String.join("\n",
                "Dec 20 03:14:07 web01 sshd[1]: Failed password for root from 203.0.113.45 port 1 ssh2",
                "Dec 20 03:14:08 web01 systemd[1]: Started Session 4.",
                "Dec 20 03:15:00 web01 sshd[2]: Accepted password for akinyi from 10.0.0.5 port 2 ssh2");
        List<AuthEvent> events = parser.parse(new BufferedReader(new StringReader(log)));
        assertEquals(2, events.size());
    }
}
