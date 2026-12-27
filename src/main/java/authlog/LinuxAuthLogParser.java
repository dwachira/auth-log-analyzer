package authlog;

import java.io.BufferedReader;
import java.io.IOException;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeFormatterBuilder;
import java.time.temporal.ChronoField;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reads OpenSSH entries from a Linux auth.log (Debian, Ubuntu) or secure log (RHEL).
 * Supports the classic syslog timestamp ("Dec 20 03:14:07") and the
 * RFC 3339 timestamp written by newer rsyslog setups.
 */
public final class LinuxAuthLogParser implements LogParser {

    private static final Pattern SYSLOG_LINE = Pattern.compile(
            "^(?<ts>[A-Z][a-z]{2}\\s+\\d{1,2} \\d{2}:\\d{2}:\\d{2}) (?<host>\\S+) sshd(?:\\[\\d+\\])?: (?<msg>.*)$");
    private static final Pattern ISO_LINE = Pattern.compile(
            "^(?<ts>\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?(?:Z|[+-]\\d{2}:?\\d{2})?) (?<host>\\S+) sshd(?:\\[\\d+\\])?: (?<msg>.*)$");
    private static final Pattern FAILED = Pattern.compile(
            "^Failed (?<method>\\S+) for (?:invalid user )?(?<user>\\S*) from (?<ip>\\S+) port \\d+.*$");
    private static final Pattern ACCEPTED = Pattern.compile(
            "^Accepted (?<method>\\S+) for (?<user>\\S+) from (?<ip>\\S+) port \\d+.*$");

    private final DateTimeFormatter syslogFormat;

    /**
     * @param year syslog timestamps carry no year, so this one is applied to them
     */
    public LinuxAuthLogParser(int year) {
        this.syslogFormat = new DateTimeFormatterBuilder()
                .appendPattern("MMM d HH:mm:ss")
                .parseDefaulting(ChronoField.YEAR, year)
                .toFormatter(Locale.ENGLISH);
    }

    @Override
    public List<AuthEvent> parse(BufferedReader reader) throws IOException {
        List<AuthEvent> events = new ArrayList<>();
        String line;
        while ((line = reader.readLine()) != null) {
            AuthEvent event = parseLine(line.strip());
            if (event != null) {
                events.add(event);
            }
        }
        return events;
    }

    /** Returns the event on this line, or null if the line is not an SSH login result. */
    AuthEvent parseLine(String line) {
        LocalDateTime time;
        String host;
        String msg;
        Matcher m = SYSLOG_LINE.matcher(line);
        if (m.matches()) {
            time = LocalDateTime.parse(m.group("ts").replaceAll("\\s+", " "), syslogFormat);
        } else {
            m = ISO_LINE.matcher(line);
            if (!m.matches()) {
                return null;
            }
            time = parseIso(m.group("ts"));
        }
        host = m.group("host");
        msg = m.group("msg");

        Matcher result = FAILED.matcher(msg);
        if (result.matches()) {
            return new AuthEvent(time, host, "linux", nameOrUnknown(result.group("user")),
                    result.group("ip"), AuthEvent.Outcome.FAILURE, result.group("method"));
        }
        result = ACCEPTED.matcher(msg);
        if (result.matches()) {
            return new AuthEvent(time, host, "linux", result.group("user"),
                    result.group("ip"), AuthEvent.Outcome.SUCCESS, result.group("method"));
        }
        return null;
    }

    private static LocalDateTime parseIso(String ts) {
        boolean hasOffset = ts.endsWith("Z") || ts.matches(".*[+-]\\d{2}:?\\d{2}$");
        if (!hasOffset) {
            return LocalDateTime.parse(ts);
        }
        String normalised = ts.replaceAll("([+-]\\d{2})(\\d{2})$", "$1:$2");
        return OffsetDateTime.parse(normalised).toLocalDateTime();
    }

    private static String nameOrUnknown(String user) {
        return user == null || user.isBlank() ? "(unknown)" : user;
    }
}
