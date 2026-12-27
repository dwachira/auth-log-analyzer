package authlog;

import java.io.BufferedReader;
import java.io.IOException;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Reads a CSV export of Windows Security events 4624 (logon) and 4625 (failed logon).
 * The first row must be a header with at least TimeCreated, EventID, TargetUserName
 * and IpAddress. Computer and LogonType are used when present.
 * See the README for a PowerShell command that produces this file.
 */
public final class WindowsEventCsvParser implements LogParser {

    private static final List<DateTimeFormatter> FORMATS = List.of(
            DateTimeFormatter.ISO_LOCAL_DATE_TIME,
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss[.SSSSSSS][.SSS]", Locale.ENGLISH),
            DateTimeFormatter.ofPattern("M/d/yyyy h:mm:ss a", Locale.ENGLISH),
            DateTimeFormatter.ofPattern("d/M/yyyy HH:mm:ss", Locale.ENGLISH));

    @Override
    public List<AuthEvent> parse(BufferedReader reader) throws IOException {
        List<AuthEvent> events = new ArrayList<>();
        String headerLine = reader.readLine();
        if (headerLine == null) {
            return events;
        }
        Map<String, Integer> col = indexHeader(Csv.parseLine(stripBom(headerLine)));
        for (String required : List.of("timecreated", "eventid", "targetusername", "ipaddress")) {
            if (!col.containsKey(required)) {
                throw new IOException("Windows CSV is missing the column " + required);
            }
        }
        String line;
        int lineNo = 1;
        while ((line = reader.readLine()) != null) {
            lineNo++;
            if (line.isBlank()) {
                continue;
            }
            List<String> f = Csv.parseLine(line);
            String id = get(f, col, "eventid");
            AuthEvent.Outcome outcome = switch (id) {
                case "4624" -> AuthEvent.Outcome.SUCCESS;
                case "4625" -> AuthEvent.Outcome.FAILURE;
                default -> null;
            };
            if (outcome == null) {
                continue;
            }
            String user = orDash(get(f, col, "targetusername"));
            String logonType = get(f, col, "logontype");
            if (isSystemNoise(user, logonType)) {
                continue;
            }
            LocalDateTime time = parseTime(get(f, col, "timecreated"), lineNo);
            String host = orDash(get(f, col, "computer"));
            String ip = orDash(get(f, col, "ipaddress"));
            String method = logonType.isEmpty() ? "logon" : "logon type " + logonType;
            events.add(new AuthEvent(time, host, "windows", user, ip, outcome, method));
        }
        return events;
    }

    private static Map<String, Integer> indexHeader(List<String> header) {
        Map<String, Integer> col = new HashMap<>();
        for (int i = 0; i < header.size(); i++) {
            col.put(header.get(i).strip().toLowerCase(Locale.ROOT), i);
        }
        return col;
    }

    private static String get(List<String> fields, Map<String, Integer> col, String name) {
        Integer i = col.get(name);
        return i == null || i >= fields.size() ? "" : fields.get(i).strip();
    }

    private static LocalDateTime parseTime(String value, int lineNo) throws IOException {
        for (DateTimeFormatter f : FORMATS) {
            try {
                return LocalDateTime.parse(value, f);
            } catch (DateTimeParseException ignored) {
                // try the next format
            }
        }
        throw new IOException("Unreadable TimeCreated \"" + value + "\" on line " + lineNo);
    }

    /**
     * Computer accounts (names ending in $), anonymous logons and the system and
     * service logon types (0 and 5) fill real Security logs but say nothing about
     * people signing in, so they are left out.
     */
    static boolean isSystemNoise(String user, String logonType) {
        return user.endsWith("$")
                || user.equalsIgnoreCase("ANONYMOUS LOGON")
                || logonType.equals("0")
                || logonType.equals("5");
    }

    private static String orDash(String value) {
        return value.isEmpty() ? "-" : value;
    }

    private static String stripBom(String s) {
        return s.startsWith("\uFEFF") ? s.substring(1) : s;
    }
}
