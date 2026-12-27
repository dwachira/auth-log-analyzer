package authlog;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class AppTest {

    @TempDir
    Path tmp;

    @Test
    void endToEndWritesCsvFilesAndFailsOnHigh() throws Exception {
        Path log = tmp.resolve("auth.log");
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 6; i++) {
            sb.append(String.format("Dec 20 10:0%d:00 web01 sshd[1]: Failed password for jmwangi from 203.0.113.99 port 1 ssh2%n", i));
        }
        sb.append("Dec 20 10:07:00 web01 sshd[1]: Accepted password for jmwangi from 203.0.113.99 port 1 ssh2\n");
        Files.writeString(log, sb.toString());
        Path out = tmp.resolve("out");

        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        int code = App.run(new String[] {"--year", "2026", "--out", out.toString(), "--fail-on-high", log.toString()},
                new PrintStream(buf, true, StandardCharsets.UTF_8), System.err);

        assertEquals(3, code);
        String text = buf.toString(StandardCharsets.UTF_8);
        assertTrue(text.contains("SUCCESS_AFTER_FAILURES"), text);
        List<String> events = Files.readAllLines(out.resolve("events.csv"));
        assertEquals(8, events.size());
        assertEquals("timestamp,host,source,user,source_ip,outcome,method", events.get(0));
        List<String> alerts = Files.readAllLines(out.resolve("alerts.csv"));
        assertTrue(alerts.get(1).startsWith("A-0001,SUCCESS_AFTER_FAILURES,HIGH,203.0.113.99,jmwangi"), alerts.get(1));
    }

    @Test
    void badOptionsReturnOne() {
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int code = App.run(new String[] {"--bf-window", "ten"}, System.out, new PrintStream(err, true, StandardCharsets.UTF_8));
        assertEquals(1, code);
    }

    @Test
    void parsesDurations() {
        assertEquals(Duration.ofSeconds(90), App.Options.duration("90s", "x"));
        assertEquals(Duration.ofMinutes(15), App.Options.duration("15m", "x"));
        assertEquals(Duration.ofHours(2), App.Options.duration("2h", "x"));
    }
}
