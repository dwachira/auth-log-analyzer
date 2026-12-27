package authlog;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.StringReader;
import java.time.LocalDateTime;
import java.util.List;
import org.junit.jupiter.api.Test;

class WindowsEventCsvParserTest {

    private List<AuthEvent> parse(String csv) throws IOException {
        return new WindowsEventCsvParser().parse(new BufferedReader(new StringReader(csv)));
    }

    @Test
    void readsLogonsAndFailedLogons() throws IOException {
        String csv = """
                TimeCreated,Computer,EventID,TargetUserName,IpAddress,LogonType
                2026-12-20T09:01:00,DC01,4624,wanjiru,10.10.4.21,3
                2026-12-20 09:02:30,DC01,4625,"admin",203.0.113.80,10
                2026-12-20T09:03:00,DC01,4634,wanjiru,10.10.4.21,3
                """;
        List<AuthEvent> events = parse(csv);
        assertEquals(2, events.size());
        assertEquals(AuthEvent.Outcome.SUCCESS, events.get(0).outcome());
        assertEquals("logon type 3", events.get(0).method());
        assertEquals(AuthEvent.Outcome.FAILURE, events.get(1).outcome());
        assertEquals(LocalDateTime.of(2026, 12, 20, 9, 2, 30), events.get(1).time());
        assertEquals("windows", events.get(1).source());
    }

    @Test
    void acceptsPowerShellUsDatesAndQuotedCommas() throws IOException {
        String csv = """
                "TimeCreated","EventID","TargetUserName","IpAddress"
                "12/20/2026 3:14:07 PM","4625","svc,backup","-"
                """;
        AuthEvent e = parse(csv).get(0);
        assertEquals(LocalDateTime.of(2026, 12, 20, 15, 14, 7), e.time());
        assertEquals("svc,backup", e.user());
        assertEquals("-", e.sourceIp());
        assertEquals("-", e.host());
    }

    @Test
    void skipsMachineAccountsAndServiceLogons() throws IOException {
        String csv = """
                TimeCreated,Computer,EventID,TargetUserName,IpAddress,LogonType
                2026-12-20T09:01:00,DC01,4624,FILES01$,10.10.4.2,3
                2026-12-20T09:01:05,DC01,4624,SYSTEM,-,5
                2026-12-20T09:01:09,DC01,4624,ANONYMOUS LOGON,10.10.4.9,3
                2026-12-20T09:01:10,DC01,4624,chebet,10.10.4.30,2
                """;
        List<AuthEvent> events = parse(csv);
        assertEquals(1, events.size());
        assertEquals("chebet", events.get(0).user());
    }

    @Test
    void rejectsFilesWithoutRequiredColumns() {
        assertThrows(IOException.class, () -> parse("TimeCreated,EventID\n2026-12-20T09:01:00,4624\n"));
    }
}
