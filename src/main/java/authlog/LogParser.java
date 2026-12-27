package authlog;

import java.io.BufferedReader;
import java.io.IOException;
import java.util.List;

/** Turns the lines of one log file into authentication events. */
public interface LogParser {

    /**
     * Reads every line and returns the authentication events found.
     * Lines that are not authentication events are skipped.
     */
    List<AuthEvent> parse(BufferedReader reader) throws IOException;
}
