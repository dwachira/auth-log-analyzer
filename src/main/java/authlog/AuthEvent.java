package authlog;

import java.time.LocalDateTime;

/**
 * One authentication attempt, normalised from any supported log format.
 *
 * @param time     when the attempt happened, in the log's local time
 * @param host     the machine that recorded the attempt
 * @param source   the log format it came from, "linux" or "windows"
 * @param user     the account name that was tried
 * @param sourceIp the address the attempt came from
 * @param outcome  whether the attempt succeeded
 * @param method   how the user tried to sign in, such as "password" or "logon type 10"
 */
public record AuthEvent(LocalDateTime time, String host, String source, String user,
                        String sourceIp, Outcome outcome, String method) {

    /** Result of an authentication attempt. */
    public enum Outcome { SUCCESS, FAILURE }

    public boolean failed() {
        return outcome == Outcome.FAILURE;
    }
}
