package authlog;

import java.time.LocalDateTime;

/**
 * A finding raised by the {@link Detector}.
 *
 * @param type          which rule fired
 * @param severity      how urgently someone should look
 * @param sourceIp      the address behind the activity
 * @param user          the account involved, or "-" when many were
 * @param firstSeen     time of the first event in the finding
 * @param lastSeen      time of the last event in the finding
 * @param eventCount    number of events the finding covers
 * @param distinctUsers number of different account names involved
 * @param description   one plain sentence for the report
 */
public record Alert(Type type, Severity severity, String sourceIp, String user,
                    LocalDateTime firstSeen, LocalDateTime lastSeen,
                    int eventCount, int distinctUsers, String description) {

    /** The detection rules. */
    public enum Type { BRUTE_FORCE, PASSWORD_SPRAY, SUCCESS_AFTER_FAILURES, OFF_HOURS_LOGIN }

    /** Ordered from most to least urgent. */
    public enum Severity { HIGH, MEDIUM, LOW }
}
