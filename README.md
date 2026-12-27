# auth-log-analyzer

A small command line tool that reads Linux SSH logs and Windows Security event exports, then flags the sign-in patterns a security team should look at first. It is written in plain Java 17 with no runtime dependencies, so it runs anywhere a JDK is installed, including air-gapped networks.

Its CSV output feeds the companion `security-ops-dashboard` Power BI report.

## What it detects

| Rule | Fires when | Default | Severity |
|---|---|---|---|
| Brute force | many failed logins come from one address in a short window | 10 failures in 10 minutes | Medium |
| Password spray | one address tries many different account names | 5 accounts in 30 minutes | Medium |
| Success after failures | an address that has been failing finally gets in | 5 failures in the 30 minutes before | High |
| Off-hours login | a successful login falls outside the working day | 06:00 to 20:00 | Low |

Every threshold can be changed on the command line.

## Quick start

```bash
mvn package
java -jar target/auth-log-analyzer.jar --year 2026 --out out samples/auth.log samples/windows-security.csv
```

Output for the bundled sample logs.

```text
Auth log analysis
  Files        auth.log, windows-security.csv
  Events       245 (110 failed, 135 successful)
  Time range   2026-12-18 02:13 to 2026-12-20 22:40
  Source IPs   124

Alerts         6 (high 1, medium 3, low 2)
  ID      LEVEL   TYPE                    SOURCE IP        USER         FIRST SEEN        EVENTS
  A-0001  LOW     OFF_HOURS_LOGIN         10.10.2.15       kamau        2026-12-18 02:13       1
  A-0002  MEDIUM  BRUTE_FORCE             203.0.113.45     -            2026-12-19 01:12      48
  A-0003  MEDIUM  PASSWORD_SPRAY          198.51.100.77    -            2026-12-19 14:05      12
  A-0004  MEDIUM  BRUTE_FORCE             203.0.113.80     -            2026-12-20 03:30      25
  A-0005  HIGH    SUCCESS_AFTER_FAILURES  203.0.113.99     otieno       2026-12-20 22:35       8
  A-0006  LOW     OFF_HOURS_LOGIN         203.0.113.99     otieno       2026-12-20 22:40       1

Top failing source IPs
  203.0.113.45     48
  203.0.113.80     25
  198.51.100.77    12
  203.0.113.99     7
  10.10.1.161      1
```

Alert A-0005 is the one to act on first. The account `otieno` signed in from an outside address straight after seven failed attempts, late at night, which A-0006 also picks up.

## Supported inputs

**Linux.** `/var/log/auth.log` on Debian and Ubuntu, or `/var/log/secure` on RHEL family systems. Both the classic syslog timestamp (`Dec 20 03:14:07`) and the RFC 3339 timestamp of newer rsyslog setups are read. Syslog lines carry no year, so pass `--year` when the log is not from the current year.

**Windows.** A CSV export of Security events 4624 (successful logon) and 4625 (failed logon). Run this in an elevated PowerShell on a domain controller or server.

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625; StartTime=(Get-Date).AddDays(-7)} |
  ForEach-Object {
    $x = [xml]$_.ToXml()
    $d = @{}
    $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
    [pscustomobject]@{
      TimeCreated    = $_.TimeCreated.ToString('s')
      Computer       = $_.MachineName
      EventID        = $_.Id
      TargetUserName = $d['TargetUserName']
      IpAddress      = $d['IpAddress']
      LogonType      = $d['LogonType']
    }
  } | Export-Csv windows-security.csv -NoTypeInformation -Encoding UTF8
```

Computer accounts, anonymous logons and the system and service logon types are skipped, since they describe machines rather than people.

## Options

```text
--format auto|linux|windows   File format (default auto, .csv means windows)
--year YYYY                   Year for syslog timestamps (default this year)
--out DIR                     Write events.csv and alerts.csv to DIR
--bf-threshold N              Failures from one IP that count as brute force (default 10)
--bf-window DURATION          Window for brute force, e.g. 10m (default 10m)
--spray-users N               Accounts tried from one IP that count as spraying (default 5)
--spray-window DURATION       Window for spraying (default 30m)
--saf-failures N              Failures before a success that make it suspicious (default 5)
--saf-window DURATION         Look-back for those failures (default 30m)
--business-hours HH-HH        Working day for off-hours alerts (default 06-20)
--fail-on-high                Exit with code 3 when any HIGH alert is raised
```

`--fail-on-high` makes the tool easy to drop into a scheduled job or a CI pipeline that should go red when something serious turns up.

## Output files

With `--out`, two CSV files are written.

* `events.csv` has one row per sign-in attempt, with `timestamp, host, source, user, source_ip, outcome, method`.
* `alerts.csv` has one row per alert, with `alert_id, type, severity, source_ip, user, first_seen, last_seen, event_count, distinct_users, description`.

Both load straight into Power BI, Excel or a SIEM.

## How it works

1. Each parser turns its format into the same `AuthEvent` record, so the rules never care where an event came from.
2. Failures are grouped by source address and split into bursts wherever the gap between two attempts is longer than the rule's window.
3. A sliding window over each burst finds the peak number of attempts, or of distinct account names, inside any one window. Slow attempts spread over hours do not trip the brute force rule.
4. Each success is checked against the failures from the same address in the look-back window.

```text
src/main/java/authlog/
  App.java                    command line and options
  LinuxAuthLogParser.java     OpenSSH lines from auth.log or secure
  WindowsEventCsvParser.java  4624 and 4625 rows from a CSV export
  Detector.java               the four rules
  Report.java                 console summary and CSV output
```

## Tests

```bash
mvn test
```

The tests cover both parsers, every rule at and just below its threshold, the sliding window, and a full run from log file to CSV output.

## Sample data

Everything in `samples/` is synthetic and made by `samples/generate_samples.py`. The names are invented and every public address comes from the documentation ranges 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24.

## Ideas for later

* Read `journalctl -o json` output directly.
* Allow lists for scanners and known admin addresses.
* Geolocate source addresses from an offline database.

## License

MIT
