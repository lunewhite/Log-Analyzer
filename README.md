# Log Analyzer

A beginner-friendly Python project that parses logs and detects suspicious behavior:

- failed login bursts
- IP anomalies
- repeated access patterns

## Project Structure

- `log_analyzer.py` CLI entrypoint (runs the app)
- `models.py` shared data model (`LogEvent`)
- `parsers.py` log parsing logic
- `detectors.py` suspicious behavior detection logic
- `reporting.py` report filtering/formatting
- `tests/test_log_analyzer.py` unit + CLI integration tests
- `sample.log` sample input file

## Requirements

- Python 3.10+ recommended
- No external packages required (standard library only)

## Setup (PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python --version
```

## Run the Analyzer

Basic run:

```powershell
python .\log_analyzer.py --file .\sample.log --year 2026
```

JSON output:

```powershell
python .\log_analyzer.py --file .\sample.log --year 2026 --json
```

Filter by severity:

```powershell
python .\log_analyzer.py --file .\sample.log --year 2026 --min-severity medium
```

Save output to file:

```powershell
python .\log_analyzer.py --file .\sample.log --year 2026 --json --out .\report.json
```

## CLI Options

- `--file` path to input log file (required)
- `--year` year for syslog lines without year (default: current year)
- `--failed-threshold` failed login threshold (default: `5`)
- `--failed-window` failed login time window in minutes (default: `10`)
- `--repeat-threshold` repeated access threshold (default: `20`)
- `--repeat-window` repeated access time window in minutes (default: `5`)
- `--min-severity` filter findings by severity: `low|medium|high` (default: `low`)
- `--json` print report as JSON
- `--out` save report to output file

## Run Tests

```powershell
python -m unittest discover -s .\tests -v
```

## What the Analyzer Detects

1. Failed Login Bursts
- Multiple failed login attempts from the same IP within a short window.

2. IP Anomalies
- Many usernames targeted from one IP.
- High failed attempts with no successful login.
- Rare IP with failures.
- Private source IP observed in logs.

3. Repeated Access Patterns
- Same IP repeatedly hits the same resource in a short time window.

## Notes

- This project currently supports common SSH/auth and web-access log patterns.
- If your logs use a different format, extend regex patterns in `parsers.py`.
