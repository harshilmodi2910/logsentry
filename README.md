# LogSentry

Command line tool that parses SSH auth logs and Apache/Nginx access logs and flags brute force attempts, logins after repeated failures, web scanning, requests for sensitive paths, and off-hours logins.

Still early. Read the limitations below before trusting it on anything real.

## Running it

Python 3.9+, no dependencies.

```
python -m logsentry.cli --auth-log /var/log/auth.log --access-log /var/log/nginx/access.log
```

Needs at least one of `--auth-log` or `--access-log`. Sample logs are in `tests/sample_logs`.

Other flags:

- `--ssh-threshold` and `--ssh-window`: failed SSH logins, and the window in minutes (default 5 in 10)
- `--web-threshold` and `--web-window`: 403/404 responses, and the window in minutes (default 20 in 5)
- `--json-out`: also write the findings to a JSON file

## What it flags

- 5+ failed SSH logins from one IP in 10 minutes
- A login right after 3+ failed attempts from the same IP
- 20+ 403/404 responses to one IP in 5 minutes
- Requests for paths that should not be public, like `/admin`, `/.env` or `/wp-login.php`
- SSH logins between 10pm and 5am, shown as context, not an alert

## Known limitations

- auth.log has no year in its timestamps, so the year is guessed from the current date. Logs that cross a December/January boundary can get the wrong year.
- Off-hours detection has no timezone awareness. It uses the server clock as written in the log.
- Sensitive paths are matched exactly against a short list, so `/.git/HEAD` does not match `/.git/config`. If you really do run WordPress, your own logins will be flagged too.
- Only IPv4 addresses and SSH password logins are parsed. IPv6 clients and logins with a key are skipped.
- Nothing persists between runs.

## Testing

```
python -m pip install -r requirements.txt
python -m pytest
```

The tests cover the parsers and all five rules, and GitHub Actions runs them on Python 3.9, 3.11 and 3.12.
