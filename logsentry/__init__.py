"""
LogSentry, a small command line tool for spotting suspicious activity
in SSH auth logs and web access logs.

Version 0.2 replaced the fixed time buckets with a sliding window, added
a rule for sensitive paths, and made the thresholds configurable from
the command line. It can also write its findings as JSON.

Version 0.3 added a local web page (python -m logsentry.web) that runs
the same detection code as the command line.
"""

__version__ = "0.3.0"
