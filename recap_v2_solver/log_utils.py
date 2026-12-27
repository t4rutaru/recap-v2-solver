"""Thread-safe, timestamped, per-worker-tagged logging for parallel checks.

Each line is prefixed with the local time and the worker/account that emitted
it, and written under a lock so concurrent workers never interleave mid-line.
"""

import sys
import threading
import time

_LOCK = threading.Lock()
_LOCAL = threading.local()


def set_log_context(label):
    """Tag subsequent log lines from this thread with `label`."""
    _LOCAL.label = label


def get_log_context():
    return getattr(_LOCAL, 'label', None) or 'main'


def log(message=''):
    """Write one complete, timestamped, tagged line and flush immediately."""
    prefix = f"{time.strftime('%H:%M:%S')} [{get_log_context()}] "
    text = f"{prefix}{message}\n"
    with _LOCK:
        try:
            sys.stdout.write(text)
            sys.stdout.flush()
        except UnicodeEncodeError:
            try:
                enc = sys.stdout.encoding or 'utf-8'
                sys.stdout.buffer.write(text.encode(enc, errors='replace'))
                sys.stdout.buffer.flush()
            except Exception:
                pass
        except Exception:
            pass
