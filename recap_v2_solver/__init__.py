"""Standalone reCAPTCHA v2 audio-challenge solver.

Public API::

    from recap_v2_solver import RecaptchaV2Solver, solve_captcha_sync

    ok, token = solve_captcha_sync("https://example.com/login")
"""

from .log_utils import log, set_log_context, get_log_context
from .proxy_forwarder import ProxyForwarder
from .solver import RecaptchaV2Solver, CaptchaSolver, solve_captcha_sync

__version__ = '1.0.0'

__all__ = [
    'log', 'set_log_context', 'get_log_context',
    'ProxyForwarder',
    'RecaptchaV2Solver', 'CaptchaSolver', 'solve_captcha_sync',
    '__version__',
]
