"""Command-line entry point for the reCAPTCHA v2 solver.

    python -m recap_v2_solver https://example.com/login
    python -m recap_v2_solver https://example.com/login --headless --proxy http://user:pass@host:port
"""

import argparse
import json
import sys

from .log_utils import log, set_log_context
from .solver import RecaptchaV2Solver


def build_parser():
    parser = argparse.ArgumentParser(
        prog='recap-v2-solver',
        description='Solve a reCAPTCHA v2 checkbox/invisible challenge through '
                    'the audio challenge and print the response token.',
    )
    parser.add_argument('url', help='page URL that shows the reCAPTCHA v2 widget')
    parser.add_argument('--headless', action='store_true', default=False,
                        help='run Chrome without a visible window '
                             '(uses undetected-chromedriver)')
    parser.add_argument('--proxy', default=None, metavar='URL',
                        help='proxy URL, e.g. http://user:pass@host:port')
    parser.add_argument('--trigger-selector', default=None, metavar='CSS',
                        help='CSS selector of a button to click to trigger an '
                             'invisible reCAPTCHA (default: tick the checkbox)')
    parser.add_argument('--retries', type=int, default=2, metavar='N',
                        help='attempts before giving up (default: 2)')
    parser.add_argument('--json', action='store_true', default=False,
                        help='print the result as a JSON object')
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    set_log_context('main')

    solver = RecaptchaV2Solver(headless=args.headless, proxy=args.proxy)
    try:
        ok, result = solver.solve(
            args.url,
            trigger_selector=args.trigger_selector,
            max_retries=args.retries,
        )
    finally:
        solver.cleanup()

    if args.json:
        print(json.dumps({'ok': ok, 'token': result if ok else None,
                           'status': None if ok else result}, ensure_ascii=False))
    elif ok:
        print(result or '')
    else:
        log(f"  [SOLVER] Failed: {result or 'captcha_not_solved'}")
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main() or 0)
