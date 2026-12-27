# recap-v2-solver

A standalone **reCAPTCHA v2** solver for Windows + Google Chrome. It drives a
real Chrome browser, opens the reCAPTCHA v2 checkbox (or triggers an invisible
widget), switches the challenge to audio, transcribes the clip with Google
speech recognition (via `SpeechRecognition` + bundled `ffmpeg`), and returns
the `g-recaptcha-response` token.

No paid captcha service, no injected JavaScript, no JS fingerprint patching.

## Requirements

- Windows with Google Chrome installed
- Python 3.9+
- Internet access (Google speech recognition + the target page)

```bash
pip install -r requirements.txt
```

## Command line

```bash
python -m recap_v2_solver https://example.com/page-with-recaptcha
```

Options:

| Option | Description |
|---|---|
| `--headless` | Run Chrome headless via undetected-chromedriver (default: visible window) |
| `--proxy URL` | Route Chrome through a proxy, e.g. `http://user:pass@host:3128` |
| `--trigger-selector CSS` | Click this element first to trigger an invisible reCAPTCHA instead of ticking the checkbox |
| `--retries N` | Attempts before giving up (default: `2`) |
| `--json` | Print `{"ok": ..., "token": ..., "status": ...}` |

The response token is printed to stdout on success. Exit code is `0` on
success and `1` on failure. Logs go to stdout as `HH:MM:SS [main] ...`.

Examples:

```bash
# visible Chrome, tick the checkbox yourself is NOT needed - the solver clicks it
python -m recap_v2_solver https://example.com/login

# headless through an authenticated proxy
python -m recap_v2_solver https://example.com/login --headless \
  --proxy http://user:pass@host:port

# invisible reCAPTCHA triggered by a button
python -m recap_v2_solver https://example.com/signup \
  --trigger-selector "#submit-button"

# machine-readable output
python -m recap_v2_solver https://example.com/login --json
```

## Python API

```python
from recap_v2_solver import RecaptchaV2Solver, solve_captcha_sync

# one-shot
ok, token = solve_captcha_sync(
    "https://example.com/login",
    headless=False,
    proxy="http://user:pass@host:port",
)
print(ok, token)

# or keep a browser alive between multiple solves
solver = RecaptchaV2Solver(headless=True)
try:
    ok1, token1 = solver.solve("https://example.com/login")
    ok2, token2 = solver.solve("https://example.com/login",
                                trigger_selector="#submit-button")
finally:
    solver.cleanup()
```

`ok, token = solver.solve(page_url, trigger_selector=None, max_retries=2)`

- On success `ok` is `True` and `token` is the reCAPTCHA response token.
- On failure `ok` is `False` and `token` is a status string:
  `'rate_limited'`, `'proxy_failed'` or `None`.
- `solver.reset_session(page_url=None)` wipes cookies, cache,
  localStorage/sessionStorage and navigation history for the next solve.
- `solver.cleanup()` closes the browser and stops the local proxy forwarder.

### Lower-level pieces

- `RecaptchaV2Solver.recognize_audio(audio_bytes)` – transcribe a raw
  challenge clip (mp3) and return the guessed answer.
- `RecaptchaV2Solver._get_response_token()` – read
  `#g-recaptcha-response` / `window.grecaptcha.getResponse()`.
- `ProxyForwarder` – loopback proxy that injects `Proxy-Authorization` for
  authenticated upstream proxies.

## How it works

1. Launches Chrome:
   - **visible mode**: plain ChromeDriver with
     `--disable-blink-features=AutomationControlled`,
     `enable-automation` excluded and `useAutomationExtension=False` (no
     `cdc_*` globals).
   - **headless mode**: undetected-chromedriver plus CDP normalisation.
2. Applies CDP-only environment normalisation:
   - removes `Headless` from the User-Agent with the browser's real
     `userAgentMetadata` (keeps Client Hints intact);
   - `Emulation.setFocusEmulationEnabled` so `document.hasFocus()` is true;
   - `Emulation.setDeviceMetricsOverride` with the real screen size, DPR and a
     viewport inset inside the window.
   - The headless UA is also passed as `--user-agent` at launch, before the
     first network request.
3. Opens the target page, clicks the reCAPTCHA checkbox (or the supplied
   trigger selector), and switches into the challenge (`bframe`) iframe.
4. Detects `rc-doscaptcha` rate limiting and reports `rate_limited` instead of
   trying to solve a refused session.
5. Clicks `#recaptcha-audio-button`, polls for the clip URL
   (`.rc-audiochallenge-tdownload-link`, `#audio-source`, `<audio src>`), and
   downloads it **inside the page** with `fetch(url, {credentials: 'include'})`
   → base64 (falling back to `requests` with the browser cookies and
   `Referer: https://www.google.com/recaptcha/api2/bframe`).
6. Transcribes the clip twice in parallel — normal speed and `atempo=0.85` —
   via `ffmpeg` (`imageio-ffmpeg`) to 16 kHz mono WAV + Google speech
   recognition (`en-US`), keeping the higher-confidence transcript.
7. Types the answer into `#audio-response` with human-like pacing, clicks
   `#recaptcha-verify-button`, and polls for the token or a checked anchor. Up
   to 3 rounds per challenge, reloading for a fresh clip after a rejected
   answer.
8. Waits for the token in `textarea#g-recaptcha-response` (or
   `grecaptcha.getResponse()`) and returns it.

## Proxies

Authenticated proxies are handled by `ProxyForwarder` (`proxy_forwarder.py`).
Chrome cannot carry proxy credentials on the command line and current stable
Chrome ignores unpacked extensions, so Chrome connects to a loopback listener
with no credentials and the forwarder injects `Proxy-Authorization` upstream.
WebRTC is forced to `disable_non_proxied_udp` so the real IP cannot leak.

## Troubleshooting

See [docs/RECAPTCHA_V2_BYPASS.md](docs/RECAPTCHA_V2_BYPASS.md) for the full
write-up on reCAPTCHA v2 signals, spoofing data, measurements and diagnostics.

Common issues:

- **`rc-doscaptcha` / `rate_limited`** – Google refused to serve a challenge
  for this IP. Wait and retry (or change IP/proxy); active retries extend the
  penalty window.
- **`No audio source found`** – in visible mode, make sure the window is not
  minimized or fully occluded; `document.visibilityState` must be `visible`.
- **`outerWidth > screen.width`** – undetected-chromedriver's own
  `--window-size=1920,1080` / `--start-maximized` args are stripped so the
  real screen geometry wins.
- **Speech recognition error** – Google speech recognition needs network
  access; check connectivity and that `ffmpeg` from `imageio-ffmpeg` works.
- Orphan Chrome processes after an aborted run should be killed before
  measuring anything else.
