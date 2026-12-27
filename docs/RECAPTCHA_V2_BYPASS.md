# Bypassing reCAPTCHA v2 — Spoofing Data, Considerations and Tips

A general reference for automating a real Chrome browser through reCAPTCHA v2
(invisible or checkbox) using the **audio challenge only**, built from the
reference implementation in this repository (`captcha_solver.py`,
`proxy_forwarder.py`).

Everything measured below was observed on Chrome 159.0.8154.113 on Windows at
`1536 × 864` CSS px, DPR `1.25`, UI locale `ja-JP`. Values are examples of a
real browser fingerprint, not constants to hardcode.

---

## 1. How reCAPTCHA v2 works

1. The target page loads `https://www.google.com/recaptcha/api.js` (usually
   `?onload=...&render=explicit`), then a release-specific
   `https://www.gstatic.com/recaptcha/releases/<release>/recaptcha__<hl>.js`.
2. The widget creates an `api2/anchor` iframe for the site key
   (`type=image`, `size=invisible` or normal, `theme`, `hl` language).
3. The site calls `grecaptcha.execute(widgetId)` (invisible) or the user
   clicks the checkbox. A checked anchor may pass without a challenge;
   otherwise an `api2/bframe` challenge iframe opens.
4. The challenge is either an image grid or an audio challenge. The audio
   challenge is opened with `#recaptcha-audio-button`; the clip URL appears in
   `.rc-audiochallenge-tdownload-link` / `#audio-source` / `<audio src>`;
   the answer goes into `#audio-response`; verification is
   `#recaptcha-verify-button`; a new clip is requested with
   `#recaptcha-reload-button`.
5. The bad outcome is `rc-doscaptcha` inside the bframe ("automated queries").
   There is nothing to solve on that page — Google has already refused the
   session.
6. On success the site reads the token from the widget and sends it to its own
   backend, which validates it with Google. Whether the session is then
   logged in, and how the session token is stored, is site-specific.

**There is no proof-of-work in reCAPTCHA v2.** No PoW layer exists in the
recaptcha loader, the anchor/bframe HTML, or `recaptcha__ja.js`; PoW ("HSW"
compute tax) belongs to hCaptcha, and Anubis-style PoW is a different product.
If a session is being rejected, look at the signals in sections 2–3, not at
CPU timing or nonce puzzles.

---

## 2. What reCAPTCHA can see (and therefore what must be spoofed)

The values in "Real value" are what a normal Chrome on the test machine
reported.

### 2.1 Browser identity

| Signal | Real value (example) | How to spoof / handle | Gotcha |
|---|---|---|---|
| `navigator.webdriver` | `false` | patched chromedriver (undetected-chromedriver) in headless; `--disable-blink-features=AutomationControlled` in visible mode | plain ChromeDriver reports `true` unless handled |
| `cdc_*` globals on `document`/`window` | none | uc's patched driver in headless; `useAutomationExtension=False` in visible mode | raw ChromeDriver leaks 8 keys such as `cdc_adoQpoasnfa76pfcZLmcfl_Array` |
| `navigator.userAgent` | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36` | **launch flag `--user-agent=<Chrome/{major}.0.0.0>`** in headless (section 3) | never use a full four-part version in the UA — Chrome's UA reduction reports `major.0.0.0` |
| `navigator.appVersion` | follows the UA string | same | — |
| `navigator.platform` / `vendor` | `Win32` / `Google Inc.` | native | — |
| `userAgentData.brands` | `Google Chrome 159`, `Not/A)Brand 8`, `Chromium 159` | native in both modes | a CDP `Network.setUserAgentOverride` **without** `userAgentMetadata` blanks brands to `[]` and removes `Sec-CH-UA` headers |
| `userAgentData.getHighEntropyValues` | platform `Windows`, platformVersion `19.0.0`, fullVersion `159.0.8154.113`, arch `x86`, bitness `64`, mobile `false`, model `""`, wow64 `false` | native; if overriding UA via CDP, copy the native values into `userAgentMetadata` | the launch `--user-agent` flag keeps brands but blanks `platformVersion` (accepted trade-off; observed passing) |
| `Sec-CH-UA*` headers | native client hints | native | UA-CH headers are only sent on secure origins — test over HTTPS, not plain HTTP |
| `--disable-blink-features=AutomationControlled` | — | set in both modes | defense in depth, harmless |

### 2.2 Screen, window and focus

| Signal | Real value (example) | How to spoof / handle | Gotcha |
|---|---|---|---|
| `screen.width × height` | `1536 × 864` | CDP `Emulation.setDeviceMetricsOverride` with `screenWidth`/`screenHeight` | must be passed together with `width`/`height` or `screen.*` and `window.*` disagree |
| `screen.availWidth × availHeight` | `1536 × 864` | same | — |
| `window.innerWidth × innerHeight` | `1518 × 770` | width − 18, height − 94 (or any plausible inset) | viewport must sit inside the window (`outer > inner`) |
| `window.outerWidth × outerHeight` | visible `1538 × 866`; headless after fix `1536 × 864` | pin `--window-size` to the real screen and strip uc's injected `--window-size=1920,1080` / `--start-maximized` | uc appends those at launch and they win; headless then reports an outer window larger than the whole screen |
| `window.devicePixelRatio` | `1.25` | `deviceScaleFactor` from real OS DPI | read DPI-aware metrics, not virtualised ones |
| `window.screenX/screenY` | `10, 10` onscreen | native | an off-screen headful window (`--window-position=-32000,-32000`) reports `-26214, -26214` and still passed |
| `document.hasFocus()` | visible `true`; headless native `false` | CDP `Emulation.setFocusEmulationEnabled {enabled: true}` | CDP-only, no JS override |
| `document.visibilityState` | `visible` | native; never minimize or fully occlude the window | minimized/occluded windows report `hidden` |

### 2.3 Locale and environment

| Signal | Example value | Handling |
|---|---|---|
| `navigator.language` / `navigator.languages` | `ja` / `["ja"]` | derive from OS locale; pass `--lang` and `--accept-lang` |
| `Accept-Language` header | follows locale | same flags |
| timezone / locale | OS values (e.g. `Asia/Tokyo`, `ja`) | leave native unless you have a reliable mapping to the IP |
| `navigator.plugins.length` / `mimeTypes.length` | `5` / `2` | native |
| `hardwareConcurrency` / `deviceMemory` | `8` / `16` | native — do not fake |
| `maxTouchPoints` | `0` on desktop | native — do not fake to `1` |
| `pdfViewerEnabled` | `true` | native |
| `window.chrome` keys | `loadTimes`, `csi`, `app` | native — do not inject a fake `chrome.runtime` |
| `Notification.permission` / permissions query | `prompt` | native |
| `mediaDevices.enumerateDevices()` | audioinput, videoinput, audiooutput | native |
| `speechSynthesis.getVoices()` | `0` in both modes on the test box | native |
| `navigator.connection` | e.g. `{effectiveType: "4g", rtt: 50, downlink: ~1.5}` | native |
| storage | quota ~10 GB, localStorage works | native |

### 2.4 Rendering and behavioural surfaces — do NOT patch

These were compared headless vs. visible and were **identical**. Patching them
only adds detection risk:

| Signal | Observed on test machine |
|---|---|
| WebGL vendor / renderer | real GPU, e.g. `Google Inc. (Intel)` / `ANGLE (Intel, Intel(R) Iris(R) Xe Graphics …, D3D11)` — never `SwiftShader` |
| WebGL2 | available |
| Canvas 2D `toDataURL` SHA-256 | identical headless / visible |
| `OfflineAudioContext` render SHA-256 | identical headless / visible |
| `requestAnimationFrame` cadence | 62 frames/s, avg 16.6 ms |
| Cookies and localStorage on target page | identical |
| HTTPS request headers | identical apart from server-generated headers |

**Rule: no JS own-property injection, no `Object.defineProperty` on
`navigator`/`window`, no Proxy wrappers.** Earlier versions of the reference
implementation injected own-properties and those own-properties were themselves
the detection vector. Use Chrome switches and CDP `Emulation` / `Network`
commands only.

### 2.5 Network and IP reputation

| Signal | Handling |
|---|---|
| IP reputation (residential vs datacenter/VPN) | rotate per session: pass `--proxy http://user:pass@host:port` to the solver |
| Proxy credentials | Chrome cannot take `user:pass@` in `--proxy-server`, and current stable Chrome ignores `--load-extension` for unpacked extensions. The reference implementation (`proxy_forwarder.py`) runs a loopback forwarder that injects `Proxy-Authorization: Basic` upstream |
| WebRTC leak | `--force-webrtc-ip-handling-policy=disable_non_proxied_udp` whenever a proxy is configured |
| Proxy list API | e.g. a provider endpoint returning entries with `proxy_address`, `port`, `username`, `password`, `country_code` (paginated, parameters are provider-specific) |
| Exhausted proxy plan | HTTP `402 Payment Required` on `CONNECT` with a provider-specific reason header (e.g. `bandwidthlimit`) — a plan issue, not a code bug |
| Bad proxy credentials | HTTP `407 Proxy Authentication Required` |
| Dead tunnel | `net::ERR_TUNNEL_CONNECTION_FAILED` in Chrome; pre-filter proxies with a real `CONNECT` request, not just a TCP connect |

### 2.6 Behavioural and session state

| Signal | Handling |
|---|---|
| Fresh profile per attempt | yes — temp `user-data-dir` per session; never share a profile between targets |
| Browser launch cost | a full Chrome launch costs ~2 s solo. Reusing one browser and wiping cookies/cache/localStorage/sessionStorage/history via `reset_session()` cuts steady-state cost to ~0.1–1 s |
| History / aged cookies | none in a fresh profile. Known weak point: reCAPTCHA weighs cookie age and Google identity, so a fresh profile always looks new |
| Mouse movement | sweep the viewport in several stepwise moves; step onto an element before clicking |
| Typing | for the CAPTCHA answer, type character by character with 30–120 ms jitter and occasional pauses |
| Pacing | random sleeps between actions; stagger parallel threads so sessions do not start in lockstep |
| Parallelism | each worker needs its own browser process; serialize browser launches and give each session a private copy of the patched chromedriver |

---

## 3. Critical: the UA must be clean *before the first network request*

This was the root cause of headless being refused while a visible window on the
same IP passed.

Chrome with `--headless=new` starts with `HeadlessChrome/159.0.0.0` in its
User-Agent. Even if you later call CDP `Network.setUserAgentOverride`, Chrome
has already contacted Google background services during startup. The observed
result was immediate `rc-doscaptcha` on the challenge, even on a clean IP.

Controlled A/B results on the same IP (visible passed while headless was being
refused):

| Headless variant | Result |
|---|---|
| `--user-agent` launch flag + previous settings | **PASS** (51.0 s) |
| `--user-agent` launch flag + stripped window args + focus emulation + metadata fallback | **PASS** (49.8 s) |
| no `--user-agent` flag, everything else unchanged | **FAIL `rc-doscaptcha`** |
| no `--user-agent` flag, all other hardening enabled | **FAIL `rc-doscaptcha`** five times in a row |

Rules:

1. **Always pass `--user-agent=<Chrome/{major}.0.0.0>` at launch in headless
   mode.** Reference: `CaptchaSolver._setup_undetected` and the headless
   branch of `_setup_regular`.
2. In visible mode keep Chrome's native UA (no `--user-agent` flag) so UA-CH
   high-entropy fields stay intact.
3. Apply CDP overrides (`Emulation.setDeviceMetricsOverride`,
   `Emulation.setFocusEmulationEnabled`, and a UA override only if the native
   UA still contains `Headless`) **before** navigating to the target page.
4. If you must override the UA over CDP, read the native UA-CH metadata first
   from a trustworthy origin (a one-request localhost HTTP server counts) and
   pass it as `userAgentMetadata`. Otherwise `navigator.userAgentData` and
   `Sec-CH-UA` become empty. Reference: `_native_ua_metadata()`.

---

## 4. Data required for a general solver

### 4.1 Inputs

| Item | Format / example | Notes |
|---|---|---|
| Target URL | e.g. `https://<site>/page-with-recaptcha` | where the reCAPTCHA v2 widget lives |
| Site key | public key from the page (e.g. in the `data-sitekey` attribute or JS config) | needed to identify the anchor/bframe requests when debugging |
| Trigger selector (optional) | `--trigger-selector CSS` | click this element to open an invisible reCAPTCHA; otherwise the checkbox is ticked |
| Proxy (optional) | `--proxy http://user:pass@host:port` | one proxy for the browser session |
| Retries | `--retries N`, default 2 | number of full attempts before giving up |
| Headless | `--headless` / visible by default | |
| Output | response token on stdout, or `--json` | `{"ok": true, "token": "..."}` |

### 4.2 Runtime constants in the reference implementation

| Constant / behaviour | Value |
|---|---|
| UA override | `Chrome/{major}.0.0.0` taken from the Windows `BLBeacon` registry version |
| Chrome binary | auto-detected (Program Files / LocalAppData / App Paths registry) |
| Display | DPI-aware `_display_info()` → `(width, height, scale)`; on the test box `(1536, 864, 1.25)` |
| Viewport | `width − 18` × `height − 94` |
| Rate-limit handling | `rc-doscaptcha` / dead buttons → status `rate_limited`, 5 s pause, retry |
| Browser launch attempts | 3, each followed by a 40 × 0.5 s readiness loop |
| Audio rounds | up to 3, each with a fresh clip |
| Audio source polling | 8 polls, 0.3–0.7 s apart |
| Token wait | up to 10 s for `#g-recaptcha-response` after a solved challenge |
| Dependencies | `requests`, `selenium`, `SpeechRecognition`, `undetected-chromedriver`, `imageio-ffmpeg` |

### 4.3 Site-specific data you must fill in per target

| Item | How to find it |
|---|---|
| Target URL | the page that renders the reCAPTCHA v2 widget (checkbox or invisible) |
| Trigger element | for invisible reCAPTCHA, the button that calls `grecaptcha.execute()` — pass its CSS selector as `--trigger-selector` |
| Response field | by default the hidden `#g-recaptcha-response` textarea / `grecaptcha.getResponse()`; read the returned token here |

---

## 5. Step-by-step solve flow (reference implementation)

1. `RecaptchaV2Solver.__init__` → `_setup_undetected` (headless) or
   `_setup_regular` (visible). Launch Chrome with a clean UA and locale.
2. `_apply_display_overrides`:
   - if the native UA contains `Headless` → read native UA-CH metadata from a
     loopback page and call `Network.setUserAgentOverride` with metadata;
   - `Emulation.setFocusEmulationEnabled`;
   - `Emulation.setDeviceMetricsOverride`.
3. Navigate to the target page, pause briefly, call
   `_simulate_mouse_movement()`.
4. Click the trigger selector if given, otherwise switch into the anchor iframe
   and `_human_click` `#recaptcha-anchor` (the checkbox).
5. Wait for the challenge iframe (`iframe[src*='bframe']`), switch into it, and
   check for `rc-doscaptcha` (`_check_rate_limit`). A refused session returns
   `rate_limited`.
6. Click `#recaptcha-audio-button`, poll for a clip URL from
   `.rc-audiochallenge-tdownload-link` / `#audio-source` / `<audio src>`.
7. Download the clip **inside the page** with
   `fetch(url, {credentials: 'include'})` → base64 (Chrome supplies cookies
   and DNS); fall back to `requests` with cookies and a
   `Referer: https://www.google.com/recaptcha/api2/bframe` header. Log HTTP
   status and byte size. If the download fails, reload for a fresh clip rather
   than aborting.
8. Convert with `ffmpeg` (`imageio_ffmpeg.get_ffmpeg_exe()`) to 16 kHz mono WAV
   twice (normal and `atempo=0.85`) in parallel and run speech recognition
   (`SpeechRecognition`, `en-US`), keeping the higher-confidence transcript.
9. Type the transcript into `#audio-response` with `_human_type`, click
   `#recaptcha-verify-button`, then `_check_solved()` (response token present,
   or anchor `aria-checked=true`). Up to 3 rounds with fresh clips.
10. `_wait_for_token()` reads the final token from
    `textarea#g-recaptcha-response` / `input[name='g-recaptcha-response']` /
    `grecaptcha.getResponse()` and returns it.

---

## 6. Rate limiting: what `rc-doscaptcha` means and how to react

- `[class*='rc-doscaptcha']` inside the bframe means Google refused to serve a
  challenge. It is not a solvable captcha.
- Recovery requires **idle time**. Active retrying extends the penalty window.
  Expect waits on the order of minutes (the reference uses 120 s, then
  240/480/900 s).
- Track rate limits **per proxy**, not globally, so one throttled IP does not
  stall the others.
- A throttled session was never judged, so retry it after the gate clears
  (up to 2×) instead of writing it off.
- Avoid repeated failed or abandoned challenges from one IP — clicking the
  audio button without solving appears to hurt the IP's standing.
- A throttle is reported as `rate_limited`; the solver does not try to solve a
  refused challenge.

---

## 7. Diagnostics cheat-sheet

| Symptom | Likely cause | Check | Fix |
|---|---|---|---|
| `rc-doscaptcha` every time in headless, visible fine on same IP | `HeadlessChrome` UA leaked at launch | is `--user-agent` passed at launch? | add the launch flag (section 3) |
| `userAgentData.brands` is `[]`, no `Sec-CH-UA` header | CDP UA override without metadata | evaluate `navigator.userAgentData` on HTTPS | pass native metadata, or don't override UA when the launch flag already cleaned it |
| `platformVersion` empty | launch `--user-agent` blanks it | `getHighEntropyValues(['platformVersion'])` | accepted trade-off; brands stay intact and this passed |
| `outerWidth` > `screen.width` | uc's `--window-size=1920,1080` / `--start-maximized` won | read `outerWidth`, `screen.width` | strip uc's window args |
| `document.hasFocus()` false in headless | no window focus | evaluate it | `Emulation.setFocusEmulationEnabled` |
| `cdc_*` keys present in visible mode | missing `useAutomationExtension=False` | `Object.keys(document).filter(k => /cdc_/i.test(k))` | add the option |
| Visible: `No audio source found` / `No fresh clip after reload` | window hidden/occluded or clip not ready | `document.visibilityState`, `outerWidth` | keep the window visible; reload for a fresh clip |
| `Failed to download audio` | browser fetch returned empty / non-200 | log shows `status=` and `size=` | reload clip; check proxy |
| `402 Payment Required` on proxy `CONNECT` | proxy plan bandwidth exhausted | provider reason header | use another proxy/seed, or wait for renewal |
| `407 Proxy Authentication Required` | wrong proxy credentials | proxy URL user:pass | fix credentials |
| `ERR_TUNNEL_CONNECTION_FAILED` | dead proxy tunnel | CONNECT probe | switch to another proxy (`--proxy`) |
| `No reCAPTCHA checkbox` | widget is invisible or not loaded yet | page DOM / iframe list | pass `--trigger-selector` or wait for the widget |
| Token missing after audio success | site stores the token elsewhere | read `_get_response_token` log | read the token from `grecaptcha.getResponse()` or the site's callback |
| Proxy list HTTP 400 | missing required parameter | request URL | check provider docs |

---

## 8. Measured baseline (example machine)

```
Chrome:               159.0.8154.113
UA:                     Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36
UA-CH brands:         "Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159"
UA-CH platform:       Windows, platformVersion 19.0.0 (only when launch --user-agent is not used)
full version:         159.0.8154.113
screen:                1536 x 864   avail 1536 x 864   DPR 1.25
viewport (CDP):       1518 x 770
outer (visible):      1538 x 866
outer (headless fix): 1536 x 864
hasFocus:             true in both after CDP        visibilityState: visible
language(s):          ja / ["ja"]                  Accept-Language: ja
WebGL:                 Google Inc. (Intel) / ANGLE (Intel, Intel(R) Iris(R) Xe Graphics (0x00009A49) Direct3D11 vs_5_0 ps_5_0, D3D11)
plugins / mimeTypes:  5 / 2
webdriver:            false      cdc_ keys: 0
timezone / locale:    Asia/Tokyo / ja
```

Verified with this code on a clean IP, headless with no proxy: the audio
challenge solves consistently and the token is returned from
`#g-recaptcha-response`, with zero `rate_limited` results.

---

## 9. Hard-won tips

1. **Spoof the UA at launch, not after.** This was the one thing that decided
   pass vs. block.
2. **Never override UA without metadata** — you silently delete Client Hints.
3. **Fix geometry from the screen up**: `screen`, `outer`, `inner`, DPR and
   window position must be mutually plausible (`outer ≤ screen`,
   `inner < outer`).
4. **Emulate focus, not visibility** — headless is already `visible`; it only
   lacks focus.
5. **Do not inject JS.** No own-property `navigator` wrappers, no fake
   `window.chrome.runtime`. Use CDP and Chrome switches only.
6. **Keep the visible path simple**: plain ChromeDriver with
   `useAutomationExtension=False` already has no `cdc_*` keys and produces a
   real, visible, focused window.
7. **One fresh profile per attempt**, and one IP per attempt when possible.
8. **Don't conflate an IP quota with a code defect.** Same code, same IP:
   visible passed while headless failed until the launch UA was fixed.
9. **Treat a throttle as "not judged".** Wait for the gate, then retry; a
   `rate_limited` result is not the same as a failed solve.
11. **Probe proxies with a real CONNECT**, not a TCP connect. A port can accept
    and still answer `402`/`407`.
12. **Network errors have meanings**: `402` (proxy plan out of traffic), `407`
    (bad proxy credentials), `ERR_TUNNEL_CONNECTION_FAILED` (dead tunnel),
    `401` (bad API token), `403` (suspended), `429` (rate limited).
13. **Cache seed tokens** so the expensive captcha solve happens once.
14. **Logging should flush per line**: long-running parallel jobs that redirect
    stdout block-buffer on Windows unless each line is flushed (the reference
    implementation's `log()` does this). `python -u` helps when using plain
    `print`.
15. **Clean up orphan Chrome processes** after aborted runs before measuring
    anything else.
