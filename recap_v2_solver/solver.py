#!/usr/bin/env python3
"""Standalone reCAPTCHA v2 audio-challenge solver.

Drives a real Chrome browser (plain Selenium in visible mode,
undetected-chromedriver in headless mode), opens the reCAPTCHA v2 checkbox
challenge, switches it to the audio challenge, transcribes the clip with
Google speech recognition and returns the resulting response token.
"""

import base64
import os
import random
import shutil
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

import requests
import speech_recognition as sr
import undetected_chromedriver as uc
from selenium import webdriver
from selenium.webdriver.common.action_chains import ActionChains
from selenium.webdriver.common.by import By
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.support import expected_conditions as EC
from selenium.webdriver.support.ui import WebDriverWait

from .proxy_forwarder import ProxyForwarder
from .log_utils import log

# undetected-chromedriver patches one shared chromedriver binary and kills
# running instances of it, so concurrent sessions need serialised launches
# plus a private copy of the patched driver.
BROWSER_LAUNCH_LOCK = threading.Lock()
_SHARED_UC_DRIVER = os.path.join(
    os.environ.get('APPDATA', ''), 'undetected_chromedriver', 'undetected_chromedriver.exe'
)

_FALLBACK_UA = ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
                 '(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36')


# uc objects that fail mid-launch are discarded without a chance to clean up,
# and their __del__ then raises WinError 6 on the dead handle at shutdown.
_orig_uc_quit = uc.Chrome.quit


def _quiet_uc_quit(self):
    try:
        _orig_uc_quit(self)
    except Exception:
        pass


uc.Chrome.quit = _quiet_uc_quit


def _read_registry(path, name):
    try:
        import winreg
    except ImportError:
        return None
    for root in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
            try:
                with winreg.OpenKey(root, path, 0, winreg.KEY_READ | view) as key:
                    return winreg.QueryValueEx(key, name)[0]
            except OSError:
                continue
    return None


def _find_chrome():
    for env in ('PROGRAMFILES', 'PROGRAMFILES(X86)', 'LOCALAPPDATA'):
        base = os.environ.get(env)
        if not base:
            continue
        path = os.path.join(base, 'Google', 'Chrome', 'Application', 'chrome.exe')
        if os.path.exists(path):
            return path
    reg = _read_registry(r'SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe', '')
    if reg and os.path.exists(reg):
        return reg
    return None


def _chrome_version():
    ver = _read_registry(r'SOFTWARE\Google\Chrome\BLBeacon', 'version')
    return ver if isinstance(ver, str) and ver.count('.') >= 2 else None


def _user_agent():
    # Chrome freezes the UA to major.0.0.0 (UA reduction); a full version
    # string here would be an instant spoof signal.
    ver = _chrome_version()
    if ver:
        major = ver.split('.')[0]
        return (f'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
                f'(KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36')
    return _FALLBACK_UA


def _display_info():
    """Return (width, height, scale) as Chrome sees them: CSS-pixel screen
    size and devicePixelRatio.

    The process starts DPI-unaware, so Windows virtualizes our metrics -- we
    would read 96 DPI and a shrunken screen while Chrome reports the real
    1.25 devicePixelRatio. Become DPI-aware first, then divide the physical
    size down to the CSS pixels that window.screen exposes.
    """
    try:
        import ctypes
        user32 = ctypes.windll.user32
        try:
            user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
        except Exception:
            try:
                ctypes.windll.shcore.SetProcessDpiAwareness(2)
            except Exception:
                pass

        width = user32.GetSystemMetrics(0)
        height = user32.GetSystemMetrics(1)
        scale = round(user32.GetDpiForSystem() / 96.0, 2)
        if width > 0 and height > 0 and scale > 0:
            return round(width / scale), round(height / scale), scale
    except Exception:
        pass
    return 1920, 1080, 1.0


def _ui_locale():
    try:
        import ctypes
        buf = ctypes.create_unicode_buffer(85)
        if ctypes.windll.kernel32.GetUserDefaultLocaleName(buf, 85) and buf.value:
            return buf.value
    except Exception:
        pass
    return 'en-US'


def _private_uc_driver():
    """Per-session copy of the patched chromedriver, or None to let uc bootstrap."""
    try:
        if not os.path.exists(_SHARED_UC_DRIVER):
            return None
        dst_dir = tempfile.mkdtemp(prefix='ucdrv-')
        dst = os.path.join(dst_dir, 'chromedriver.exe')
        shutil.copy2(_SHARED_UC_DRIVER, dst)
        return dst
    except Exception:
        return None


def _proxy_server_arg(proxy_url):
    """Chrome's --proxy-server wants scheme://host:port with no credentials."""
    p = urlparse(proxy_url)
    host = p.hostname or proxy_url
    port = p.port
    scheme = p.scheme or 'http'
    return f'{scheme}://{host}:{port}' if port else f'{scheme}://{host}'


def _is_proxy_error(message):
    """Chrome's verdict when the proxy itself is the problem."""
    lowered = message.lower()
    return any(token in lowered for token in (
        'err_tunnel_connection_failed',
        'err_proxy_connection_failed',
        'err_proxy_changed',
        'err_no_supported_proxies',
        'err_tunnel_connection_aborted',
    ))


_UA_METADATA_JS = """
const done = arguments[arguments.length - 1];
(async () => {
  const uad = navigator.userAgentData;
  if (!uad) { done(null); return; }
  const high = await uad.getHighEntropyValues([
    'architecture', 'bitness', 'brands', 'fullVersionList', 'mobile',
    'model', 'platform', 'platformVersion', 'uaFullVersion', 'wow64']);
  done(high);
})();
"""


def _native_ua_metadata(driver):
    """Read the browser's real UA-CH metadata from a trustworthy origin.

    navigator.userAgentData is only exposed on secure contexts, so a
    one-request loopback server is spun up for the read. The result is what
    Network.setUserAgentOverride needs to keep Sec-CH-UA / userAgentData
    consistent when the UA string is overridden (headless needs that to
    drop 'Headless'), instead of blanking them out.
    """
    import threading as _threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    html = b'<!doctype html><meta charset="utf-8"><title>.</title>'

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.send_header('Content-Length', str(len(html)))
            self.end_headers()
            self.wfile.write(html)

        def log_message(self, *a):
            pass

    server = HTTPServer(('127.0.0.1', 0), _Handler)
    port = server.server_address[1]
    _threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        driver.get(f'http://127.0.0.1:{port}/')
        high = driver.execute_async_script(_UA_METADATA_JS)
    except Exception:
        high = None
    finally:
        try:
            server.shutdown()
            server.server_close()
        except Exception:
            pass
    if not isinstance(high, dict):
        return None
    return {
        'brands': high.get('brands') or [],
        'fullVersionList': high.get('fullVersionList') or [],
        'fullVersion': high.get('uaFullVersion') or '',
        'platform': high.get('platform') or '',
        'platformVersion': high.get('platformVersion') or '',
        'architecture': high.get('architecture') or '',
        'model': high.get('model') or '',
        'mobile': bool(high.get('mobile')),
        'bitness': high.get('bitness') or '',
        'wow64': bool(high.get('wow64')),
    }


_ANCHOR_SELECTORS = (
    "iframe[src*='recaptcha'][src*='anchor']",
    "iframe[title*='reCAPTCHA']",
    "iframe[src*='recaptcha']",
)

_BFRAME_SELECTORS = (
    "iframe[title*='challenge']",
    "iframe[src*='recaptcha'][src*='bframe']",
    "iframe[src*='bframe']",
)

_TOKEN_SELECTORS = (
    "textarea#g-recaptcha-response",
    "textarea[name='g-recaptcha-response']",
    "input#g-recaptcha-response",
    "input[name='g-recaptcha-response']",
    "#g-recaptcha-response",
)


class RecaptchaV2Solver:
    def __init__(self, headless=False, proxy=None):
        self.driver = None
        self.headless = headless
        self.proxy = proxy
        self._proxy_forwarder = None
        self.rate_limited = False
        self.user_agent = _user_agent()
        self.locale = _ui_locale()
        self.lang = self.locale.split('-')[0]
        if self.lang == 'en':
            self.accept_lang = 'en-US,en;q=0.9'
        else:
            self.accept_lang = f'{self.lang},en-US;q=0.9,en;q=0.8'
        self.setup_browser()

    # ---------------------------------------------------------------- browser

    def setup_browser(self):
        if self.headless:
            # Chrome's own headless mode is what reCAPTCHA treats as a bot,
            # so headless goes through undetected-chromedriver plus the CDP
            # normalisation in _apply_display_overrides below.
            self._setup_undetected()
        else:
            # A real visible window is already the strongest signal; plain
            # selenium keeps it simplest and has no cdc_* globals once
            # useAutomationExtension is off.
            self._setup_regular()

    def _apply_display_overrides(self):
        width, height, scale = _display_info()
        try:
            # execute_async_script needs headroom for the clip fetch
            self.driver.set_script_timeout(30)
        except Exception:
            pass

        try:
            native_ua = self.driver.execute_script(
                'return navigator.userAgent;') or ''
        except Exception:
            native_ua = self.user_agent

        if 'Headless' in native_ua:
            # Only the headless token needs removing. The override is given
            # the browser's own UA-CH metadata so Sec-CH-UA, sec-ch-ua-*
            # headers and navigator.userAgentData stay exactly as Chrome
            # reports them (a metadata-less override blanks them all out).
            metadata = _native_ua_metadata(self.driver)
            params = {'userAgent': native_ua.replace('Headless', '')}
            if metadata:
                params['userAgentMetadata'] = metadata
            try:
                self.driver.execute_cdp_cmd(
                    'Network.setUserAgentOverride', params)
                log("  [SOLVER] User-Agent normalised")
            except Exception as e:
                log(f"  [SOLVER] UA override failed: {e}")

        try:
            # Headless has no window for the page to be focused by, which
            # is a visible-mode-only property otherwise.
            self.driver.execute_cdp_cmd(
                'Emulation.setFocusEmulationEnabled', {'enabled': True})
        except Exception:
            pass

        try:
            # screenWidth/screenHeight are required alongside width/height or
            # screen.* and window.* disagree. Viewport sits just under the
            # window size so outerWidth > innerWidth like a real window.
            self.driver.execute_cdp_cmd('Emulation.setDeviceMetricsOverride', {
                'width': width - 18,
                'height': height - 94,
                'screenWidth': width,
                'screenHeight': height,
                'deviceScaleFactor': scale,
                'mobile': False,
            })
        except Exception as e:
            log(f"  [SOLVER] screen override failed: {e}")

    def _apply_proxy(self, options):
        """Route the browser through a proxy; authenticated ones get a local
        forwarder because Chrome cannot take credentials itself."""
        if not self.proxy:
            return
        target = self.proxy
        if urlparse(self.proxy).username:
            self._proxy_forwarder = ProxyForwarder(self.proxy)
            target = self._proxy_forwarder.url
        options.add_argument(f'--proxy-server={target}')
        # Do not let WebRTC send UDP straight out from the real IP while the
        # rest of the browser is on a proxy.
        options.add_argument(
            '--force-webrtc-ip-handling-policy=disable_non_proxied_udp')
        log(f"  [SOLVER] Proxy: {_proxy_server_arg(self.proxy)}")

    def _setup_undetected(self):
        mode = 'headless' if self.headless else 'visible'
        log(f"  [SOLVER] Using undetected-chromedriver ({mode})")
        chrome = _find_chrome()
        width, height, _ = _display_info()
        version_main = None
        ver = _chrome_version()
        if ver:
            try:
                version_main = int(ver.split('.')[0])
            except ValueError:
                version_main = None

        last_err = None
        for attempt in range(3):
            # uc mutates ChromeOptions on start, so build a fresh one each try
            options = uc.ChromeOptions()
            orig_add_argument = options.add_argument

            def add_argument(arg, *a, _orig=orig_add_argument, **kw):
                # uc appends its own 1920x1080 / --start-maximized at launch,
                # which would override our real screen geometry (and leave
                # outerWidth larger than screen in headless).
                if arg in ('--window-size=1920,1080', '--start-maximized'):
                    return
                return _orig(arg, *a, **kw)

            options.add_argument = add_argument
            options.add_argument('--no-sandbox')
            options.add_argument('--disable-dev-shm-usage')
            options.add_argument('--disable-blink-features=AutomationControlled')
            options.add_argument(f'--window-size={width},{height}')
            options.add_argument(f'--lang={self.lang}')
            options.add_argument(f'--accept-lang={self.accept_lang}')
            # Must be set at launch: without it Chrome starts as
            # HeadlessChrome and background requests reach Google with that
            # UA before any CDP override exists.
            options.add_argument(f'--user-agent={self.user_agent}')
            self._apply_proxy(options)
            if chrome:
                options.binary_location = chrome

            kwargs = dict(options=options, headless=self.headless,
                          use_subprocess=True)
            if version_main:
                kwargs['version_main'] = version_main

            try:
                driver_path = _private_uc_driver()
                if driver_path:
                    # Each session gets its own patched chromedriver copy, so
                    # launches do not need to serialize on the shared binary.
                    kwargs['driver_executable_path'] = driver_path
                    self.driver = uc.Chrome(**kwargs)
                else:
                    with BROWSER_LAUNCH_LOCK:
                        self.driver = uc.Chrome(**kwargs)

                ready_err = None
                for _ in range(40):
                    try:
                        self.driver.execute_script('return true')
                        ready_err = None
                        break
                    except Exception as e:
                        ready_err = e
                        time.sleep(0.5)
                if ready_err is not None:
                    raise RuntimeError(f'window never became ready: {ready_err}')

                log("  [SOLVER] Browser started")
                last_err = None
                break
            except Exception as e:
                last_err = e
                log(f"  [SOLVER] launch attempt {attempt + 1}/3 failed: {e}")
                try:
                    self.driver.quit()
                except Exception:
                    pass
                self.driver = None
                time.sleep(2)

        if last_err is not None or self.driver is None:
            log(f"  [SOLVER] undetected-chromedriver failed: {last_err}")
            log("  [SOLVER] Falling back to regular selenium")
            self._setup_regular()
            return

        self._apply_display_overrides()

    def _setup_regular(self):
        log("  [SOLVER] Using regular selenium")
        width, height, _ = _display_info()
        chrome = _find_chrome()

        options = Options()
        if self.headless:
            options.add_argument('--headless=new')
        options.add_argument('--no-sandbox')
        options.add_argument('--disable-dev-shm-usage')
        options.add_argument('--disable-blink-features=AutomationControlled')
        options.add_experimental_option('excludeSwitches', ['enable-automation'])
        options.add_experimental_option('useAutomationExtension', False)
        options.add_argument(f'--window-size={width},{height}')
        options.add_argument(f'--lang={self.lang}')
        options.add_argument(f'--accept-lang={self.accept_lang}')
        if self.headless:
            # The fallback path in headless mode has the same HeadlessChrome
            # leak at launch otherwise. Visible mode keeps Chrome's native
            # UA (already reduced) so UA-CH high-entropy fields stay intact.
            options.add_argument(f'--user-agent={self.user_agent}')
        self._apply_proxy(options)
        if chrome:
            options.binary_location = chrome

        try:
            with BROWSER_LAUNCH_LOCK:
                self.driver = webdriver.Chrome(options=options)
        except Exception as e:
            log(f"  [SOLVER] Chrome start failed: {e}")
            raise

        self._apply_display_overrides()

    # ------------------------------------------------------------ human feel

    def _human_type(self, element, text):
        try:
            element.click()
            time.sleep(random.uniform(0.1, 0.25))
        except Exception:
            pass

        for char in text:
            element.send_keys(char)
            time.sleep(random.uniform(0.03, 0.12))
            if random.random() < 0.08:
                time.sleep(random.uniform(0.15, 0.4))
            if not char.isalnum():
                time.sleep(random.uniform(0.02, 0.06))

    def _mouse_move_cdp(self, x, y):
        self.driver.execute_cdp_cmd('Input.dispatchMouseEvent', {
            'type': 'mouseMoved', 'x': float(x), 'y': float(y),
            'button': 'none', 'buttons': 0,
        })

    def _human_click(self, element):
        """Move the pointer onto the element in small steps, then click."""
        # Top-level pages can be driven with fast CDP mouse events. Inside an
        # iframe the coordinates need the frame offset, which ActionChains
        # handles for us.
        try:
            info = self.driver.execute_script(
                "const r = arguments[0].getBoundingClientRect();"
                "return {x: r.left + r.width / 2, y: r.top + r.height / 2,"
                " w: r.width, h: r.height, top: window === window.top};",
                element)
            if info and info.get('top'):
                x, y = float(info['x']), float(info['y'])
                w = max(float(info.get('w') or 1), 1.0)
                h = max(float(info.get('h') or 1), 1.0)
                start_x = x + random.uniform(-w * 0.4, w * 0.4)
                start_y = y + random.uniform(-h * 0.4, h * 0.4)
                steps = random.randint(4, 8)
                for i in range(1, steps + 1):
                    t = i / steps
                    nx = start_x + (x - start_x) * t + random.uniform(-1.0, 1.0)
                    ny = start_y + (y - start_y) * t + random.uniform(-1.0, 1.0)
                    self._mouse_move_cdp(nx, ny)
                    time.sleep(random.uniform(0.01, 0.035))
                self._mouse_move_cdp(x, y)
                time.sleep(random.uniform(0.05, 0.15))
                self.driver.execute_cdp_cmd('Input.dispatchMouseEvent', {
                    'type': 'mousePressed', 'x': x, 'y': y,
                    'button': 'left', 'buttons': 1, 'clickCount': 1})
                time.sleep(random.uniform(0.03, 0.08))
                self.driver.execute_cdp_cmd('Input.dispatchMouseEvent', {
                    'type': 'mouseReleased', 'x': x, 'y': y,
                    'button': 'left', 'buttons': 0, 'clickCount': 1})
                time.sleep(random.uniform(0.03, 0.08))
                return
        except Exception:
            pass
        try:
            size = element.size or {}
            w = max(float(size.get('width', 1)), 1.0)
            h = max(float(size.get('height', 1)), 1.0)
            # Selenium 4 offsets are relative to the element's in-view
            # center point, so keep them inside the element's bounds.
            start_x = random.uniform(-w * 0.4, w * 0.4)
            start_y = random.uniform(-h * 0.4, h * 0.4)
            steps = random.randint(3, 5)
            actions = ActionChains(self.driver)
            for i in range(1, steps + 1):
                t = i / steps
                dx = start_x * (1 - t) + random.uniform(-1.0, 1.0)
                dy = start_y * (1 - t) + random.uniform(-1.0, 1.0)
                actions.move_to_element_with_offset(element, int(dx), int(dy))
                actions.pause(random.uniform(0.01, 0.03))
            actions.move_to_element(element)
            actions.pause(random.uniform(0.05, 0.15))
            actions.click()
            actions.pause(random.uniform(0.03, 0.08))
            actions.perform()
        except Exception:
            try:
                element.click()
            except Exception:
                pass

    def _simulate_mouse_movement(self):
        """A few smooth moves across the viewport before interacting."""
        try:
            width = float(self.driver.execute_script('return window.innerWidth;') or 0)
            height = float(self.driver.execute_script('return window.innerHeight;') or 0)
            if width <= 0 or height <= 0:
                width, height = 1200.0, 700.0
            x, y = width / 2.0, height / 2.0
            for _ in range(random.randint(2, 4)):
                tx = random.uniform(width * 0.15, width * 0.85)
                ty = random.uniform(height * 0.15, height * 0.85)
                steps = random.randint(4, 7)
                for i in range(1, steps + 1):
                    t = i / steps
                    nx = x + (tx - x) * t + random.uniform(-2, 2)
                    ny = y + (ty - y) * t + random.uniform(-2, 2)
                    self._mouse_move_cdp(nx, ny)
                    time.sleep(random.uniform(0.01, 0.03))
                x, y = tx, ty
                time.sleep(random.uniform(0.04, 0.12))
        except Exception:
            pass

    # ------------------------------------------------------------ detection

    def _check_rate_limit(self, structural_only=False):
        """Rate-limit check by DOM structure only (language-agnostic).

        structural_only skips the disabled-buttons heuristic, which is not
        trustworthy while a challenge frame is still loading or a clip is
        still coming down.
        """
        for selector in ("[class*='rc-doscaptcha']", "[class*='doscaptcha']"):
            try:
                if self.driver.find_elements(By.CSS_SELECTOR, selector):
                    log(f"  [SOLVER] Rate limit detected (DOM: {selector})")
                    self.rate_limited = True
                    return True
            except Exception:
                continue

        if structural_only:
            return False

        # Disabled buttons alone are transient while a clip loads, so only
        # treat it as rate-limiting when they stay dead across a short wait.
        try:
            audio_btn = self.driver.find_element(By.ID, 'recaptcha-audio-button')
            reload_btn = self.driver.find_element(By.ID, 'recaptcha-reload-button')
            dead = ('disabled' in (audio_btn.get_attribute('class') or '') and
                    'disabled' in (reload_btn.get_attribute('class') or ''))
            if dead:
                time.sleep(1.5)
                try:
                    audio_btn = self.driver.find_element(By.ID, 'recaptcha-audio-button')
                    dead = 'disabled' in (audio_btn.get_attribute('class') or '')
                except Exception:
                    dead = True
                tables = self.driver.find_elements(
                    By.CSS_SELECTOR, "[class*='rc-imageselect-table']")
                if dead and not tables:
                    log("  [SOLVER] Rate limit detected (buttons disabled)")
                    self.rate_limited = True
                    return True
        except Exception:
            pass
        return False

    def _get_response_token(self):
        """Read the reCAPTCHA response token from the page, if present."""
        try:
            self.driver.switch_to.default_content()
        except Exception:
            pass
        for selector in _TOKEN_SELECTORS:
            try:
                for elem in self.driver.find_elements(By.CSS_SELECTOR, selector):
                    value = elem.get_attribute('value')
                    if value and value.strip():
                        return value.strip()
            except Exception:
                continue
        try:
            token = self.driver.execute_script(
                "try { if (window.grecaptcha && typeof grecaptcha.getResponse === 'function')"
                " { return grecaptcha.getResponse(); } } catch (e) {}"
                "return null;")
            if token and str(token).strip():
                return str(token).strip()
        except Exception:
            pass
        return None

    def _anchor_checked(self):
        try:
            self.driver.switch_to.default_content()
            for selector in _ANCHOR_SELECTORS:
                try:
                    frame = self.driver.find_element(By.CSS_SELECTOR, selector)
                    self.driver.switch_to.frame(frame)
                    anchor = self.driver.find_element(By.ID, 'recaptcha-anchor')
                    checked = anchor.get_attribute('aria-checked')
                    self.driver.switch_to.default_content()
                    if checked is not None:
                        return checked == 'true'
                except Exception:
                    try:
                        self.driver.switch_to.default_content()
                    except Exception:
                        pass
                    continue
        except Exception:
            pass
        try:
            self.driver.switch_to.default_content()
        except Exception:
            pass
        return False

    def _find_bframe(self, timeout=5.0):
        """Return the challenge (bframe) element, waiting up to `timeout` s."""
        deadline = time.time() + timeout
        while True:
            for selector in _BFRAME_SELECTORS:
                try:
                    frames = self.driver.find_elements(By.CSS_SELECTOR, selector)
                    if frames:
                        return frames[0]
                except Exception:
                    continue
            if time.time() >= deadline:
                return None
            time.sleep(0.25)

    def _enter_challenge_frame(self):
        try:
            self.driver.switch_to.default_content()
        except Exception:
            pass
        for selector in _BFRAME_SELECTORS:
            try:
                frame = self.driver.find_element(By.CSS_SELECTOR, selector)
                self.driver.switch_to.frame(frame)
                return True
            except Exception:
                continue
        return False

    def _check_solved(self):
        """True once a response token exists or the anchor is checked."""
        deadline = time.time() + 8.0
        while True:
            if self._get_response_token():
                log("  [SOLVER] reCAPTCHA token present - success")
                return True
            if self._anchor_checked():
                log("  [SOLVER] reCAPTCHA checked - success")
                return True
            if time.time() >= deadline:
                return False
            time.sleep(0.25)

    def _wait_for_token(self, timeout=10.0):
        deadline = time.time() + timeout
        while True:
            token = self._get_response_token()
            if token:
                return token
            if time.time() >= deadline:
                return None
            time.sleep(0.25)

    # ------------------------------------------------------------- main flow

    def solve(self, page_url, trigger_selector=None, max_retries=2):
        """Open `page_url`, solve the reCAPTCHA v2 challenge, return
        ``(ok, token_or_status)``.

        On failure, the second element is one of ``'rate_limited'``,
        ``'proxy_failed'`` or ``None``.
        """
        last_status = None
        for attempt in range(max(1, max_retries)):
            if attempt > 0:
                log(f"  [SOLVER] Retry attempt {attempt + 1}/{max_retries}...")
                self.rate_limited = False
                self.reset_session(page_url)
                time.sleep(2)

            status, token = self._solve_attempt(page_url, trigger_selector)
            if status == 'ok':
                return True, token
            last_status = status
            if status == 'proxy_failed':
                return False, status
            if self.rate_limited:
                log("  [SOLVER] Rate limited, pausing 5s...")
                time.sleep(5)
            else:
                time.sleep(2)

        if self.rate_limited:
            return False, 'rate_limited'
        return False, last_status

    def _solve_attempt(self, page_url, trigger_selector=None):
        try:
            log(f"  [SOLVER] Opening page: {page_url}")
            self.driver.get(page_url)
            time.sleep(random.uniform(1.2, 2.0))
            self._simulate_mouse_movement()

            if trigger_selector:
                log(f"  [SOLVER] Clicking trigger: {trigger_selector}")
                try:
                    trigger = WebDriverWait(self.driver, 8).until(
                        EC.element_to_be_clickable((By.CSS_SELECTOR, trigger_selector)))
                    self._human_click(trigger)
                except Exception as e:
                    log(f"  [SOLVER] Could not click trigger: {e}")
                    return 'failed', None
                time.sleep(random.uniform(0.8, 1.4))
            else:
                if not self._click_checkbox():
                    # An invisible widget may already have opened a challenge
                    # or completed without one; check before giving up.
                    if not self._find_bframe(timeout=2.0):
                        if self._get_response_token() or self._anchor_checked():
                            token = self._wait_for_token(timeout=5.0)
                            return ('ok', token) if token else ('failed', None)
                        log("  [SOLVER] Could not find reCAPTCHA checkbox")
                        return 'failed', None

            log("  [SOLVER] Waiting for challenge...")
            if not self._find_bframe(timeout=6.0):
                if self._get_response_token() or self._anchor_checked():
                    token = self._wait_for_token(timeout=5.0)
                    if token:
                        return 'ok', token
                log("  [SOLVER] No challenge appeared (checkbox may have passed)"
                      " - waiting for token")
                token = self._wait_for_token(timeout=5.0)
                return ('ok', token) if token else ('failed', None)

            self._enter_challenge_frame()
            log("  [SOLVER] Switched to challenge frame")
            time.sleep(random.uniform(0.8, 1.3))

            # Fresh frame entry: buttons are still loading, so only the
            # structural page counts here.
            if self._check_rate_limit(structural_only=True):
                return 'rate_limited', None

            audio_available = False
            try:
                audio_btn = self.driver.find_element(By.ID, 'recaptcha-audio-button')
                audio_available = 'disabled' not in (audio_btn.get_attribute('class') or '')
            except Exception:
                pass

            if not audio_available:
                log("  [SOLVER] Audio challenge not available")
                if self._get_response_token():
                    token = self._wait_for_token(timeout=5.0)
                    return ('ok', token) if token else ('failed', None)
                return 'failed', None

            log("  [SOLVER] Trying audio challenge...")
            if self._try_audio_challenge():
                token = self._wait_for_token(timeout=10.0)
                if token:
                    log(f"  [SOLVER] Token: {token}")
                    return 'ok', token
                # challenge reported success but token not exposed in the DOM
                return 'ok', None

            if self.rate_limited:
                return 'rate_limited', None
            log("  [SOLVER] Audio challenge failed")
            return 'failed', None

        except Exception as e:
            log(f"  [SOLVER] Attempt error: {e}")
            if self.proxy and _is_proxy_error(str(e)):
                return 'proxy_failed', None
            return 'failed', None

    def _click_checkbox(self):
        """Switch into the anchor frame and tick the reCAPTCHA checkbox."""
        for selector in _ANCHOR_SELECTORS:
            try:
                self.driver.switch_to.default_content()
                frame = WebDriverWait(self.driver, 5).until(
                    EC.presence_of_element_located((By.CSS_SELECTOR, selector)))
                self.driver.switch_to.frame(frame)
                anchor = WebDriverWait(self.driver, 5).until(
                    EC.presence_of_element_located((By.ID, 'recaptcha-anchor')))
                if anchor.get_attribute('aria-checked') == 'true':
                    try:
                        self.driver.switch_to.default_content()
                    except Exception:
                        pass
                    return True
                log("  [SOLVER] Clicking reCAPTCHA checkbox...")
                self._human_click(anchor)
                time.sleep(random.uniform(0.5, 1.0))
                try:
                    self.driver.switch_to.default_content()
                except Exception:
                    pass
                return True
            except Exception:
                try:
                    self.driver.switch_to.default_content()
                except Exception:
                    pass
                continue
        return False

    # -------------------------------------------------------- audio challenge

    def _wait_for_audio_url(self, rounds=8, previous=None):
        """Poll until an audio source shows up; with `previous`, wait for a new one."""
        for attempt in range(rounds):
            if attempt == 0:
                time.sleep(random.uniform(0.3, 0.5))
            else:
                time.sleep(random.uniform(0.45, 0.7))
            url = None
            try:
                link = self.driver.find_element(
                    By.CSS_SELECTOR, '.rc-audiochallenge-tdownload-link')
                url = link.get_attribute('href')
            except Exception:
                pass
            if not url:
                try:
                    url = self.driver.find_element(By.ID, 'audio-source').get_attribute('src')
                except Exception:
                    pass
            if not url:
                try:
                    for elem in self.driver.find_elements(By.TAG_NAME, 'audio'):
                        candidate = elem.get_attribute('src')
                        if candidate and candidate.startswith('http'):
                            url = candidate
                            break
                except Exception:
                    pass

            if url and (not previous or url != previous):
                return url
            if attempt == 3 and self._check_rate_limit(structural_only=True):
                return None

        # Never hand back the clip that was just rejected - re-submitting the
        # same answer is a guaranteed fail. Caller reloads for a fresh one.
        return None

    # Fetched inside the challenge frame, so Chrome supplies the session
    # cookies and its own resolver. Python's resolver has failed on this
    # host while the browser resolved it fine.
    _AUDIO_FETCH_JS = """
      const url = arguments[0];
      const done = arguments[arguments.length - 1];
      fetch(url, {credentials: 'include'})
        .then(async r => {
          const buf = await r.arrayBuffer();
          const bytes = new Uint8Array(buf);
          let bin = '';
          const chunk = 0x8000;
          for (let i = 0; i < bytes.length; i += chunk) {
            bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
          }
          done({status: r.status, size: bytes.length, data: btoa(bin)});
        })
        .catch(e => done({error: String((e && e.message) || e)}));
    """

    def _download_audio(self, audio_url):
        for attempt in range(3):
            try:
                out = self.driver.execute_async_script(self._AUDIO_FETCH_JS, audio_url)
                if isinstance(out, dict):
                    if out.get('error'):
                        log(f"  [SOLVER] Browser fetch failed: {out['error']}")
                    elif out.get('data'):
                        data = base64.b64decode(out['data'])
                        if data:
                            log(f"  [SOLVER] Downloaded {len(data)} bytes (browser)")
                            return data
                    else:
                        log(f"  [SOLVER] Browser fetch returned status="
                              f"{out.get('status')} size={out.get('size')}")
            except Exception as e:
                log(f"  [SOLVER] Browser fetch attempt {attempt + 1} failed: {e}")
            time.sleep(1.0)

        cookies = {c['name']: c['value'] for c in self.driver.get_cookies()}
        headers = {
            'Referer': 'https://www.google.com/recaptcha/api2/bframe',
            'User-Agent': self.driver.execute_script('return navigator.userAgent'),
        }
        # DNS hiccups happen; the browser just resolved this host fine
        for attempt in range(3):
            try:
                response = requests.get(
                    audio_url, cookies=cookies, headers=headers, timeout=10)
                data = response.content
                if data and response.status_code == 200:
                    log(f"  [SOLVER] Downloaded {len(data)} bytes")
                    return data
                log(f"  [SOLVER] Download status {response.status_code} "
                      f"size {len(data)}")
            except Exception as e:
                log(f"  [SOLVER] Download attempt {attempt + 1} failed: {e}")
                time.sleep(1.5)
        return None

    def _reload_clip(self):
        try:
            reload_btn = self.driver.find_element(By.ID, 'recaptcha-reload-button')
            self._human_click(reload_btn)
            time.sleep(random.uniform(0.8, 1.2))
        except Exception:
            pass

    def _try_audio_challenge(self):
        """Solve the audio challenge; a rejected answer gets a fresh clip (up to 3 rounds)."""
        try:
            time.sleep(random.uniform(0.3, 0.6))

            audio_button = None
            try:
                audio_button = WebDriverWait(self.driver, 3).until(
                    EC.element_to_be_clickable((By.ID, 'recaptcha-audio-button')))
            except Exception:
                pass
            if not audio_button:
                log("  [SOLVER] No audio button found")
                return False

            log("  [SOLVER] Clicking audio button...")
            self._human_click(audio_button)
            time.sleep(random.uniform(1.2, 1.8))

            if self._check_rate_limit():
                return False

            prev_url = None
            for round_no in range(1, 4):
                if round_no > 1:
                    if not self._enter_challenge_frame():
                        log("  [SOLVER] Challenge frame disappeared")
                        return False
                    # Reload until a genuinely new clip shows up
                    audio_url = None
                    for _ in range(3):
                        time.sleep(random.uniform(0.6, 1.0))
                        self._reload_clip()
                        audio_url = self._wait_for_audio_url(previous=prev_url)
                        if audio_url:
                            break
                    if not audio_url:
                        log("  [SOLVER] No fresh clip after reload")
                        return False
                else:
                    audio_url = self._wait_for_audio_url(previous=prev_url)
                    if not audio_url:
                        log("  [SOLVER] No audio source found")
                        return False
                prev_url = audio_url
                log(f"  [SOLVER] Audio round {round_no}/3")

                audio_data = self._download_audio(audio_url)
                if not audio_data:
                    log("  [SOLVER] Failed to download audio, requesting next clip")
                    continue

                log("  [SOLVER] Processing audio...")
                answer = self.recognize_audio(audio_data)
                if not answer:
                    log("  [SOLVER] Could not recognize audio, requesting next clip")
                    self._reload_clip()
                    continue

                log(f"  [SOLVER] Answer: {answer}")
                time.sleep(random.uniform(0.3, 0.6))

                answer_input = self.driver.find_element(By.ID, 'audio-response')
                answer_input.clear()
                time.sleep(random.uniform(0.1, 0.2))
                self._human_type(answer_input, answer)
                time.sleep(random.uniform(0.3, 0.6))

                verify_button = self.driver.find_element(By.ID, 'recaptcha-verify-button')
                self._human_click(verify_button)
                time.sleep(random.uniform(1.8, 2.5))

                try:
                    self.driver.switch_to.default_content()
                except Exception:
                    pass
                time.sleep(random.uniform(0.8, 1.3))
                if self._check_solved():
                    return True
                log(f"  [SOLVER] Round {round_no} not accepted")
                # Once Google starts refusing, further rounds are wasted
                if self._check_rate_limit():
                    return False

            return False

        except Exception as e:
            log(f"  [SOLVER] Audio challenge error: {e}")
            return False

    # --------------------------------------------------------------- speech

    def _run_ffmpeg(self, args):
        import subprocess
        import imageio_ffmpeg
        ffmpeg = imageio_ffmpeg.get_ffmpeg_exe()
        try:
            result = subprocess.run(
                [ffmpeg, '-y', *args],
                capture_output=True, text=True, timeout=30,
            )
            return result.returncode == 0, result.stderr
        except Exception as e:
            return False, str(e)

    def _speech_to_text(self, wav_path):
        try:
            with sr.AudioFile(wav_path) as source:
                audio = sr.Recognizer().record(source)
            result = sr.Recognizer().recognize_google(
                audio, language='en-US', show_all=True)
        except Exception as e:
            log(f"  [SOLVER] Recognition error: {e}")
            return None, -1.0

        if not isinstance(result, dict):
            return None, -1.0
        alternatives = result.get('alternative') or []
        if not alternatives:
            return None, -1.0
        top = alternatives[0]
        transcript = (top.get('transcript') or '').strip()
        if not transcript:
            return None, -1.0
        return transcript, float(top.get('confidence', 0.0))

    def recognize_audio(self, audio_data):
        """Transcribe challenge audio. Runs the normal and slowed passes in
        parallel and keeps whichever Google prefers."""
        created = []
        try:
            with tempfile.NamedTemporaryFile(suffix='.mp3', delete=False) as f:
                f.write(audio_data)
                mp3_path = f.name
            created.append(mp3_path)

            def transcribe(atempo, suffix):
                wav_path = mp3_path + suffix
                args = ['-i', mp3_path]
                if atempo:
                    args += ['-af', f'atempo={atempo}']
                args += ['-ac', '1', '-ar', '16000', wav_path]
                ok, err = self._run_ffmpeg(args)
                if not ok or not os.path.exists(wav_path) or os.path.getsize(wav_path) == 0:
                    return wav_path, None, -1.0, err
                text, conf = self._speech_to_text(wav_path)
                return wav_path, text, conf, None

            # reCAPTCHA clips are often slightly sped up; a slowed pass
            # sometimes transcribes better, so try both and keep the best.
            with ThreadPoolExecutor(max_workers=2) as pool:
                normal = pool.submit(transcribe, None, '.wav')
                slow = pool.submit(transcribe, 0.85, '.slow.wav')
                results = [normal.result(), slow.result()]

            best_text, best_conf = None, -1.0
            first_err = None
            any_ok = False
            for wav_path, text, conf, err in results:
                if os.path.exists(wav_path) and os.path.getsize(wav_path) > 0:
                    created.append(wav_path)
                    any_ok = True
                if err and first_err is None:
                    first_err = err
                if text and conf > best_conf:
                    best_text, best_conf = text, conf

            if not any_ok:
                log(f"  [SOLVER] FFmpeg convert failed: {(first_err or '')[:200]}")
                return None

            if not best_text:
                log("  [SOLVER] No transcription produced")
                return None
            log(f"  [SOLVER] Recognized (conf {best_conf:.2f}): {best_text}")

            # Collapse to digits only when the clip really is a digit sequence.
            alnum = [c for c in best_text if c.isalnum()]
            digits = [c for c in alnum if c.isdigit()]
            if alnum and len(digits) >= len(alnum) * 0.6 and not any(
                    c.isalpha() for c in best_text):
                return ''.join(digits)
            return best_text

        except Exception as e:
            log(f"  [SOLVER] Audio recognition error: {e}")
            return None
        finally:
            for path in created:
                try:
                    if os.path.exists(path):
                        os.unlink(path)
                except Exception:
                    pass

    # --------------------------------------------------------------- cleanup

    def reset_session(self, page_url=None):
        """Wipe cookies and storage so a reused browser starts clean."""
        log("  [SOLVER] Resetting browser session...")
        try:
            self.driver.switch_to.default_content()
        except Exception:
            pass
        try:
            self.driver.execute_script(
                "try { localStorage.clear(); } catch (e) {}"
                "try { sessionStorage.clear(); } catch (e) {}")
        except Exception:
            pass
        for cmd, params in (
            ('Network.clearBrowserCookies', {}),
            ('Network.clearBrowserCache', {}),
            ('Page.resetNavigationHistory', {}),
        ):
            try:
                self.driver.execute_cdp_cmd(cmd, params)
            except Exception:
                pass
        if page_url:
            try:
                p = urlparse(page_url)
                origin = f'{p.scheme}://{p.netloc}'
                self.driver.execute_cdp_cmd(
                    'Storage.clearDataForOrigin',
                    {'origin': origin, 'storageTypes': 'all'})
            except Exception:
                pass
        self.rate_limited = False

    def cleanup(self):
        try:
            if self._proxy_forwarder is not None:
                self._proxy_forwarder.stop()
                self._proxy_forwarder = None
        except Exception:
            pass
        try:
            if self.driver:
                self.driver.quit()
                # uc's own __del__ calls quit() again on the dead handle and
                # raises WinError 6 during interpreter shutdown; neuter it.
                try:
                    self.driver.quit = lambda: None
                except Exception:
                    pass
                self.driver = None
        except Exception:
            pass

    def __del__(self):
        self.cleanup()


# Backwards-compatible alias.
CaptchaSolver = RecaptchaV2Solver


def solve_captcha_sync(page_url, headless=False, proxy=None,
                        trigger_selector=None, max_retries=2):
    """Solve reCAPTCHA v2 on `page_url`.

    Returns ``(ok, token_or_status)``; status on failure is
    ``'rate_limited'``, ``'proxy_failed'`` or ``None``.
    """
    solver = RecaptchaV2Solver(headless=headless, proxy=proxy)
    try:
        return solver.solve(page_url, trigger_selector=trigger_selector,
                             max_retries=max_retries)
    finally:
        solver.cleanup()
