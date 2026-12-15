"""Target-neutral JavaScript browser-alert verifier for authorized lab URLs.

Selenium/Firefox are OPTIONAL. The verifier never creates payloads, never
crosses the authorized origin, does not persist cookies, and fails closed.
"""
from __future__ import annotations

from urllib.parse import urlsplit
import ipaddress
import re
from pathlib import Path


def verify_javascript_alert(target, url: str, marker: str, *,
                            cookies: dict[str,str] | None = None,
                            timeout: int = 10, headless: bool = False,
                            driver_factory=None, alert_waiter=None,
                            screenshot_path: str | Path | None = None) -> dict:
    result = {'browser_verification': 'UNAVAILABLE', 'browser_confirmation': 'NOT_CONFIRMED',
              'browser_evidence_note': 'Browser test was not attempted.'}
    parsed, base = urlsplit(url), urlsplit(target.url)
    if not (target.contains(url) and parsed.hostname == base.hostname
            and parsed.scheme in ('http','https') and parsed.port == base.port):
        result.update(browser_verification='BLOCKED_SCOPE', browser_evidence_note='Browser proof URL is outside the authorized origin.')
        return result
    if not re.fullmatch(r'PA_XSS_[A-F0-9]{12}', marker):
        result.update(browser_verification='BLOCKED_MARKER', browser_evidence_note='Expected unique marker is invalid.')
        return result
    # Restricted to a private address in this initial automated proof integration;
    # the generic interface itself has no DVWA dependency.
    try:
        ip = ipaddress.ip_address(parsed.hostname)
        if not ip.is_private and not ip.is_loopback:
            raise ValueError('nonprivate target')
    except ValueError:
        result.update(browser_verification='BLOCKED_SCOPE',browser_evidence_note='Browser verification requires a private lab IP.')
        return result
    if driver_factory is None:
        try:
            from selenium import webdriver
            from selenium.webdriver.firefox.options import Options
            options = Options()
            if headless:options.add_argument('-headless')
            driver_factory=lambda: webdriver.Firefox(options=options)
        except ImportError:
            result['browser_evidence_note']='Selenium is not installed. Install the optional browser dependency.'
            return result
    driver = None
    try:
        driver = driver_factory()
        driver.set_page_load_timeout(min(max(timeout, 3), 15))
        # Establish origin first, then apply exactly the authorized session cookies.
        driver.get(f'{base.scheme}://{base.netloc}/')
        for name,value in (cookies or {}).items():
            if not re.fullmatch(r'[A-Za-z0-9_-]{1,40}',name) or not isinstance(value,str):
                continue
            driver.add_cookie({'name':name,'value':value, 'path':'/'})
        try:
            driver.get(url)
        except Exception as exc:
            # Some Firefox/geckodriver versions raise while navigating to a
            # page that opens its alert before the load command returns.
            if type(exc).__name__ != 'UnexpectedAlertPresentException':
                raise
        if alert_waiter is None:
            from selenium.webdriver.support.ui import WebDriverWait
            from selenium.webdriver.support import expected_conditions as EC
            dialog = WebDriverWait(driver,min(max(timeout,2),20)).until(EC.alert_is_present())
        else:
            dialog = alert_waiter(driver)
        actual = dialog.text
        try:dialog.accept()
        except Exception:pass
        if marker in actual:
            result.update(browser_verification='VERIFIED',
                          browser_confirmation='BROWSER_AUTOMATED_VERIFIED',
                          browser_evidence_note='JavaScript alert appeared in Firefox with the expected fresh marker.')
            if screenshot_path is not None and callable(getattr(driver,'save_screenshot',None)):
                try:
                    file=Path(screenshot_path)
                    file.parent.mkdir(parents=True,exist_ok=True)
                    file.parent.chmod(0o700)
                    if driver.save_screenshot(str(file)) and file.is_file():
                        file.chmod(0o600)
                        result['browser_screenshot']=str(file)
                except (OSError,ValueError):
                    result['browser_screenshot_error']='Screenshot unavailable; browser alert still verified.'
        else:
            result.update(browser_verification='UNEXPECTED_ALERT',
                          browser_evidence_note='An alert appeared, but its contents did not match the expected marker.')
    except Exception as exc:
        result.update(browser_verification='NOT_VERIFIED',
                      browser_evidence_note='Firefox proof could not confirm the marker ('+type(exc).__name__+').')
    finally:
        if driver is not None:
            try:driver.quit()
            except Exception:pass
    return result
