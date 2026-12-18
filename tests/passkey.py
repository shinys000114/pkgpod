#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise native WebAuthn registration, sign-in and removal on localhost.

Run with python3 tests/passkey.py --bin target/debug/pkgpod after installing
Playwright and Chromium. CHROMIUM may point to a custom browser executable.
"""

import argparse
import os
from pathlib import Path
import secrets
import shutil
import socket
import sys

from playwright.sync_api import expect, sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "web/tests"))
try:
    from smoke import instance
finally:
    sys.path.pop(0)


def exercise(page, url, password):
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.set_default_timeout(10000)
    # Use Chromium's native WebAuthn implementation. No JS mocks or exported keys.
    devtools = page.context.new_cdp_session(page)
    devtools.send("WebAuthn.enable")
    devtools.send("WebAuthn.addVirtualAuthenticator", {"options": {
        "protocol": "ctap2", "transport": "internal", "hasResidentKey": True,
        "hasUserVerification": True, "isUserVerified": True,
        "automaticPresenceSimulation": True,
    }})
    page.goto(url)
    main = page.locator("main")
    dialog = page.get_by_role("dialog")

    def button(label, scope=main):
        return scope.get_by_role("button", name=label, exact=True)

    def manage():
        button("내 계정", page).click()
        dialog.get_by_role("link", name="내 패스키").click()

    def logout():
        button("내 계정", page).click()
        button("로그아웃", dialog).click()
        expect(button("패스키로 로그인")).to_be_visible()

    expect(button("패스키로 로그인")).to_be_visible()
    main.get_by_label("사용자 이름").fill("admin")
    main.get_by_label("비밀번호").fill(password)
    button("로그인").click()
    expect(page.locator("#account")).to_have_text("admin")

    manage()
    expect(main).to_contain_text("등록한 패스키가 없습니다")
    button("패스키 등록").click()
    dialog.get_by_label("패스키 이름").fill("업무용 노트북")
    dialog.get_by_label("현재 비밀번호").fill(password)
    button("등록 계속", dialog).click()
    expect(main).to_contain_text("업무용 노트북", timeout=10000)
    logout()

    page.set_viewport_size({"width": 360, "height": 780})
    main.get_by_label("사용자 이름").fill("admin")
    page.keyboard.press("Tab")
    expect(button("패스키로 로그인")).to_be_focused()
    page.keyboard.press("Enter")
    expect(page.locator("#account")).to_have_text("admin", timeout=10000)
    manage()
    expect(main).to_contain_text("업무용 노트북")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    button("폐기").click()
    dialog.get_by_label("현재 비밀번호").fill(password)
    button("폐기", dialog).click()
    expect(main).to_contain_text("등록한 패스키가 없습니다")
    logout()
    assert not errors, errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    args = parser.parse_args()
    password = secrets.token_hex(16)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=os.getenv("CHROMIUM") or shutil.which("chromium"))
        try:
            # WebAuthn requires the exact origin in the initial server configuration.
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            with instance(args.bin.resolve(), password, passkey_port=port) as server:
                assert server == f"http://127.0.0.1:{port}"
                exercise(browser.new_page(locale="ko-KR"), f"http://localhost:{port}", password)
        finally:
            browser.close()
    print("Passkeys OK: Chromium WebAuthn registration, passwordless login and removal")


if __name__ == "__main__":
    main()
