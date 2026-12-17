#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise the bundled Vue workspace against a disposable authenticated instance."""
import argparse
import os
import secrets
import shutil
from pathlib import Path

from smoke import expect, instance, sync_playwright


def check(binary, bundled_chrome):
    secret = secrets.token_urlsafe(26)
    with instance(binary.resolve(), secret) as url, sync_playwright() as pw:
        executable = pw.chromium.executable_path if bundled_chrome else os.getenv("CHROMIUM") or shutil.which("chromium")
        browser = pw.chromium.launch(executable_path=executable)
        errors = []
        page = browser.new_page(locale="ko-KR")
        page.set_default_timeout(6500)
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto(url)
        page.locator('input[name="name"]').fill('admin')
        page.locator('input[name="password"]').fill(secret)
        page.locator('input[name="password"]').press('Enter')
        page.locator('#management a[href="#/@/server"]').click()
        page.get_by_text('브랜드 및 화면', exact=True).click()
        site = page.get_by_label("인스턴스 이름")
        expect(site).to_have_value('pkgpod')
        site.fill("Test <Lab>")
        page.get_by_label("로그인 안내 문구").fill("Test system")
        page.get_by_label("환경 표시").fill("Laboratory")
        page.locator('instance-branding select').first.select_option('dark')
        with page.expect_navigation():
            page.get_by_role('button', name='브랜드 설정 저장').click()
        expect(page.locator('.brand')).to_contain_text('Test <Lab>')
        expect(page.locator('#deployment')).to_have_text('Laboratory')
        expect(page.locator('html')).to_have_attribute('data-theme','dark')
        page.locator('#appearance').click()
        page.get_by_role('button',name='고대비',exact=True).click()
        page.get_by_role('button',name='Violet').click()
        page.keyboard.press('Escape')
        page.reload()
        expect(page.locator('html')).to_have_attribute('data-contrast','')
        page.goto(url+'/#/')
        for width in [320, 390, 600, 768, 815, 816, 1024, 1366, 1920]:
            page.set_viewport_size({"width":width, "height":768})
            if width<=815:
                page.locator('.mobile-menu').click()
                expect(page.locator('aside')).to_be_visible()
                page.keyboard.press('Escape')
                expect(page.locator('aside')).not_to_be_visible()
            assert page.evaluate('document.documentElement.scrollWidth<=innerWidth'), width
        guest=browser.new_page(locale='en-GB')
        guest.goto(url)
        expect(guest.locator('h1')).to_have_text('Test <Lab>')
        expect(guest.locator('main')).to_contain_text('Test system')
        expect(guest.locator('html')).to_have_attribute('data-theme','dark')
        assert guest.locator('lab').count()==0
        assert not errors, errors
        browser.close()
    print("Appearance OK: branding, account override, mobile menu and anonymous sign-in")


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--bin",type=Path,required=True)
    parser.add_argument("--playwright-browser",action="store_true")
    options=parser.parse_args()
    check(options.bin,options.playwright_browser)
