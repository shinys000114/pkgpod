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
        expect(page.locator("#account")).to_have_text("admin")
        assert page.url == url + "/"
        page.locator('#management a[href="#/@/server"]').click()
        setting = page.locator('.startup-settings input[type=search]')
        setting.fill("캐시")
        expect(page.locator(".startup-settings")).to_contain_text("cache_bytes")
        page.get_by_text('브랜드 및 화면', exact=True).click()
        site = page.get_by_label("인스턴스 이름")
        expect(site).to_have_value('pkgpod')
        site.fill("Test <Lab>")
        page.get_by_label("로그인 안내 문구").fill("Test system")
        page.get_by_label("환경 표시").fill("Laboratory")
        page.locator('.instance-branding select').first.select_option('dark')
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
        page.set_viewport_size({"width":390,"height":750})
        page.locator(".mobile-menu").click()
        page.set_viewport_size({"width":1390,"height":906})
        expect(page.locator('html')).not_to_have_attribute('data-menu','')
        page.locator('#management a[href="#/@/workspace"]').click()
        expect(page.locator('.personal-workspace')).to_contain_text("즐겨찾기")
        page.go_back()
        expect(page.locator("main h1")).to_have_text("전체 저장소")
        page.go_forward()
        expect(page.locator(".personal-workspace")).to_be_visible()
        page.locator('#add').click()
        dialog=page.locator("dialog")
        dialog.get_by_role("searchbox").fill("Ubuntu")
        dialog.get_by_role("button",name="APT",exact=True).click()
        expect(dialog.locator("select").first).to_have_value("deb")
        dialog.get_by_label("저장소 이름").fill("daily")
        dialog.get_by_role("button",name="만들기",exact=True).click()
        expect(page.locator("main h1")).to_have_text("daily")
        page.locator("header .activity").click()
        expect(page.locator(".appearance .entry").first).to_contain_text("daily")
        page.keyboard.press("Escape")
        page.goto(url + "/#/@/tokens")
        main=page.locator("main")
        def action(name):
            return main.get_by_role("button",name=name,exact=True)
        action("범위 지정 토큰 만들기").click()
        main.get_by_label("토큰 이름",exact=True).fill("automation")
        main.get_by_label("사용 목적",exact=True).select_option("mcp")
        main.get_by_label("프리셋",exact=True).select_option("planner")
        main.get_by_role("checkbox",name="daily",exact=True).check()
        action("권한 미리보기").click()
        expect(action("범위 지정 토큰 발급")).to_be_visible()
        main.get_by_label("토큰 이름",exact=True).fill("automation-2")
        expect(action("범위 지정 토큰 발급")).to_have_count(0)
        action("권한 미리보기").click()
        action("범위 지정 토큰 발급").click()
        expect(dialog).to_be_visible()
        page.keyboard.press("Escape")
        expect(action("교체")).to_be_visible()
        action("권한 축소").click()
        main.get_by_role("checkbox",name="plan_create",exact=True).check()
        action("선택한 권한 제거").click()
        expect(main).not_to_contain_text("plan_create")
        action("교체").click()
        action("교체 토큰 발급").click()
        expect(dialog).to_be_visible()
        page.keyboard.press("Escape")
        expect(action("교체")).to_be_visible()
        action("폐기").click()
        action("지금 폐기").click()
        expect(main).not_to_contain_text("automation-2")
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
