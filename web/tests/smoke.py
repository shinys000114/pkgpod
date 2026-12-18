#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Run a fresh local console with Python Playwright and Chromium.

Usage: python3 web/tests/smoke.py --bin target/debug/pkgpod
Set CHROMIUM to use a system Chromium instead of Playwright's own build.
"""

import argparse
import base64
from contextlib import contextmanager
from functools import partial
import hashlib
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import queue
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import zipfile
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright


@contextmanager
def instance(binary, password=None, allow_upstream=None, *, passkey_port=None):
    with tempfile.TemporaryDirectory(prefix="pkgpod-console-") as root:
        data = Path(root) / "data"
        if password is not None:
            subprocess.run(
                [binary, "init", "--data-dir", data, "--admin", "admin", "--password-stdin"],
                input=password + "\n", text=True, check=True, timeout=30,
            )
        flags = ["--dev"] if password is None else []
        if allow_upstream:
            flags += ["--allow-upstream", allow_upstream]
        if passkey_port:
            flags += ["--passkey-origin", f"http://localhost:{passkey_port}"]
        proc = subprocess.Popen(
            [binary, "serve", *flags, "--listen", f"127.0.0.1:{passkey_port or 0}", "--data-dir", data],
            stdout=subprocess.PIPE,
            text=True,
        )
        try:
            address = queue.Queue()
            threading.Thread(
                target=lambda: address.put(proc.stdout.readline().strip()), daemon=True
            ).start()
            url = address.get(timeout=20)
            addr = urlsplit(url)
            assert (addr.scheme, addr.hostname) == ("http", "127.0.0.1") and addr.port, url
            yield url
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            proc.stdout.close()


def file(name, data):
    return {"name": name, "mimeType": "application/octet-stream", "buffer": data}


def focus_edges(page):
    """Cross both ends of the current dialog, regardless of its length."""
    dialog = page.get_by_role("dialog")
    label = "닫기" if page.locator("html").get_attribute("lang") == "ko" else "Close"
    first = dialog.get_by_role("button", name=label, exact=True).first
    first.focus()
    page.keyboard.press("Shift+Tab")
    assert dialog.evaluate("d => d.contains(document.activeElement)")
    if dialog.locator("button:enabled:visible").count() > 1:
        expect(first).not_to_be_focused()
    page.keyboard.press("Tab")
    expect(first).to_be_focused()


# Keep the exercise tied to the JS files in the tested checkout. A title
# can change with a file path, and several entry points share one title.
WEB = Path(__file__).resolve().parents[1]
VIEWS = WEB / "src/views"


def dialog_sites():
    sites = [site for path in VIEWS.glob("*.js")
             for site in re.findall(r'''\b(?:modal|editor)\(\s*['"]([^'"]+)['"]''', path.read_text())]
    assert len(set(sites)) == len(sites) >= 80, len(sites)
    return set(sites)


DIALOG_SITES = dialog_sites()
CHECKED_SITES = set()


def fixture_assets(route):
    # The fixture bundle is only loaded on a disposable test page.
    path = urlsplit(route.request.url).path
    source = WEB / 'fixtures' / (path.lstrip('/') or 'index.html')
    if source.is_file() and source.resolve().is_relative_to(WEB / 'fixtures'):
        route.fulfill(path=source)
    else:
        route.continue_()


def dialog_fixtures(page, url):
    """Exercise infrequent modal states using local fixture responses. Submit no changes."""
    page.route("**/*", fixture_assets)
    page.goto(url)
    expect(page.locator("main").get_by_role("button", name="저장소 만들기")).to_be_visible()
    origin = dict(host="archive.test", prefix="old")
    inventory = dict(account="example", installation=10, app_id=12, state="active",
                     repositories=[dict(id=4, full_name="example/widget", private=True)])
    plan = dict(target=dict(host="archive.test", prefix="new"), origin=origin, addresses=[],
                format="files", version=1, repo_id=3, generation=1, revision=1)
    responses = {
        "addresses/preview": plan,
        "passkeys": [dict(id="device", label="fixture", created_at=1)],
        "gates/results/1": dict(outcome="passed", tool="review", revision=1, channel="test",
                                policy=1, bundle="local", digest="0"*64, detail="완료", request_id="result"),
        **{"webhooks/"+state: dict(delivery=dict(state=state, created_at=1), payload="{}", history=[])
           for state in ("failed", "delivered")},
    }
    page.route("**/api/v1/**", lambda route: route.fulfill(
        json=responses[route.request.url.split("/api/v1/")[1]]))
    page.wait_for_function("!!window.mountFixtures")
    # Cover both SHA-256 padding cases, including a digest buffer boundary.
    lengths = [0, 55, 56, 64, 65, 2 * 1024 ** 2, 2 * 1024 ** 2 + 1]
    observed = page.evaluate("""sizes => Promise.all(sizes.map(size =>
        window.checkDigest(new Blob([new Uint8Array(size)]), () => {})))""", lengths)
    assert observed == [hashlib.sha256(bytes(n)).hexdigest() for n in lengths]

    page.evaluate("inventory => window.mountFixtures(inventory)", inventory)
    dialog = page.get_by_role("dialog")

    def button(label, scope=None):
        return (scope or page).get_by_role("button", name=label, exact=True)

    for label in ("성공", "실패", "결과", "선택", "패스키 등록", "폐기", "롤백 승인 요건 해제"):
        dismiss_checked(button(label))
    for name, label, data in [("설치 목록", "목록 검토", inventory),
                              ("실행 결과", "결과 검토", dict(installation=10, base=1, updates=[]))]:
        page.get_by_label(name+" JSON").set_input_files(file("fixture.json", json.dumps(data).encode()))
        dismiss_checked(button(label))
    for confirm in (False, True):
        button("이전").click()
        dialog.get_by_label("검토할 경로").fill("new")
        button("이전 영향 확인", dialog).click()
        expect(button("읽기 주소 추가", dialog)).to_be_visible()
        if confirm:
            button("읽기 주소 추가", dialog).click()
            expect(dialog.get_by_role("checkbox")).to_be_visible()
        focus_return(button("이전"))
    page.close()


FOCUS_TITLES = set()


def focus_return(trigger, *, sweep=False):
    """Check the live dialog, then dismiss it with a real key and verify the exact opener."""
    page = trigger.page
    dialog = page.get_by_role("dialog")
    expect(dialog).to_be_visible()
    title = dialog.locator("#dialog-title").inner_text()
    site = dialog.get_attribute("data-site")
    assert site in DIALOG_SITES, (title, site)
    focus_edges(page)
    if sweep:
        for key in ("Tab", "Shift+Tab"):
            for _ in range(12):
                page.keyboard.press(key)
                assert dialog.evaluate("d => d.contains(document.activeElement)"), title
    page.keyboard.press("Escape")
    expect(dialog).not_to_be_visible()
    # The close event is asynchronous. Wait for it to drop the previous form
    # before checking focus or opening a second dialog on the same page.
    expect(page.locator("dialog #dialog-title")).to_have_count(0)
    expect(trigger).to_be_focused()
    FOCUS_TITLES.add(title)
    CHECKED_SITES.add(site)


def dismiss_checked(trigger, *, ready=None):
    """Open a dialog and cancel it without submitting its form."""
    trigger.click()
    if ready is not None:
        expect(ready).to_be_visible()
    focus_return(trigger)


def open_checked(trigger, *, ready=None):
    """Reopen a non-mutating form from the returned focus before continuing its workflow."""
    dismiss_checked(trigger, ready=ready)
    trigger.page.keyboard.press("Enter")
    expect(trigger.page.get_by_role("dialog")).to_be_visible()


def exercise(page, url):
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.set_default_timeout(6000)
    page.goto(url)
    main = page.locator("main")
    dialog = page.get_by_role("dialog")

    def button(label, scope=main):
        return scope.get_by_role("button", name=label, exact=True)

    def link(label, scope=main):
        return scope.get_by_role("link", name=label, exact=True)

    def fits():
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), page.url

    # 06-1, 06-3, 06-4. A removed name stays empty and the error belongs to the field.
    add = button("저장소 만들기")
    add.click()
    name = dialog.get_by_label("저장소 이름")
    name.fill("temporary")
    name.fill("")
    page.keyboard.press("Tab")
    expect(name).to_have_value("")
    name.fill("bad name")
    button("만들기", dialog).click()
    expect(name).to_be_focused()
    expect(name).to_have_attribute("aria-invalid", "true")
    assert dialog.get_by_role("alert").get_attribute("id") in name.get_attribute("aria-describedby")
    name.fill("release-files")
    button("만들기", dialog).click()
    publish = button("파일 게시")
    publish.click()
    focus_return(publish, sweep=True)

    # 06-5, 06-6. File selection is visible before scrolling. Use exact byte counts.
    page.set_viewport_size({"width": 360, "height": 640})
    publish.click()
    expect(button("파일 선택", dialog)).to_be_in_viewport()
    data = b"abc" * 4
    dialog.get_by_label("파일 선택", exact=True).set_input_files([
        file("first.bin", data), file("second.bin", b"a" * 1023), file("third.bin", b"b" * 1024)
    ])
    expect(dialog.get_by_label("first.bin 대상 경로")).to_be_in_viewport()
    assert dialog.evaluate("d => d.scrollTop") == 0
    page.get_by_label("first.bin 대상 경로").fill("경로/first.bin")
    amounts = ["12 B", "1,023 B", "1,024 B"]
    for amount in amounts:
        expect(dialog).to_contain_text(amount)
    fits()
    button("새 버전 게시", dialog).click()
    expect(main).to_contain_text("현재 v1")
    for amount in amounts:
        expect(main.locator("tbody")).to_contain_text(amount)
    fits()
    link("작업 결과", page.locator("#toast")).click()
    expect(main).to_contain_text("완료")
    for amount in amounts:
        expect(main).to_contain_text(amount)
    link("파일").click()

    # Copyable GitHub setup is local to the selected repository and version.
    secondary(page, "CI/CD 연결")
    main.get_by_label("Action 커밋 SHA").fill("a" * 40)
    button("YAML 미리보기").click()
    preview = main.get_by_label("생성한 YAML")
    assert "uses: shinys000114/pkgpod@" + "a" * 40 in preview.input_value()
    assert "default: '1'" in preview.input_value() and "mode: release" in preview.input_value()
    fits()
    for mode in ("deb", "rpm", "ghcr"):
        main.get_by_label("작업 종류").select_option(mode)
        button("YAML 미리보기").click()
        generated = preview.input_value()
        if mode == "ghcr":
            assert "mode: ghcr" in generated and "expected-version:" not in generated
        else:
            assert "release-format: " + mode in generated
    main.get_by_label("작업 종류").select_option("parallel")
    main.get_by_label("amd64 작업의 필수 파일").fill("bin/linux amd64")
    main.get_by_label("arm64 작업의 필수 파일").fill("bin/linux arm64")
    button("YAML 미리보기").click()
    assert "needs: [prepare, amd64, arm64]" in preview.input_value()
    assert "build-receipts: |" in preview.input_value()
    main.get_by_label("작업 종류").select_option("files")
    expect(preview).to_have_count(0)
    main.get_by_label("필수 파일 패턴").fill("dist/linux amd64/*.deb")
    button("YAML 미리보기").click()
    assert "repository: 'release-files'" in preview.input_value()
    assert "dist/linux amd64/*.deb" in preview.input_value()
    fits()
    link("파일").click()

    # 06-2. Copy and download the pinned address without hovering any row.
    copy = button("경로/first.bin 고정 주소 복사")
    copy.focus()
    page.keyboard.press("Enter")
    expect(copy).to_have_text("✓")
    pinned = page.evaluate("navigator.clipboard.readText()")
    assert "version=1" in pinned
    with page.expect_download() as item:
        link("경로/first.bin v1 다운로드").click()
    assert item.value.path().read_bytes() == data

    # One atomic publication combines a replacement and a deletion.
    main.get_by_label("second.bin 선택").check()
    open_checked(button("1개 삭제"))
    dialog.get_by_label("파일 선택", exact=True).set_input_files(file("first.bin", b"new"))
    dialog.get_by_label("first.bin 대상 경로").fill("경로/first.bin")
    button("새 버전 게시", dialog).click()
    expect(main).to_contain_text("현재 v2")
    expect(main).not_to_contain_text("second.bin")
    assert page.request.get(pinned).body() == data
    main.locator("button.path").filter(has_text="first.bin").click()
    expect(dialog.locator(".history a.text")).to_have_count(2)
    focus_return(main.locator("button.path").filter(has_text="first.bin"), sweep=True)
    link("버전 이력").click()
    link("복구").click()
    expect(main).to_contain_text("v2 → v1 · 변경 2개")
    fits()
    # While the preview is pending, Close is the only focusable element.
    # Let the real response add the actions between two complete key cycles.
    rollback = button("v1 롤백 검토")
    held = []
    page.route("**/api/v1/previews", lambda route: held.append(route), times=1)
    with page.expect_request("**/api/v1/previews"):
        rollback.click()
    expect(dialog.get_by_role("button")).to_have_count(1)
    focus_edges(page)
    held.pop().continue_()
    expect(button("롤백 게시", dialog)).to_be_visible()
    focus_return(rollback)
    page.keyboard.press("Enter")
    button("롤백 게시", dialog).click()
    expect(main).to_contain_text("현재 v3")
    expect(main).to_contain_text("second.bin")
    for width in (320, 360, 640, 820, 1050, 1280):
        page.set_viewport_size({"width": width, "height": 860})
        fits()

    page.locator("header .home").click()
    button("카드").click()
    expect(main.locator(".cards")).to_contain_text("release-files")
    button("표").click()
    button("release-files 즐겨찾기 추가").click()
    main.get_by_label("저장소 정렬").select_option("star")
    open_checked(button("목록 설정"))
    dialog.get_by_label("표의 행 간격 좁게").check()
    button("저장", dialog).click()
    page.reload()
    expect(main.get_by_label("저장소 정렬")).to_have_value("star")
    expect(page.locator("body.compact")).to_have_count(1)
    button("release-files 즐겨찾기 해제").click()
    button("모두 표시").click()
    dismiss_checked(page.locator("#palette"))
    page.keyboard.press("Control+k")
    focus_edges(page)
    dialog.get_by_label("빠른 이동 검색").fill("통합 검색")
    page.keyboard.press("ArrowDown")
    page.keyboard.press("Enter")
    main.get_by_label("검색어").fill("second.bin")
    button("검색 조건 저장").click()
    page.reload()
    button("second.bin · 전체 · 현재 버전").click()
    expect(main).to_contain_text("검색 결과 1건")
    button("second.bin · 전체 · 현재 버전 검색 삭제").click()
    page.locator("header .home").click()
    expect(main.get_by_label("저장소 정렬")).to_have_value("name")
    page.keyboard.press("/")
    page.keyboard.type("absent")
    expect(main).to_contain_text("검색 결과가 없습니다")
    page.keyboard.press("Escape")
    page.keyboard.press("ArrowDown")
    page.keyboard.press("Enter")
    expect(main).to_contain_text("현재 v3")
    # Review and save two plans against the same head. Sharing a plan must not apply it.
    def save_plan():
        link("버전 이력").click()
        link("복구").first.click()
        button("v2 롤백 검토").click()
        button("계획 저장", dialog).click()
        expect(main).to_contain_text("적용 대기")
        expect(main).to_contain_text("현재 v3")
        expect(main).to_contain_text("second.bin")
        return page.url

    first = save_plan()
    second = save_plan()
    assert first != second
    assert "#/release-files/plans/" in first
    page.set_viewport_size({"width": 360, "height": 640})
    page.goto(first)
    expect(main).to_contain_text(first.split("/")[-1])
    fits()
    button("계획 주소 복사").click()
    expect(button("계획 주소 복사")).to_have_text("✓")
    assert page.evaluate("navigator.clipboard.readText()") == first
    # A second tab keeps its old view. Applying there must surface the conflict.
    peer = page.context.new_page()
    peer.goto(second)
    expect(peer.locator("main")).to_contain_text("적용 대기")
    button("계획 적용").click()
    expect(main).to_contain_text("적용 완료")
    expect(main).to_contain_text("게시된 v4")
    page.reload()
    expect(main).to_contain_text("적용 완료")
    expect(button("계획 적용")).to_have_count(0)
    button("계획 적용", peer).click()
    expect(peer.get_by_role("alert")).to_contain_text("상태가 바뀌었습니다")
    button("계획 새로 고침", peer).click()
    expect(peer.locator("main")).to_contain_text("기준 버전이 바뀌었습니다")
    peer.close()
    page.goto(second)
    expect(main).to_contain_text("기준 버전이 바뀌었습니다")
    expect(button("계획 적용")).to_have_count(0)
    expect(main).to_contain_text("현재 v4")

    # Advance the browser clock only. The API owns the independent server expiry check.
    page.clock.install()
    page.clock.fast_forward(2 * 60 * 60 * 1000)
    page.reload()
    expect(main).to_contain_text("계획이 만료됐습니다")
    expect(button("계획 적용")).to_have_count(0)
    assert not errors, errors



def oci_workflow(page, url):
    """Use real OCI uploads and confirm what a moved tag meant at each version."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
    try:
        import oci
    finally:
        sys.path.pop(0)

    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.set_default_timeout(6000)
    api = url + "/api/v1/repos"
    registry = url + oci.ROOT
    assert page.request.post(api, data={"name": "images"}).ok

    def upload(data):
        r = page.request.post(registry + "/blobs/uploads/", params={"digest": oci.digest(data)},
                              data=data, headers=oci.BINARY)
        assert r.status == 201

    layer, diff_id = oci.layer()
    upload(layer)
    versions = []
    for arch in ("amd64", "arm64"):
        config = oci.encode({"architecture": arch, "os": "linux",
                             "rootfs": {"type": "layers", "diff_ids": [diff_id]}})
        upload(config)
        manifest = oci.encode({"schemaVersion": 2, "mediaType": oci.MANIFEST,
                               "config": oci.descriptor(oci.CONFIG, config),
                               "layers": [oci.descriptor(oci.LAYER, layer)]})
        result = page.request.put(registry + "/manifests/stable", data=manifest,
                                  headers={"Content-Type": oci.MANIFEST})
        assert result.status == 201
        head = page.request.get(api + "/images/files").json()["version"]
        versions.append((head, oci.digest(manifest)))

    (old, previous), (head, current) = versions
    prefix = "docker pull " + urlsplit(url).netloc + "/" + oci.IMAGE
    main = page.locator("main")
    dialog = page.get_by_role("dialog")
    page.goto(url + "/#/images")
    secondary(page, "OCI")
    expect(main).to_contain_text("demo/app")
    expect(main).to_contain_text("매니페스트 2개 · 태그 1개")
    expect(main).to_contain_text("태그 없음")
    stable = main.locator(".card").filter(has_text="stable")
    expect(stable).to_contain_text(current)
    stable.get_by_role("button", name="받기", exact=True).click()
    expect(dialog).to_contain_text(prefix + ":stable")
    expect(dialog).to_contain_text(prefix + "@" + current)
    dialog.get_by_role("button", name="컨테이너 이미지 · 다이제스트로 받기 복사").click()
    assert page.evaluate("navigator.clipboard.readText()") == prefix + "@" + current
    focus_return(stable.get_by_role("button", name="받기", exact=True))
    page.set_viewport_size({"width": 360, "height": 700})
    main.get_by_role("searchbox").fill(previous[-16:])
    expect(stable).to_have_count(0)
    expect(main).to_contain_text(previous)
    main.get_by_label("저장소 버전").fill(str(old))
    main.get_by_role("button", name="조회", exact=True).click()
    expect(stable).to_contain_text(previous)
    expect(main).not_to_contain_text(current)
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    stable.get_by_role("button", name="받기", exact=True).click()
    expect(dialog).to_contain_text(prefix + "@" + previous)
    expect(dialog).not_to_contain_text(prefix + ":stable")
    focus_return(stable.get_by_role("button", name="받기", exact=True))
    main.get_by_role("link", name="파일", exact=True).click()
    expect(main).to_contain_text("고정 v" + str(old))
    secondary(page, "OCI")
    expect(stable).to_contain_text(previous)
    main.get_by_role("link", name="현재 버전", exact=True).click()
    expect(main).to_contain_text("OCI · v" + str(head))
    expect(stable).to_contain_text(current)
    assert not errors, errors
    print("Console OCI OK: real uploads, nested image, tag movement, digest command, historical version")


def service_workflow(page):
    """Issue and revoke an ephemeral token for a team-owned CI principal."""
    main = page.locator("main")
    dialog = page.get_by_role("dialog")

    def click(label, scope=main):
        scope.get_by_role("button", name=label, exact=True).click()

    open_checked(main.get_by_role("button", name="서비스 계정 만들기", exact=True))
    dialog.get_by_label("서비스 계정 이름").fill("build-ci")
    dialog.get_by_label("계정 유형").select_option("ci")
    dialog.get_by_label("담당자").select_option("team/reviewers")
    dialog.get_by_label("대상 저장소").select_option("artifacts")
    dialog.get_by_label("토큰 역할").select_option("publisher")
    click("계정 저장", dialog)
    expect(main).to_contain_text("담당 팀 · reviewers")
    for label in ("변경", "중지"):
        dismiss_checked(main.get_by_role("button", name=label, exact=True))
    open_checked(main.get_by_role("button", name="토큰 발급", exact=True))
    expect(dialog).to_contain_text("artifacts")
    click("발급", dialog)
    expect(dialog.get_by_role("heading", name="발급한 토큰")).to_be_visible()
    focus_return(main.get_by_role("button", name="토큰 발급", exact=True))
    open_checked(main.get_by_role("button", name="토큰 목록", exact=True))
    click("폐기", dialog)
    expect(dialog.get_by_role("heading", name="서비스 토큰 폐기")).to_be_visible()
    focus_return(main.get_by_role("button", name="토큰 목록", exact=True))
    click("토큰 목록")
    click("폐기", dialog)
    click("폐기", dialog)
    expect(dialog).not_to_be_visible()


def path_grant_workflow(page, url):
    """Round-trip Files, image and package grants via the existing revisioned endpoint."""
    dialog = page.get_by_role("dialog")
    opener = page.locator("main").get_by_role("button", name="Files 경로 권한")
    target = dialog.get_by_label("경로 대상")
    role = dialog.get_by_label("경로 역할")
    kind = dialog.get_by_label("범위 형식")
    prefix = dialog.get_by_role("status", name="저장 경로")
    item = dialog.locator(".grant-item")
    endpoint = url + "/api/v1/repos/artifacts/paths"

    def click(name, scope=dialog):
        scope.get_by_role("button", name=name, exact=True).click()

    def save():
        with page.expect_response(lambda r: r.url == endpoint and r.request.method == "PUT") as response:
            click("경로 권한 저장")
        expect(dialog).not_to_be_visible()
        assert response.value.ok
        return response.value.json()

    open_checked(opener)
    expect(dialog).to_contain_text("같은 경로의 Files 작업")
    expect(dialog).to_contain_text("공개 배포 주소")
    target.select_option(label="사용자 · observer")
    legacy = "reports/일간 자료"
    dialog.get_by_label("디렉터리").fill(legacy)
    expect(prefix).to_have_text(legacy)
    click("목록에 추가")
    before = save()
    assert before["grants"] == [dict(subject="user", name="observer", role="reader", prefix=legacy)]

    opener.click()
    target.select_option(label="팀 · reviewers")
    entries = [
        ("oci", "OCI 이미지 이름", "tools/base", "oci/tools/base/@", "publisher"),
        ("npm", "npm scope 또는 패키지명", "@acme", "private/npm/@acme", "reader"),
        ("npm", "npm scope 또는 패키지명", "@acme/widget", "private/npm/@acme/widget", "maintainer"),
        ("npm", "npm scope 또는 패키지명", "widget", "private/npm/widget", "publisher"),
        ("npm", "npm scope 또는 패키지명", "~widget", "private/npm/~widget", "reader"),
        ("maven", "Maven groupId", "com.example", "private/maven/com/example/@", "reader"),
    ]
    old_size = page.viewport_size
    page.set_viewport_size({"width": 360, "height": 740})
    for key, label, value, path, permission in entries:
        kind.select_option(key)
        role.select_option(permission)
        dialog.get_by_label(label).fill(value)
        expect(prefix).to_have_text(path)
        if key == "oci":
            expect(dialog).to_contain_text("pull·push")
        else:
            expect(dialog).to_contain_text("/_packages/artifacts/" + key + "/")
            expect(dialog).to_contain_text("게시는 Files 경로에서만")
        assert dialog.evaluate("d => d.scrollWidth <= d.clientWidth")
        click("목록에 추가")
    expect(item).to_have_count(len(entries) + 1)
    kind.select_option("npm")
    package = dialog.get_by_label("npm scope 또는 패키지명")
    package.fill("-")
    expect(package).to_have_attribute("aria-invalid", "true")
    expect(prefix).to_have_text("—")
    kind.select_option("maven")
    dialog.get_by_label("Maven groupId").fill("com.example")
    click("목록에 추가")
    expect(dialog).to_contain_text("같은 경로가 목록에 있습니다")
    click("입력 지우기")
    assert dialog.evaluate("d => d.scrollWidth <= d.clientWidth")
    page.set_viewport_size(old_size)
    after = save()
    assert after["revision"] == before["revision"] + 1
    expected = before["grants"] + [dict(subject="team", name="reviewers", prefix=path, role=permission)
                                   for _, _, _, path, permission in entries]
    assert sorted(after["grants"], key=lambda g: g["prefix"]) == sorted(expected, key=lambda g: g["prefix"])

    opener.click()
    click("수정", item.filter(has_text=legacy))
    expect(kind).to_have_value("files")
    expect(dialog.get_by_label("디렉터리")).to_have_value(legacy)
    click("수정 취소")
    click("수정", item.filter(has_text="private/maven/com/example/@"))
    expect(kind).to_have_value("maven")
    group = dialog.get_by_label("Maven groupId")
    expect(group).to_have_value("com.example")
    kind.select_option("files")
    expect(dialog.get_by_label("디렉터리")).to_have_value("private/maven/com/example/@")
    kind.select_option("maven")
    expect(group).to_have_value("com.example")
    group.fill("com.example.docs")
    expect(prefix).to_have_text("private/maven/com/example/docs/@")
    role.select_option("publisher")
    click("목록에 반영")
    updated = save()
    assert dict(subject="team", name="reviewers", prefix="private/maven/com/example/docs/@",
                role="publisher") in updated["grants"]
    assert before["grants"][0] in updated["grants"]
    assert len(updated["grants"]) == len(expected)
    opener.click()
    for _ in expected:
        click("목록에서 제거", item.first)
    assert save()["grants"] == []


def destination(page, label):
    page.locator("#palette").click()
    dialog = page.get_by_role("dialog")
    dialog.get_by_label("빠른 이동 검색").fill(label)
    dialog.get_by_role("link").first.click()


def secondary(page, label):
    panel = page.locator("main .more-tabs")
    if not panel.get_attribute("open") == "":
        panel.locator("summary").click()
    panel.get_by_role("link", name=label, exact=True).click()


def identity(page, url, password, signing=False, upstream=None):
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.set_default_timeout(12000)
    page.goto(url)
    main = page.locator("main")
    dialog = page.get_by_role("dialog")

    def button(label, scope=main):
        return scope.get_by_role("button", name=label, exact=True)

    def link(label, scope=main):
        return scope.get_by_role("link", name=label, exact=True)

    def login(name, secret):
        main.get_by_label("사용자 이름").fill(name)
        main.get_by_label("비밀번호").fill(secret)
        button("로그인").click()
        expect(page.locator("#account")).to_have_text(name)

    def account(label):
        if label == "내 토큰":
            button("내 계정", page).click()
            link(label, dialog).click()
        else:
            destination(page, label)

    def logout():
        button("내 계정", page).click()
        button("로그아웃", dialog).click()
        expect(button("로그인")).to_be_visible()

    login("admin", password)
    expect(main.locator("h1")).to_have_text("전체 저장소")
    original = page.viewport_size
    nav = page.locator("aside nav")
    page.set_viewport_size({"width": 1390, "height": 906})
    assert nav.evaluate("n => n.scrollHeight <= n.clientHeight && n.scrollWidth <= n.clientWidth")
    page.set_viewport_size({"width": 1024, "height": 560})
    assert nav.evaluate("n => n.scrollHeight > n.clientHeight && n.scrollWidth <= n.clientWidth")
    last = nav.locator('a[href="#/@/services"]')
    nav.locator('a[href="#/@/teams"]').focus()
    page.keyboard.press("Tab")
    expect(last).to_be_focused()
    page.keyboard.press("Enter")
    expect(main.locator("h1")).to_have_text("서비스 계정")
    expect(last).to_be_focused()
    expect(last).to_be_in_viewport()
    expect(nav.locator('[aria-current="page"]')).to_have_count(1)
    expect(last).to_have_attribute("aria-current", "page")
    assert nav.evaluate("n => n.scrollTop > 0")
    page.set_viewport_size(original)
    expect(page.get_by_role("link", name="내 패스키")).to_have_count(0)
    account("사용자")
    open_checked(button("사용자 만들기"))
    reviewer = secrets.token_hex(16)
    dialog.get_by_label("사용자 이름").fill("observer")
    dialog.get_by_label("초기 비밀번호").fill(reviewer)
    button("만들기", dialog).click()
    expect(main).to_contain_text("observer")
    expect(main).to_contain_text("퇴사 처리와 복귀")
    open_checked(button("비활성화"))
    expect(dialog).to_contain_text("발급한 토큰이 종료됩니다")
    button("비활성화", dialog).click()
    open_checked(button("활성화"))
    button("활성화", dialog).click()
    expect(button("비활성화")).to_be_visible()

    account("팀")
    open_checked(button("팀 만들기"))
    dialog.get_by_label("팀 이름").fill("reviewers")
    button("만들기", dialog).click()
    open_checked(button("구성원 변경"))
    dialog.get_by_label("observer").check()
    button("구성원 저장", dialog).click()
    expect(main).to_contain_text("observer")
    snapshot = dict(action="sync", user="observer", provider="staff", subject="review-1",
                    groups=["review"], rules=[dict(group="review", team="reviewers")])
    main.get_by_label("외부 소속 JSON").set_input_files(file("team.json", json.dumps(snapshot).encode()))
    open_checked(button("소속 미리보기"))
    expect(dialog).to_contain_text("수동 소속 · reviewers")
    expect(dialog).to_contain_text("이 연결에서 관리 · 없음 → reviewers")
    button("변경 적용", dialog).click()
    open_checked(button("연결 해제 검토"))
    expect(dialog).to_contain_text("유지 · reviewers")
    button("변경 적용", dialog).click()
    expect(button("연결 해제 검토")).to_have_count(0)
    expect(main).to_contain_text("observer")
    page.locator("header .home").click()
    button("저장소 만들기").click()
    dialog.get_by_label("저장소 이름").fill("artifacts")
    button("만들기", dialog).click()
    for i in (1, 2):
        button("파일 게시").click()
        dialog.get_by_label("파일 선택", exact=True).set_input_files(file("sample.bin", bytes([i])))
        button("새 버전 게시", dialog).click()
        expect(main).to_contain_text("현재 v" + str(i))

    share_workflow(page, url)
    secondary(page, "파일 요청")
    create = button("파일 요청 만들기")
    open_checked(create)
    dialog.get_by_label("요청 이름").fill("weekly files")
    button("링크 발급", dialog).click()
    expect(dialog.get_by_role("heading", name="파일 요청 발급 완료")).to_be_visible()
    # Use the invitation once from a separate local browser context. Neither
    # review dialog should make a publication or record a decision on Escape.
    submission = page.context.browser.new_page(locale="ko-KR")
    try:
        address = dialog.get_by_label("제출 주소", exact=True).input_value()
        assert address.startswith(url + "/r/")
        submission.goto(address)
        language = submission.locator("#language").element_handle()
        language.select_option("en")
        expect(submission.locator("html")).to_have_attribute("lang", "en")
        expect(submission.get_by_label("File to submit")).to_be_visible()
        language.select_option("ko")
        expect(submission.locator("html")).to_have_attribute("lang", "ko")
        assert language.evaluate("n => n.isConnected")
        submission.get_by_label("제출할 파일").set_input_files(file("draft.txt", b"sample"))
        submission.get_by_role("button", name="파일 제출").click()
        expect(submission.get_by_role("status")).to_contain_text("검토 대기")
    finally:
        submission.close()
    focus_return(create)
    link("weekly files").click()
    main.get_by_role("checkbox", name="선택", exact=True).check()
    dismiss_checked(button("선택 승인"))
    dismiss_checked(button("선택 반려"))
    open_checked(button("파일 요청 닫기"))
    button("접수 마감", dialog).click()
    expect(main).to_contain_text("닫힘")

    # The live distribution stays pinned to v1 while the working repository has v2.
    link("공개 배포").click()
    expect(main).to_contain_text("공개 배포 없음")
    main.get_by_label("배포 형식").select_option("deb")
    expect(main.get_by_label("배포판")).to_have_value("stable")
    policy = main.get_by_label("APT 정책")
    policy.select_option("inherit")
    expect(policy).to_have_value("inherit")
    policy.select_option("upgrades")
    expect(policy).to_have_value("upgrades")
    main.get_by_label("호스트 공용").check()
    main.get_by_label("중앙 배포").check()
    dismiss_checked(button("서명 키 만들기"))
    if signing:
        button("서명 키 만들기").click()
        dialog.get_by_label("키 ID").fill("archive")
        dialog.get_by_label("OpenPGP 사용자 ID").fill("Test Archive <apt@example.test>")
        button("키 생성", dialog).click()
        expect(main.get_by_label("서명 키", exact=True)).to_have_value("archive", timeout=240000)
        expect(main).to_contain_text("/_key.asc")
        expect(main).to_contain_text("/artifacts/key.asc")
        expect(main).to_contain_text("/keys/archive/key.asc")
        main.get_by_label("배포 형식").select_option("terraform")
        expect(main.get_by_label("서명 키", exact=True)).to_have_value("archive")
        expect(main.get_by_label("중앙 배포")).to_be_visible()
        main.get_by_label("서명 키", exact=True).select_option("")
        expect(main.get_by_label("중앙 배포")).not_to_be_visible()
    main.get_by_label("배포 형식").select_option("files")
    expect(policy).not_to_be_visible()
    main.get_by_label("원본 버전").fill("1")
    open_checked(button("공개 범위 검토"))
    agree = dialog.get_by_role("checkbox")
    expect(agree).not_to_be_checked()
    agree.check()
    button("공개 배포 실행", dialog).click()
    expect(main).to_contain_text("작업 저장소는 v2")
    dismiss_checked(button("주소 이전 검토"))
    public = link("sample.bin").get_attribute("href")
    assert public == url + "/artifacts/sample.bin"
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    anonymous = page.context.browser.new_context(locale="ko-KR")
    try:
        response = anonymous.request.get(public)
        assert response.ok and response.body() == bytes([1])
    finally:
        anonymous.close()
    link("전체 공개 배포").click()
    link("설치 안내").click()
    expect(main).to_contain_text("원본 v1")

    secondary(page, "권한")
    path_grant_workflow(page, url)
    open_checked(button("역할 부여"))
    dialog.get_by_label("대상").select_option(label="팀 · reviewers")
    dialog.get_by_label("역할").select_option("approver")
    button("부여", dialog).click()
    expect(main).to_contain_text("reviewers")
    expect(main).to_contain_text("이력 영구 삭제 불가")
    account("팀")
    expect(main).to_contain_text("승인 정책 변경 불가")
    account("서비스 계정")
    service_workflow(page)
    account("사용자")
    button("비활성화").click()
    expect(dialog).to_contain_text("함께 중지되고 토큰이 폐기될 서비스 계정 · build-ci")
    expect(dialog).to_contain_text("유지되는 팀 · reviewers")
    expect(dialog).to_contain_text("artifacts")
    button("비활성화", dialog).click()
    button("활성화").click()
    expect(dialog).to_contain_text("이전 세션과 토큰은 복구되지 않습니다")
    expect(dialog).to_contain_text("승인 · approver")
    button("활성화", dialog).click()
    expect(button("비활성화")).to_be_visible()
    destination(page, "artifacts")
    secondary(page, "권한")
    open_checked(button("롤백 정책"))
    dialog.get_by_role("checkbox").check()
    button("정책 저장", dialog).click()
    expect(main).to_contain_text("승인이 필요합니다")
    link("버전 이력").click()
    link("복구").click()
    button("v1 롤백 검토").click()
    expect(button("계획 저장", dialog)).to_be_visible()
    expect(button("롤백 게시", dialog)).to_have_count(0)
    button("계획 저장", dialog).click()
    expect(main).to_contain_text("승인 대기")
    expect(button("계획 승인")).to_have_count(0)
    expect(button("계획 적용")).to_have_count(0)
    plan = page.url
    logout()

    # The reviewer receives a team grant and can approve but not release or publish.
    page.set_viewport_size({"width": 360, "height": 700})
    page.goto(plan)
    login("observer", reviewer)
    button("계획 승인").click()
    expect(main).to_contain_text("승인 완료")
    expect(button("계획 적용")).to_have_count(0)
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    link("파일").click()
    expect(main).to_contain_text("sample.bin")
    expect(button("파일 게시")).to_have_count(0)
    expect(link("공개 배포")).to_have_count(0)
    expect(link("공유 링크")).to_have_count(0)
    expect(link("포크 병합")).to_have_count(0)
    expect(main.get_by_role("checkbox")).to_have_count(0)
    link("설정").click()
    expect(main).to_contain_text("게시 규칙")
    expect(button("규칙 편집")).to_have_count(0)
    expect(button("저장소 보관")).to_have_count(0)
    open_checked(button("내 계정", page))
    expect(dialog).to_contain_text("계정 역할 · 일반 사용자")
    expect(dialog).to_contain_text("현재 요청 · 일반 사용자")
    expect(link("릴리스", dialog)).to_have_count(0)
    expect(link("저장소 템플릿", dialog)).to_have_count(0)
    page.keyboard.press("Escape")
    destination(page, "통합 검색")
    main.get_by_label("검색어").fill("sample.bin")
    button("검색").click()
    expect(main).to_contain_text("검색 결과 1건")
    expect(main).to_contain_text("artifacts · v2")
    account("내 토큰")
    button("범위 지정 토큰 만들기").click()
    expect(button("취소")).to_have_count(1)
    button("취소").click()
    expect(button("범위 지정 토큰 만들기")).to_be_focused()
    button("범위 지정 토큰 만들기").click()
    main.get_by_label("토큰 이름").fill("inspector")
    main.get_by_label("사용 목적").select_option("mcp")
    main.get_by_label("프리셋").select_option("planner")
    preview_tool = main.get_by_role("checkbox", name="change_preview", exact=True)
    expect(preview_tool).to_be_checked()
    main.get_by_label("프리셋").select_option("observer")
    expect(preview_tool).not_to_be_checked()
    main.get_by_role("checkbox", name="artifacts", exact=True).check()
    button("권한 미리보기").click()
    expect(button("범위 지정 토큰 발급")).to_be_visible()
    main.get_by_label("토큰 이름").fill("inspector-2")
    expect(button("범위 지정 토큰 발급")).to_have_count(0)
    button("권한 미리보기").click()
    button("범위 지정 토큰 발급").click()
    expect(dialog.get_by_role("heading", name="발급한 토큰")).to_be_visible()
    page.keyboard.press("Escape")
    expect(main).to_contain_text("inspector-2")
    button("권한·활동").click()
    expect(main).to_contain_text("issued")
    button("권한 축소").click()
    main.get_by_role("checkbox", name="artifact_search", exact=True).check()
    button("선택한 권한 제거").click()
    expect(main).not_to_contain_text("artifact_search")
    expect(main).to_contain_text("repository_list")
    button("폐기").click()
    button("지금 폐기").click()
    expect(main).not_to_contain_text("inspector-2")
    open_checked(button("토큰 발급"))
    expect(dialog.get_by_label("역할")).to_have_value("reader")
    expect(dialog.locator("select").last.locator("option")).to_have_count(1)
    button("발급", dialog).click()
    # Check the result by title only. Never record the token value in test output.
    expect(dialog.get_by_role("heading", name="발급한 토큰")).to_be_visible()
    focus_return(button("토큰 발급"))
    open_checked(button("폐기"))
    button("폐기", dialog).click()
    expect(main).to_contain_text("발급한 토큰이 없습니다")
    logout()

    page.goto(plan)
    login("admin", password)
    button("계획 적용").click()
    expect(main).to_contain_text("게시된 v3")
    secondary(page, "권한")
    open_checked(button("해제"))
    button("해제", dialog).click()
    expect(main).to_contain_text("부여한 역할이 없습니다")
    group_workflow(page, url)
    release_workflow(page, url)
    merge_workflow(page, url)
    references_workflow(page, url)
    if upstream:
        source_workflow(page, url, *upstream)
    registry_workflow(page, url)
    upload_workflow(page, url)
    standards_workflow(page, url)
    fold_workflow(page, url)
    operations_workflow(page, url)
    account("프로젝트")
    open_checked(button("프로젝트 구성"))
    action = dialog.get_by_label("pkgpod-files 작업")
    action.select_option("exclude")
    button("구성 미리보기", dialog).click()
    expect(dialog).to_contain_text("새 대상 3개")
    action.select_option("create")
    expect(dialog).not_to_contain_text("새 대상 3개")
    button("구성 미리보기", dialog).click()
    expect(dialog).to_contain_text("새 대상 4개")
    expect(dialog).to_contain_text("pkgpod-images")
    expect(dialog.get_by_text("새 저장소", exact=True)).to_have_count(4)
    button("구성 확정", dialog).click()
    expect(main).to_contain_text("pkgpod-files")
    main.get_by_role("combobox", name="환경", exact=True).select_option("production")
    open_checked(button("보기 편집"))
    dialog.get_by_label("프로젝트 이름", exact=True).fill("별도 프로젝트")
    button("보기 저장", dialog).click()
    expect(main).to_contain_text("별도 프로젝트")
    dismiss_checked(button("페이지 추가"))
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    account("미러와 프록시")
    link("업스트림 연결").click()
    main.get_by_label("내장 원본 프리셋").select_option("ubuntu-ports")
    expect(main.get_by_label("업스트림 주소", exact=True)).to_have_value("https://ports.ubuntu.com/ubuntu-ports/")
    expect(main.get_by_label("아키텍처", exact=True)).to_have_value("arm64")
    # Selecting a preset only fills in the form. Do not connect to the upstream.
    main.get_by_label("배포 형식").select_option("terraform")
    expect(main.get_by_label("동기화 방식")).to_have_value("proxy")
    expect(main.get_by_label("업스트림 공개키 (ASCII Armor)")).not_to_be_visible()
    expect(main).to_contain_text("별도 파일 서버도 허용 목록에 등록하세요.")
    if signing:
        signed_archive(page, url)
    logout()
    login("observer", reviewer)
    expect(main).to_contain_text("접근 가능한 저장소가 없습니다")
    expect(page.locator('#management a[href="#/@/operations"]')).to_have_count(0)
    expect(page.locator('#management a[href="#/@/trash"]')).to_have_count(0)
    expect(button("저장소 만들기")).to_have_count(0)
    assert not errors, errors


def queue_workflow(browser, binary):
    """Inspect a pinned refresh graph with two administrators and a loopback mirror."""
    owner_key, reviewer_key = secrets.token_hex(16), secrets.token_hex(16)
    with files_origin() as (origin, publish, _), instance(binary, owner_key, origin) as url:
        owner = browser.new_page(locale="ko-KR", viewport={"width": 360, "height": 740})
        reviewer = browser.new_page(locale="ko-KR")
        queue = url + "/#/@/operations/queue"
        api = url + "/api/v1/"
        errors = []

        def button(root, label):
            return root.get_by_role("button", name=label, exact=True)

        def login(page, name, key):
            page.set_default_timeout(10000)
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(url)
            page.get_by_label("사용자 이름").fill(name)
            page.get_by_label("비밀번호").fill(key)
            button(page, "로그인").click()
            expect(page.locator("#account")).to_have_text(name)

        def post(path, data):
            response = owner.request.post(api + path, data=data)
            assert response.ok, (path, response.status)
            return response.json()

        login(owner, "admin", owner_key)
        post("users", dict(name="reviewer", password=reviewer_key, admin=True))
        login(reviewer, "reviewer", reviewer_key)
        publish(b"before")
        config = dict(version=0, format="files", host=urlsplit(url).netloc, prefix="sample", suite="",
                      components=[], architectures=[], key="", host_key=False, repo_key=False, central_key=False)
        post("sources", dict(name="sample", mode="mirror", interval=0, url=origin, key_armor="", config=config))
        publish(b"after")
        main = owner.locator("main")
        dialog = owner.get_by_role("dialog")

        def register(number):
            dialog.get_by_label("실행 전 다른 관리자 승인 필요").check()
            assert dialog.evaluate("d => d.scrollWidth <= d.clientWidth")
            button(dialog, "동기화 큐에 등록").click()
            expect(main).to_contain_text(f"동기화 작업 #{number}")
            expect(main).to_contain_text("승인 대기")
            assert owner.evaluate("document.documentElement.scrollWidth <= innerWidth")

        def decide(page, label):
            open_checked(button(page.locator("main"), label))
            button(page.get_by_role("dialog"), label + " 확정").click()
            expect(page.get_by_role("dialog")).not_to_be_visible()

        owner.goto(url + "/#/@/operations")
        expect(main).to_contain_text("실행 가능한 작업")
        main.get_by_role("link", name="작업 큐", exact=True).click()
        expect(main).to_contain_text("표시할 작업이 없습니다")
        main.get_by_role("link", name="동기화", exact=True).click()
        open_checked(button(main, "큐에 등록"))
        expect(dialog).to_contain_text("sample · v1")
        dialog.get_by_label("우선순위").select_option("1")
        register(1)
        expect(main).to_contain_text("P1")
        expect(main).to_contain_text("요청자는 직접 승인하거나 반려할 수 없습니다")
        button(main, "후속 작업 등록").click()
        expect(dialog.get_by_label("작업 #1 실행 조건")).to_have_value("success")
        register(2)
        expect(main).to_contain_text("성공 시")
        button(main, "후속 작업 등록").click()
        dialog.get_by_label("작업 #2 실행 조건").select_option("finished")
        dialog.get_by_label("선행 작업 번호").fill("1")
        button(dialog, "선행 작업 추가").click()
        dialog.get_by_label("작업 #1 실행 조건").select_option("failure")
        register(3)
        expect(main).to_contain_text("선행 조건 · 2건")
        reviewer.goto(queue + "/1")
        decide(reviewer, "작업 반려")
        expect(reviewer.locator("main")).to_contain_text("반려됨")
        button(main, "새로 고침").click()
        expect(main).to_contain_text("건너뜀")
        expect(main).to_contain_text("실패·반려 시")
        reviewer.goto(queue + "/3")
        decide(reviewer, "실행 승인")
        # The integrated worker polls every five seconds.
        for _ in range(60):
            job = reviewer.request.get(api + "queue/3").json()
            if job["ended_at"] is not None:
                break
            reviewer.wait_for_timeout(300)
        assert job["state"] == "succeeded", (job["state"], job["reason"])
        button(main, "새로 고침").click()
        expect(main).to_contain_text("실행 이력 · 1회")
        expect(main).to_contain_text("reviewer")
        expect(main.get_by_role("link", name="결과 v2")).to_have_attribute("href", "#/sample/files/2")
        button(main, "후속 작업 등록").click()
        expect(dialog).to_contain_text("확정 v2")
        register(4)
        expect(main).to_contain_text("기준 v2")
        decide(owner, "작업 취소")
        expect(main).to_contain_text("취소됨")
        for n in (5, 6):
            post("queue", dict(repo="sample", version=2, priority=2, request_id=f"manual-{n}",
                               approval_required=True, after=[]))
        main.get_by_role("link", name="큐 목록").click()
        main.get_by_label("표시 개수").select_option("5")
        button(main, "조회").click()
        button(main, "다음 작업 보기").click()
        expect(main.get_by_label("이 번호 이후")).to_have_value("5")
        expect(main.get_by_role("link", name="#6 · sample")).to_be_visible()
        expect(main.get_by_role("link", name="#5 · sample")).to_have_count(0)
        button(main, "새로 고침").click()
        expect(main.get_by_label("이 번호 이후")).to_have_value("5")
        main.get_by_role("link", name="#6 · sample").click()
        expect(main).to_contain_text("동기화 작업 #6")
        owner.go_back()
        expect(main.get_by_label("이 번호 이후")).to_have_value("5")
        button(main, "처음으로").click()
        expect(main.get_by_role("link", name="#1 · sample")).to_be_visible()
        assert owner.evaluate("document.documentElement.scrollWidth <= innerWidth")
        assert not errors, errors
        owner.close()
        reviewer.close()
        print("Console queue OK: approval, rejection, skip, dependency conditions, pins, cancel and paging")


def operations_workflow(page, url):
    main = page.locator("main")
    page.goto(url + "/#/@/operations")
    expect(main).to_contain_text("지금 확인할 일")
    expect(page.locator('#management a[href="#/@/operations"]')).to_have_attribute("aria-current", "page")
    main.locator("summary").click()
    main.get_by_label("카탈로그", exact=True).uncheck()
    page.reload()
    expect(main).to_contain_text("지금 확인할 일")
    expect(main).not_to_contain_text("논리 용량")
    main.locator("summary").click()
    main.get_by_label("카탈로그", exact=True).check()
    expect(main).to_contain_text("논리 용량")
    original = page.viewport_size
    page.set_viewport_size({"width": 360, "height": 760})
    for tab, text in [("저장장치", "쓰기 여유 공간"), ("동기화", "동기화 상태"), ("웹훅", "전송 대기"),
                      ("감사 기록", "게시 감사 기록")]:
        main.get_by_role("link", name=tab, exact=True).click()
        expect(main).to_contain_text(text)
        if tab == "저장장치":
            expect(main).to_contain_text("SSD 읽기 캐시")
            expect(main).to_contain_text("미설정")
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.set_viewport_size(original)
    main.get_by_role("button", name="연결 검증").click()
    expect(main).to_contain_text("검증 완료")
    main.get_by_label("보존 일수 (0은 영구 보존)").fill("30")
    main.get_by_role("button", name="보존 변경 미리보기").click()
    expect(page.get_by_role("dialog")).to_contain_text("지금 삭제할 기록")
    focus_return(main.get_by_role("button", name="보존 변경 미리보기"))
    alerts_workflow(page, url)
    print("Console operations OK: layout preferences, mobile capacity, sync, webhooks audit and alerts")


def alerts_workflow(page, url):
    main = page.locator("main")
    dialog = page.get_by_role("dialog")

    def button(label, root=main):
        return root.get_by_role("button", name=label, exact=True)

    main.get_by_role("link", name="경보", exact=True).click()
    open_checked(button("새 경보 규칙"))
    editor = dialog.get_by_label("규칙 JSON")
    rule = json.loads(editor.input_value())
    rule.update(target="dated", threshold=1, recover=0)
    editor.fill(json.dumps(rule))
    button("모의 실행", dialog).click()
    expect(dialog).to_contain_text("검토 요청 1건")
    expect(main).to_contain_text("등록한 경보 규칙이 없습니다")
    button("규칙 저장", dialog).click()
    expect(main).to_contain_text("repository.bytes")
    response = page.request.post(url + "/api/v1/alerts/process")
    assert response.ok
    button("새로 고침").click()
    open_checked(button("경보 확인"))
    dialog.get_by_label("처리 메모").fill("원인 확인 중")
    button("경보 확인", dialog).click()
    expect(main).to_contain_text("확인됨")
    open_checked(button("검토 완료"))
    dialog.get_by_label("처리 메모").fill("용량 검토 완료")
    button("검토 완료", dialog).click()
    expect(main).to_contain_text("대기 중인 검토가 없습니다")
    expect(main).to_contain_text("용량 검토 완료")
    expect(main).to_contain_text("확인됨")


def fold_workflow(page, url):
    """Review and apply a directory-specific fold with a preexisting destination."""
    main = page.locator("main")
    dialog = page.get_by_role("dialog")

    def button(name, scope=main):
        return scope.get_by_role("button", name=name, exact=True)

    def download(path, version):
        response = page.request.get(url + "/api/v1/repos/dated/download",
                                    params={"path": path, "version": version})
        assert response.ok
        return response.body()

    page.locator("header .home").click()
    button("저장소 만들기").click()
    dialog.get_by_label("저장소 이름").fill("dated")
    button("만들기", dialog).click()
    button("파일 게시").click()
    folder = "m/acme"
    entries = {
        "hello-20261101.img": b"november",
        "hello-20261001.img": b"october",
        "hold.img": b"existing",
        "hold-20261001.img": b"keep-old",
        "hold-20261101.img": b"keep-new",
    }
    root_file = "root-20261201.bin"
    dialog.get_by_label("파일 선택", exact=True).set_input_files(
        [file(name, data) for name, data in entries.items()] + [file(root_file, b"root")])
    for name in entries:
        dialog.get_by_label(name + " 대상 경로").fill(f"{folder}/{name}")
    button("새 버전 게시", dialog).click()
    expect(main).to_contain_text("현재 v1")
    open_checked(button("날짜별 파일 통합"))
    expect(dialog.get_by_label("대상 폴더")).to_have_value("")
    button("미리보기", dialog).click()
    expect(dialog).to_contain_text("새 버전 3개")
    expect(dialog).to_contain_text(root_file)
    button("폴더 변경", dialog).click()
    dialog.get_by_label("대상 폴더").select_option("m")
    button("미리보기", dialog).click()
    expect(dialog).to_contain_text("새 버전 2개")
    rows = dialog.locator(".change")
    for index, month in enumerate(("10", "11")):
        expect(rows.nth(index)).to_contain_text("v" + str(2 + index))
        expect(rows.nth(index)).to_contain_text(f"{folder}/hello-2026{month}01.img")
        expect(rows.nth(index)).to_contain_text(f"{folder}/hello.img")
    expect(dialog).to_contain_text("건너뜀")
    expect(dialog).to_contain_text("hold")
    expect(dialog.get_by_role("checkbox")).not_to_be_checked()
    assert dialog.evaluate("el => el.scrollWidth <= el.clientWidth")
    focus_return(button("날짜별 파일 통합"))
    expect(main).to_contain_text("현재 v1")
    button("날짜별 파일 통합").click()
    dialog.get_by_label("대상 폴더").select_option(folder)
    button("미리보기", dialog).click()
    dialog.get_by_role("checkbox").check()
    button("통합 적용", dialog).click()
    expect(main).to_contain_text("현재 v3")
    expect(main).not_to_contain_text("hello-20261001.img")
    expect(main).to_contain_text(root_file)
    assert download(f"{folder}/hello-20261001.img", 1) == b"october"
    assert download(f"{folder}/hello.img", 2) == b"october"
    assert download(f"{folder}/hello.img", 3) == b"november"
    assert download(f"{folder}/hold.img", 3) == b"existing"
    assert download(f"{folder}/hold-20261101.img", 3) == b"keep-new"
    button(f"{folder}/hello.img").click()
    expect(dialog.locator(".history a.text")).to_have_count(2)
    focus_return(button(f"{folder}/hello.img"))
    button("날짜별 파일 통합").click()
    dialog.get_by_label("대상 폴더").select_option(folder)
    button("미리보기", dialog).click()
    expect(dialog).to_contain_text("통합할 파일이 없습니다")
    expect(button("통합 적용", dialog)).to_have_count(0)
    focus_return(button("날짜별 파일 통합"))
    page.goto(url + "/#/dated/files/1")
    open_checked(button("선택 복원"), ready=dialog.get_by_label("복원할 경로"))
    expect(dialog.get_by_label("복원할 경로")).to_be_visible()
    dialog.get_by_label("복원할 경로").select_option("m/acme/")
    expect(dialog).to_contain_text("이후 추가된 파일 유지 1개")
    dialog.get_by_role("checkbox").check()
    expect(dialog).to_contain_text("삭제")
    dialog.get_by_role("checkbox").uncheck()
    button("선택 복원 게시", dialog).click()
    expect(main).to_contain_text("현재 v4")
    assert download("m/acme/hello.img", 4) == b"november"
    assert download("m/acme/hello-20261001.img", 4) == b"october"
    print("Console fold OK: directory, preview, cancellation, retained original, dated versions, skipped target")


def trash_workflow(page, url):
    """Move a repository through its settings and verify read-only recovery."""
    api = url + "/api/v1"
    repo = "restore-demo"
    assert page.request.post(api + "/repos", data={"name": repo}).ok
    publish_entries(page, api, repo, 0, {"notes.txt": b"retained"})
    page.goto(url + "/#/" + repo + "/settings")
    main = page.locator("main")
    dialog = page.get_by_role("dialog")

    def button(label, scope=main):
        return scope.get_by_role("button", name=label, exact=True)

    open_checked(button("휴지통으로 이동"))
    days = dialog.get_by_label("최소 보관 기간(일)")
    expect(days).to_have_value("30")
    days.fill("0")
    dialog.get_by_role("checkbox").check()
    button("휴지통으로 이동", dialog).click()
    expect(days).to_be_visible()
    days.fill("7")
    button("휴지통으로 이동", dialog).click()
    expect(main).to_contain_text("최소 보관 기간 종료")
    expect(main).to_contain_text(repo)
    assert page.request.get(api + "/repos/" + repo + "/files").status == 404
    open_checked(button("저장소 복구"))
    button("읽기 전용으로 복구", dialog).click()
    expect(main).to_contain_text("보관 중 · 읽기 전용")
    assert page.request.get(api + "/repos/" + repo + "/download?path=notes.txt&version=1").body() == b"retained"
    open_checked(button("보관 해제"))
    button("보관 해제", dialog).click()
    expect(button("저장소 보관")).to_be_visible()
    main.get_by_role("link", name="휴지통 보기").click()
    expect(main).to_contain_text("휴지통이 비어 있습니다")


def standards_workflow(page, url):
    """Pin template v1 after creating v2 and edit only the new repository."""
    main = page.locator("main")
    dialog = page.get_by_role("dialog")

    def button(name, scope=main):
        return scope.get_by_role("button", name=name, exact=True)

    def templates():
        destination(page, "저장소 템플릿")

    def tab(name):
        main.get_by_role("link", name=name, exact=True).click()

    templates()
    open_checked(button("템플릿 만들기"))
    dialog.get_by_label("템플릿 이름").fill("release-rules")
    dialog.get_by_label("설명").fill("배포 기록을 보존합니다.")
    dialog.get_by_label("파일당 최대 크기").fill("1024")
    dialog.get_by_label("기존 파일 교체와 삭제 금지").check()
    dialog.get_by_label("필수 경로").fill("README.md")
    button("템플릿 저장", dialog).click()
    open_checked(button("새 버전"))
    dialog.get_by_label("설명").fill("배포 기록을 보존하고 업로드 한도를 늘립니다.")
    dialog.get_by_label("파일당 최대 크기").fill("2048")
    button("템플릿 저장", dialog).click()
    older = main.locator("details")
    older.locator("summary").click()
    expect(main).to_contain_text("파일당 2,048 B")
    open_checked(button("저장소 만들기", older))
    dialog.get_by_label("저장소 이름").fill("stable-files")
    button("저장소 생성", dialog).click()
    expect(main).to_contain_text("설정 리비전 1")
    expect(main).to_contain_text("release-rules · v1")
    expect(main).to_contain_text("파일당 1,024 B")
    expect(main).to_contain_text("교체·삭제 금지")
    open_checked(button("규칙 편집"))
    dialog.get_by_label("파일당 최대 크기").fill("4096")
    button("규칙 저장", dialog).click()
    expect(main).to_contain_text("설정 리비전 2")
    expect(main).to_contain_text("파일당 4,096 B")
    tab("파일")
    button("파일 게시").click()
    expect(dialog).to_contain_text("필수 경로 1개")
    expect(dialog).to_contain_text("파일당 최대 4,096 B")
    dialog.get_by_label("파일 선택", exact=True).set_input_files(file("notes.txt", b"v1"))
    button("새 버전 게시", dialog).click()
    expect(dialog).to_contain_text("필수 파일이 빠졌습니다.")
    dialog.get_by_label("notes.txt 대상 경로").fill("README.md")
    button("새 버전 게시", dialog).click()
    expect(main).to_contain_text("현재 v1")
    expect(main.get_by_role("checkbox")).to_have_count(0)
    tab("설정")
    open_checked(button("저장소 보관"))
    button("저장소 보관", dialog).click()
    expect(main).to_contain_text("설정 리비전 3")
    expect(main).to_contain_text("보관 중 · 읽기 전용")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    tab("파일")
    expect(main).to_contain_text("README.md")
    expect(button("파일 게시")).to_have_count(0)
    api = url + "/api/v1/repos/stable-files"
    assert page.request.get(api + "/download?path=README.md&version=1").body() == b"v1"
    tab("설정")
    button("보관 해제").click()
    button("보관 해제", dialog).click()
    expect(main).to_contain_text("설정 리비전 4")
    tab("파일")
    expect(button("파일 게시")).to_be_visible()
    templates()
    older.locator("summary").click()
    open_checked(button("사용 중지", older))
    button("사용 중지", dialog).click()
    expect(older).to_contain_text("사용 중지됨")
    expect(button("저장소 만들기", older)).to_have_count(0)
    settings = page.request.get(api + "/settings").json()
    assert settings["revision"] == 4 and not settings["archived"]
    assert settings["rules"]["max_file_bytes"] == 4096
    print("Console standards OK: template versions, required path, custom rules, archive, restore, retire")


def share_workflow(page, url):
    """Share an older version and revoke it. Never print or retain its URL."""
    main = page.locator("main")
    dialog = page.get_by_role("dialog")
    main.get_by_role("link", name="버전 이력").click()
    main.get_by_role("link", name="v1", exact=True).click()
    origin = main.get_by_role("button", name="sample.bin", exact=True)
    origin.click()
    dialog.get_by_role("button", name="공유 링크 만들기").click()
    expect(dialog.get_by_label("유효 기간(분)")).to_be_visible()
    focus_return(origin)
    origin.press("Enter")
    dialog.get_by_role("button", name="공유 링크 만들기").click()
    expect(dialog).to_contain_text("v1")
    dialog.get_by_label("유효 기간(분)").fill("5")
    dialog.get_by_role("checkbox").check()
    dialog.get_by_role("button", name="링크 발급").click()
    link = dialog.get_by_label("공유 주소", exact=True).input_value()
    assert link.startswith(url + "/s/")
    anonymous = page.context.browser.new_context(locale="ko-KR")
    try:
        assert anonymous.request.get(link).body() == bytes([1])
        listing = dialog.get_by_role("link", name="공유 링크 목록").get_attribute("href")
        assert listing == "#/artifacts/shares"
        focus_return(origin)
        page.goto(url + "/" + listing)
        expect(main).to_contain_text("공유 링크 1개")
        expect(main).to_contain_text("sample.bin")
        assert link not in page.content()
        open_checked(main.get_by_role("button", name="폐기", exact=True))
        dialog.get_by_role("button", name="링크 폐기").click()
        expect(main).to_contain_text("공유 링크가 없습니다")
        assert anonymous.request.get(link).status == 404
    finally:
        anonymous.close()
    print("Console shares OK: pinned file, anonymous download and revocation")


def release_workflow(page, url):
    """Search by path and hash. Pin grouped content and change a channel twice."""
    main = page.locator("main")
    dialog = page.get_by_role("dialog")

    def account(label):
        destination(page, label)

    def button(label, scope=main):
        return scope.get_by_role("button", name=label, exact=True)

    account("통합 검색")
    term = main.get_by_label("검색어")
    term.fill("CLIENT.bin")
    button("검색").click()
    expect(main).to_contain_text("검색 결과 3건")
    expect(main).to_contain_text("combined · v2")
    expect(main).to_contain_text("stable · v1")
    expect(main).to_contain_text("canary · v1")
    mode = main.get_by_label("검색 방식")
    mode.select_option("exact")
    term.press("Enter")
    expect(main).to_contain_text("일치하는 파일이 없습니다")
    term.fill("client.bin")
    term.press("Enter")
    expect(main).to_contain_text("검색 결과 3건")
    mode.select_option("prefix")
    term.fill("client.")
    term.press("Enter")
    expect(main).to_contain_text("검색 결과 3건")
    mode.select_option("contains")
    main.get_by_label("검색 저장소").select_option("combined")
    main.get_by_label("검색 버전").fill("1")
    term.fill(hashlib.sha256(b"stable").hexdigest()[:12])
    term.press("Enter")
    expect(main).to_contain_text("검색 결과 1건")
    expect(main).to_contain_text("combined · v1")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    term.press("Escape")
    expect(term).to_have_value("")
    expect(main).not_to_contain_text("검색 결과 1건")

    account("릴리스")
    for generation in (1, 2):
        name = "build-" + str(generation)
        main.get_by_role("link", name="번들 만들기").click()
        main.get_by_label("번들 이름").fill(name)
        main.get_by_label("combined", exact=True).check()
        main.get_by_label("combined 멤버 버전").fill(str(generation))
        main.get_by_label("stable", exact=True).check()
        open_checked(button("번들 검토"))
        expect(dialog).to_contain_text("combined · v" + str(generation))
        button("번들 생성", dialog).click()
        card = main.locator(".card").filter(has_text=name)
        expect(card).to_contain_text("번들 SHA-256")
        open_checked(button("채널 지정", card))
        if generation == 1:
            dialog.get_by_label("새 채널 이름").fill("production")
        else:
            dialog.get_by_label("변경할 채널").select_option("production")
            expect(dialog).to_contain_text("build-1 → build-2")
        expect(dialog).to_contain_text("공개 배포와 다운로드 주소는 바뀌지 않습니다")
        button("채널 저장", dialog).click()
        expect(main).to_contain_text("현재 세대 " + str(generation))
        expect(main).to_contain_text(name)
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        assert page.request.get(url + "/combined/client.bin").body() == b"canary"
    main.get_by_label("production 세대").fill("1")
    main.get_by_label("production 세대").press("Enter")
    expect(main).to_contain_text("과거 세대 1")
    expect(main).to_contain_text("build-1")
    expect(main).to_contain_text("combined · v1")
    print("Console releases OK: scoped search, pinned bundles, channel changes and history")


def publish_entries(page, api, repo, base, changes):
    entries = []
    for path, body in changes.items():
        blob = page.request.put(
            api + "/blobs?repo=" + repo, data=body,
            headers={"Content-Type": "application/octet-stream"},
        )
        assert blob.ok
        entries.append(dict(blob.json(), path=path))
    assert page.request.post(
        api + "/repos/" + repo + "/publish",
        data={"base": base, "request_id": repo + "-" + str(base), "put": entries, "delete": []},
    ).ok


def merge_workflow(page, url):
    """Resolve both sides of a three-way conflict and preserve the fork's newer head."""
    main = page.locator("main")
    dialog = page.get_by_role("dialog")
    api = url + "/api/v1"

    def button(label, scope=main):
        return scope.get_by_role("button", name=label, exact=True)

    def publish(repo, base, changes):
        publish_entries(page, api, repo, base, changes)

    # The preceding group workflow published stable v1 with client.bin and shared.txt.
    assert page.request.post(api + "/repos/stable/fork", data={"name": "feature", "version": 1}).ok
    publish("stable", 1, {"client.bin": b"local", "shared.txt": b"retained", "local.txt": b"keep"})
    publish("feature", 1, {"client.bin": b"incoming", "shared.txt": b"discarded", "new.txt": b"new"})
    publish("feature", 2, {"client.bin": b"later"})

    page.locator("header .home").click()
    main.locator('[data-entry][href="#/stable"]').click()
    secondary(page, "포크 병합")
    main.get_by_label("포크 저장소").select_option("feature")
    version = main.get_by_label("포크 버전")
    expect(version).to_have_value("3")
    version.fill("2")
    version.press("Enter")
    expect(main).to_contain_text("미해결 충돌 2건")
    expect(button("병합 검토")).to_be_disabled()
    expect(main).to_contain_text(hashlib.sha256(b"stable").hexdigest())
    expect(button("경로 더 보기")).to_have_count(0)
    main.get_by_label("충돌 해결 client.bin").press("End")
    expect(main).to_contain_text("미해결 충돌 1건")
    main.get_by_label("충돌 해결 shared.txt").press("ArrowDown")
    expect(main).to_contain_text("원본 변경 2건")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    button("변경 요약으로 이동").press("Enter")
    page.keyboard.press("Tab")
    expect(button("병합 검토")).to_be_focused()
    page.keyboard.press("Enter")
    expect(button("병합 게시", dialog)).to_be_visible()
    focus_return(button("병합 검토"))
    page.keyboard.press("Enter")
    expect(dialog).to_contain_text("new.txt")
    expect(dialog).to_contain_text("client.bin")
    expect(dialog).not_to_contain_text("shared.txt")
    button("병합 게시", dialog).click()
    expect(main).to_contain_text("현재 v3")
    expect(main).to_contain_text("new.txt")
    for repo, path, data in [
        ("stable", "client.bin", b"incoming"), ("stable", "shared.txt", b"retained"),
        ("stable", "local.txt", b"keep"), ("stable", "new.txt", b"new"),
        ("feature", "client.bin", b"later"),
    ]:
        downloaded = page.request.get(api + f"/repos/{repo}/download?path={path}&version=3")
        assert downloaded.ok and downloaded.body() == data
    # Comparing the next fork version uses the previous merge point.
    secondary(page, "포크 병합")
    main.get_by_label("포크 저장소").select_option("feature")
    button("병합 미리보기").click()
    expect(main).to_contain_text("원본 변경 1건")
    button("병합 검토").click()
    expect(dialog).to_contain_text("client.bin")
    publish("stable", 3, {"separate.txt": b"parallel"})
    button("병합 게시", dialog).click()
    expect(dialog.get_by_role("alert")).to_contain_text("상태가 바뀌었습니다")
    button("원본 새로 고침", dialog).click()
    expect(main).to_contain_text("현재 v4")
    latest = page.request.get(api + "/repos/stable/download?path=client.bin&version=4")
    assert latest.ok and latest.body() == b"incoming"
    print("Console merge OK: pinned fork, both conflict choices, next merge base and stale head")


def references_workflow(page, url):
    """Branch versions share a sequence without implicitly changing the default."""
    main = page.locator("main")
    dialog = page.get_by_role("dialog")
    api = url + "/api/v1"
    repo = "branch-lab"
    assert page.request.post(api + "/repos", data={"name": repo}).ok
    publish_entries(page, api, repo, 0, {"shared.txt": b"base"})

    def button(label, scope=main):
        return scope.get_by_role("button", name=label, exact=True)

    def row(label):
        return main.get_by_role("group", name=label, exact=True)

    def create(name, kind, label):
        open_checked(button("브랜치·라벨 만들기"))
        dialog.get_by_label("종류").select_option(kind)
        dialog.get_by_label("이름", exact=True).fill(name)
        expect(dialog.get_by_label("기준 버전")).to_have_value("1")
        if kind == "fixed":
            expect(dialog).to_contain_text("이동하거나 삭제할 수 없습니다")
        button("만들기", dialog).click()
        expect(row(label)).to_contain_text("v1")

    def publish(branch, data, version):
        trigger = button("파일 게시", row("브랜치 " + branch))
        if branch == "candidate":
            page.route("**/api/v1/repos/branch-lab/files?version=*", lambda route: route.fulfill(
                status=404, json={"code": "not_found", "message": "fixture"}), times=1)
            trigger.click()
            expect(dialog.locator(".error")).to_be_visible()
            focus_return(trigger)
        trigger.click()
        expect(dialog).to_contain_text("브랜치 " + branch)
        if branch == "candidate":
            focus_return(trigger)
            page.keyboard.press("Enter")
            expect(dialog).to_contain_text("브랜치 " + branch)
        dialog.get_by_label("파일 선택", exact=True).set_input_files(file("shared.txt", data))
        button("새 버전 게시", dialog).click()
        expect(row("브랜치 " + branch)).to_contain_text("v" + str(version))

    page.goto(url + "#/" + repo)
    secondary(page, "브랜치·라벨")
    expect(row("브랜치 main")).to_contain_text("기본")
    create("candidate", "branch", "브랜치 candidate")
    dismiss_checked(button("삭제", row("브랜치 candidate")))
    create("latest", "label", "이동 라벨 latest")
    create("origin", "fixed", "고정 라벨 origin")
    expect(row("고정 라벨 origin").get_by_role("button")).to_have_count(0)
    publish("candidate", b"incoming", 2)
    expect(main).to_contain_text("현재 v1")
    open_checked(button("이동", row("이동 라벨 latest")))
    dialog.get_by_label("이동할 버전").fill("2")
    button("이동", dialog).click()
    expect(row("이동 라벨 latest")).to_contain_text("v2")
    main.get_by_label("가져올 브랜치·라벨").select_option("latest")
    expect(main.get_by_label("가져올 버전")).to_have_value("2")
    button("버전 비교").click()
    expect(main).to_contain_text("v1 → v2 · 변경 1개")
    secondary(page, "브랜치·라벨")
    publish("main", b"current", 3)
    main.get_by_label("가져올 브랜치·라벨").select_option("candidate")
    button("병합 미리보기").click()
    expect(main).to_contain_text("미해결 충돌 1건")
    expect(button("병합 검토")).to_be_disabled()
    main.get_by_label("충돌 해결 shared.txt").select_option("incoming")
    expect(main).to_contain_text("원본 변경 1건")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    button("병합 검토").click()
    expect(dialog).to_contain_text("candidate · v2")
    expect(dialog).to_contain_text("main · v3")
    button("병합 게시", dialog).click()
    expect(row("브랜치 main")).to_contain_text("v4")
    for version, body in enumerate([b"base", b"incoming", b"current", b"incoming"], start=1):
        actual = page.request.get(api + f"/repos/{repo}/download?path=shared.txt&version={version}")
        assert actual.ok and actual.body() == body
    open_checked(button("기본으로 설정", row("브랜치 candidate")))
    button("변경", dialog).click()
    expect(main).to_contain_text("현재 v2")
    expect(button("삭제", row("브랜치 candidate"))).to_have_count(0)
    open_checked(button("삭제", row("이동 라벨 latest")))
    button("삭제", dialog).click()
    expect(main).to_contain_text("라벨 1개")
    expect(row("이동 라벨 latest")).to_have_count(0)
    main.get_by_label("반영 방식").select_option("hotfix")
    main.get_by_label("핫픽스 기준 버전").fill("1")
    main.get_by_label("새 고정 라벨").fill("patched")
    main.get_by_label("가져올 버전").fill("2")
    main.get_by_label("선택 경로").fill("shared.txt")
    button("핫픽스 미리보기").click()
    open_checked(button("핫픽스 검토"), ready=button("핫픽스 게시", dialog))
    button("핫픽스 게시", dialog).click()
    expect(row("고정 라벨 patched")).to_contain_text("v5")
    expect(main).to_contain_text("현재 v2")
    print("Console refs OK: branch publish, labels, diff, conflict resolution and default change")


def group_workflow(page, url):
    """Resolve an actual conflict and preserve both versions of its provenance."""
    main = page.locator("main")
    dialog = page.get_by_role("dialog")

    def button(label, scope=main):
        return scope.get_by_role("button", name=label, exact=True)

    def link(label, scope=main):
        return scope.get_by_role("link", name=label, exact=True)

    api = url + "/api/v1"
    for repo in ("stable", "canary"):
        assert page.request.post(api + "/repos", data={"name": repo}).ok
        publish_entries(page, api, repo, 0, {"client.bin": repo.encode(), "shared.txt": b"shared"})

    destination(page, "저장소 그룹")
    link("그룹 만들기").click()
    main.get_by_label("그룹 이름").fill("combined")
    expect(main.get_by_label("배포 형식").locator("option")).to_have_count(23)
    main.get_by_label("stable", exact=True).check()
    main.get_by_label("canary", exact=True).check()
    button("합성 미리보기").click()
    expect(main).to_contain_text("충돌 1건")
    expect(main).not_to_contain_text("undefined")
    expect(main).not_to_contain_text("false")
    expect(main).to_contain_text("동일 내용 합침")
    expect(main.locator("details[open]")).to_contain_text("stable · v1")
    expect(main.locator("details[open]")).to_contain_text("canary · v1")
    expect(button("그룹 공개 검토")).to_have_count(0)
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    for version, source in enumerate(("stable", "canary"), start=1):
        if version > 1:
            link("새 버전 게시").click()
            main.get_by_label("쓰기 대상", exact=True).select_option(source)
            button("합성 미리보기").click()
        main.get_by_label("우선 출처 client.bin").select_option(source)
        expect(main).to_contain_text("우선 출처 · " + source)
        open_checked(button("그룹 공개 검토"))
        dialog.get_by_role("checkbox").check()
        button("그룹 게시", dialog).click()
        expect(main).to_contain_text("그룹 v" + str(version))
        if version == 1:
            expect(main).to_contain_text("그룹에는 직접 업로드할 수 없습니다")
            expect(main).not_to_contain_text("pkgpod group upload")
        else:
            expect(main).to_contain_text("쓰기 대상 canary · 서버 관리자가 그룹 업로드로 전달 가능")
            expect(main).to_contain_text("pkgpod group upload combined --expected-version 2")
        expect(button("파일 게시")).to_have_count(0)
        link("설치 안내").click()
        public = link("client.bin").get_attribute("href")
        assert public == url + "/combined/client.bin"
        assert page.request.get(public).body() == source.encode()
        link("구성 이력").click()
    link("이전 버전").click()
    expect(main).to_contain_text("그룹 v1")
    expect(main).not_to_contain_text("pkgpod group upload")
    expect(main).to_contain_text("우선 출처 · stable")
    assert page.request.get(public).body() == b"canary"
    link("현재 버전").click()
    expect(main).to_contain_text("그룹 v2")
    expect(main).to_contain_text("우선 출처 · canary")
    destination(page, "팀")
    main.get_by_text("저장소별 게시 방식", exact=False).click()
    expect(main).to_contain_text("쓰기 대상 canary · 서버 관리자가 그룹 업로드로 전달 가능")
    print("Console group OK: conflict, origin selection, shared digest, public files, history")


@contextmanager
def files_origin():
    """Serve a small, mutable Files manifest from a loopback-only fixture."""
    class QuietHandler(SimpleHTTPRequestHandler):
        def log_message(self, *args):
            pass

    with tempfile.TemporaryDirectory(prefix="pkgpod-origin-") as path:
        root = Path(path)

        def publish(body):
            entry = {"path": "sdk.bin", "size": len(body), "sha256": hashlib.sha256(body).hexdigest()}
            (root / "sdk.bin").write_bytes(body)
            (root / "manifest.json").write_text(json.dumps({"files": [entry]}))

        handler = partial(QuietHandler, directory=path)
        with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
            server_thread = threading.Thread(target=server.serve_forever, daemon=True)
            server_thread.start()
            try:
                yield f"http://127.0.0.1:{server.server_port}/", publish, root
            finally:
                server.shutdown()
                server_thread.join()


def source_workflow(page, url, upstream, publish, root):
    """Mirror two versions, fork the first, then verify a proxy distribution."""
    main = page.locator("main")
    dialog = page.get_by_role("dialog")

    def button(label, scope=main):
        return scope.get_by_role("button", name=label, exact=True)

    def link(label, scope=main):
        return scope.get_by_role("link", name=label, exact=True)

    def review_suites(picker):
        picker.select_option("deb")
        expect(main.get_by_label("파일 가져오기")).to_be_disabled()
        main.get_by_label("공개키 ID", exact=True).fill("mirror-key")
        # Review only. A real OpenPGP source is exercised in tests/apt_large.py.
        main.get_by_label("업스트림 공개키 (ASCII Armor)").fill(
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\nfixture\n-----END PGP PUBLIC KEY BLOCK-----")
        main.get_by_text("여러 배포판 추가", exact=True).click()
        bulk = main.get_by_label("추가 배포판 목록")
        bulk.fill("noble, noble")
        button("목록 추가").click()
        expect(main).to_contain_text("배포판 이름과 중복")
        bulk.fill("jammy, noble\n" + " ".join(f"extra-{i}" for i in range(16)))
        button("목록 추가").click()
        expect(main.get_by_label("추가 배포판 18", exact=True)).to_have_value("extra-15")
        main.get_by_label("추가 배포판 2 개별 설정", exact=True).check()
        arch = main.get_by_role("textbox", name="추가 배포판 2 아키텍처", exact=True)
        expect(arch).to_have_value("amd64")
        main.get_by_role("textbox", name="추가 배포판 2 구성 요소", exact=True).fill("main, universe")
        arch.fill("arm64, arm64")
        review = button("공개 범위 검토")
        review.click()
        expect(main).to_contain_text("noble의 개별 설정")
        arch.fill("arm64")
        button("추가 배포판 1 삭제").click()
        expect(main.get_by_label("추가 배포판 1", exact=True)).to_have_value("noble")
        review.click()
        expect(dialog).to_contain_text("noble · 구성 요소 main, universe · 아키텍처 arm64")
        focus_return(review)
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")

    def create(name, mode, fmt="files", files_mode="manifest"):
        destination(page, "미러와 프록시")
        link("업스트림 연결").click()
        main.get_by_label("새 저장소 이름").fill(name)
        main.get_by_label("업스트림 주소", exact=True).fill(upstream)
        main.get_by_label("동기화 방식").select_option(mode)
        picker = main.get_by_label("배포 형식")
        expect(picker.locator('option[value=arch]')).to_have_count(1)
        if name == "mirror-sdk":
            review_suites(picker)
        if mode == "proxy":
            for kind, route in [("composer", "packages.json"), ("galaxy", "api/v3/collections/")]:
                picker.select_option(kind)
                expect(main).to_contain_text(route)
                expect(main.get_by_label("동기화 방식")).to_have_value("proxy")
                expect(main.get_by_label("동기화 방식").locator('option[value=mirror]')).to_have_js_property('disabled', True)
                expect(main.get_by_label("공개키 ID")).not_to_be_visible()
            picker.select_option("swift")
            expect(main).to_contain_text("Swift 레지스트리 v1")
            expect(main.get_by_label("동기화 방식").locator('option[value=mirror]')).to_have_js_property('disabled', True)
            expect(picker.locator('option[value=apk]')).to_have_js_property('disabled', False)
            expect(picker.locator('option[value=arch]')).to_have_js_property('disabled', False)
        else:
            picker.select_option("arch")
            expect(main.get_by_label("pacman 데이터베이스 이름")).to_have_value("pkgpod")
            expect(main).to_contain_text("두 색인의 서명")
            expect(main.get_by_label("동기화 방식").locator('option[value=proxy]')).to_have_js_property('disabled', False)
        picker.select_option("oci")
        expect(main.get_by_label("OCI 이미지", exact=True)).to_be_visible()
        picker.select_option("helm")
        selectors = main.get_by_label("동기화할 패키지")
        expect(selectors).to_be_visible()
        selectors.fill("sample@1.2.3")
        expect(main.get_by_label("동기화 방식").locator('option[value=proxy]')).to_have_js_property('disabled', False)
        picker.select_option("cran")
        expect(selectors).to_be_visible()
        expect(main.get_by_label("동기화 방식")).to_have_value(mode)
        expect(main.get_by_label("동기화 방식").locator('option[value=proxy]')).to_have_js_property('disabled', False)
        expect(main).to_contain_text("처음 요청할 때 소스를 받습니다")
        picker.select_option("rpm")
        expect(selectors).to_be_disabled()
        expect(main.get_by_label("OCI 이미지", exact=True)).to_be_disabled()
        expect(main.get_by_label("공개키 ID")).to_be_visible()
        picker.select_option(fmt)
        expect(main.get_by_label("공개키 ID")).not_to_be_visible()
        if fmt == "files":
            files = main.get_by_label("파일 가져오기")
            expect(files).to_have_value("manifest")
            invalid = "directory" if mode == "proxy" else "on-demand"
            expect(files.locator(f'option[value="{invalid}"]')).to_have_count(0)
            files.select_option(files_mode)
        if fmt == "cran":
            selectors.fill("podsample@1.10")
        if fmt == "apk":
            expect(main.get_by_label("동기화 방식").locator('option[value=proxy]')).to_have_js_property('disabled', False)
            arches = main.get_by_label("APK 아키텍처")
            expect(arches).to_have_value("x86_64")
            arches.fill("x86_64, x86_64")
            button("공개 범위 검토").click()
            expect(main).to_contain_text("중복 없이")
            arches.fill("x86_64, aarch64")
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        open_checked(button("공개 범위 검토"))
        if files_mode == "directory":
            expect(dialog).to_contain_text("HTTP 디렉터리 목록")
        if files_mode == "on-demand":
            expect(dialog).to_contain_text("HTTP 요청 경로")
            expect(dialog).to_contain_text("공개해도 되는 원본 범위")
        if fmt == "cran":
            expect(dialog).to_contain_text("MD5sum")
            expect(dialog).to_contain_text("포크하기 전에")
        if fmt == "apk":
            expect(dialog).to_contain_text("서명 없는 APK v2")
            expect(dialog).to_contain_text("x86_64, aarch64")
        agree = dialog.get_by_role("checkbox")
        expect(agree).not_to_be_checked()
        agree.check()
        button("동기화 후 공개", dialog).click()
        expect(main).to_contain_text("공개 v1")
        expect(main).to_contain_text("동기화 완료")
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")

    publish(b"first")
    create("mirror-sdk", "mirror")
    publish(b"second")
    button("지금 동기화").click()
    expect(main).to_contain_text("공개 v2")
    link("파일").click()
    expect(button("sdk.bin")).to_be_visible()
    expect(button("파일 게시")).to_have_count(0)
    secondary(page, "권한")
    expect(button("롤백 정책")).to_have_count(0)
    button("역할 부여").click()
    expect(dialog.get_by_label("역할").locator("option")).to_have_count(1)
    button("취소", dialog).click()
    link("버전 이력").click()
    link("v1").click()
    expect(main).to_contain_text("고정 v1")
    open_checked(button("포크"))
    expect(dialog.get_by_label("원본 버전")).to_have_value("1")
    dialog.get_by_label("새 저장소 이름").fill("fork-sdk")
    button("포크 만들기", dialog).click()
    expect(main).to_contain_text("fork-sdk")
    expect(button("파일 게시")).to_be_visible()
    fork = link("sdk.bin v1 다운로드").get_attribute("href")
    assert page.request.get(url + fork).body() == b"first"
    assert page.request.get(url + "/mirror-sdk/sdk.bin").body() == b"second"

    publish(b"third")
    create("proxy-sdk", "proxy")
    main.locator(".tabs").get_by_role("link", name="설치 안내").click()
    expect(main).to_contain_text("자동으로 바뀝니다")
    public = link("sdk.bin").get_attribute("href")
    assert public == url + "/proxy-sdk/sdk.bin"
    assert page.request.get(public).body() == b"third"
    # This nested image is deliberately absent from the sdk.bin manifest.
    relative = "cloud/stable/latest/arm64.img"
    image = root / relative
    image.parent.mkdir(parents=True)
    image.write_bytes(b"disk-image")
    for n in range(101):
        (root / f"part-{n:03}.txt").write_bytes(b"part")
    create("cloud-directory", "mirror", files_mode="directory")
    expect(main).to_contain_text("HTTP 디렉터리 목록")
    assert page.request.get(url + "/cloud-directory/" + relative).body() == b"disk-image"
    main.locator(".tabs").get_by_role("link", name="설치 안내").click()
    expect(link(relative)).to_have_count(0)
    with page.expect_response(lambda r: "/cloud-directory/files?" in r.url and "limit=101" in r.url) as initial:
        button("공개 파일 목록 열기").click()
    first = initial.value.json()
    assert len(first["files"]) == 101
    expect(link(relative)).to_be_visible()
    expect(link("part-100.txt")).to_have_count(0)
    with page.expect_response(lambda r: "/cloud-directory/files?" in r.url and "after=" in r.url) as tail:
        button("다음 파일").click()
    assert tail.value.json()["version"] == first["version"]
    expect(link("part-100.txt")).to_be_visible()
    expect(link(relative)).to_have_count(0)
    main.get_by_label("공개 파일 경로 검색").fill("arm64")
    expect(link(relative)).to_be_visible()
    expect(button("다음 파일")).not_to_be_visible()
    # Both tabs can use these pinned pages. Check the actual rows without
    # requiring a second network response for the same snapshot.
    link("파일").click()
    expect(main.locator("tbody tr")).to_have_count(100)
    button("다음 파일").click()
    expect(button("part-100.txt")).to_be_visible()
    button("이전 파일").click()
    expect(button(relative)).to_be_visible()
    button("다음 파일").click()
    expect(button("part-100.txt")).to_be_visible()
    main.get_by_label("경로 또는 해시 검색").fill("arm64")
    expect(button(relative)).to_be_visible()
    expect(main.locator("tbody tr")).to_have_count(1)
    create("cloud-proxy", "proxy", files_mode="on-demand")
    expect(main).to_contain_text("HTTP 요청 경로")
    main.locator(".tabs").get_by_role("link", name="설치 안내").click()
    expect(main).to_contain_text("원본의 상대 경로")
    response = page.request.get(url + "/cloud-proxy/" + relative, headers={"Range": "bytes=1-4"})
    assert response.status == 206 and response.body() == b"isk-"
    link("동기화").click()
    button("지금 동기화").click()
    expect(main).to_contain_text("공개 v2")
    main.locator(".tabs").get_by_role("link", name="설치 안내").click()
    expect(link(relative)).to_be_visible()

    # Seed the loopback origin with an actual pkgpod APK index and package.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
    try:
        from registry_apk import apk
        from registry_arch import package as pacman_package
        from registry_cran import package as r_package
    finally:
        sys.path.pop(0)
    feed = root / "src" / "contrib"
    feed.mkdir(parents=True)
    package = r_package("1.10")
    (feed / "PACKAGES").write_text(
        f"Package: podsample\nVersion: 1.10\nMD5sum: {hashlib.md5(package).hexdigest()}\n")
    create("proxy-r", "proxy", "cran")
    expect(main).to_contain_text("파일 0개")
    expect(main).to_contain_text("MD5sum")
    (feed / "podsample_1.10.tar.gz").write_bytes(package)
    assert page.request.get(f"{url}/proxy-r/src/contrib/podsample_1.10.tar.gz").body() == package
    button("지금 동기화").click()
    expect(main).to_contain_text("공개 v2")
    expect(main).to_contain_text("파일 1개")
    payload, _ = apk("probe", "noarch", b"tiny")
    page.locator("header .home").click()
    button("저장소 만들기").click()
    dialog.get_by_label("저장소 이름").fill("origin-apk")
    button("만들기", dialog).click()
    button("파일 게시").click()
    dialog.get_by_label("파일 선택", exact=True).set_input_files(file("probe.apk", payload))
    button("새 버전 게시", dialog).click()
    expect(main).to_contain_text("현재 v1")
    link("공개 배포").click()
    main.get_by_label("배포 형식").select_option("apk")
    button("공개 범위 검토").click()
    dialog.get_by_role("checkbox").check()
    button("공개 배포 실행", dialog).click()
    expect(main).to_contain_text("Alpine APK · v1")
    arches = ("x86_64", "aarch64")
    for arch in arches:
        (root / arch).mkdir()
        for filename in ("APKINDEX.tar.gz", "probe-1.0-r0.apk"):
            response = page.request.get(f"{url}/origin-apk/{arch}/{filename}")
            assert response.ok
            (root / arch / filename).write_bytes(response.body())
    create("mirror-apk", "mirror", "apk")
    expect(main).to_contain_text("서명 없는 APK v2")
    link("설치 안내").click()
    expect(main).to_contain_text("서명 없는 APK v2")
    for arch in arches:
        assert page.request.get(f"{url}/mirror-apk/{arch}/probe-1.0-r0.apk").body() == payload
    pacman_file = "pkgpod-probe-1.2.3-1-any.pkg.tar.gz"
    blob = pacman_package()
    page.locator("header .home").click()
    button("저장소 만들기").click()
    dialog.get_by_label("저장소 이름").fill("origin-arch")
    button("만들기", dialog).click()
    button("파일 게시").click()
    dialog.get_by_label("파일 선택", exact=True).set_input_files(file(pacman_file, blob))
    button("새 버전 게시", dialog).click()
    expect(main).to_contain_text("현재 v1")
    link("공개 배포").click()
    main.get_by_label("배포 형식").select_option("arch")
    button("공개 범위 검토").click()
    dialog.get_by_role("checkbox").check()
    button("공개 배포 실행", dialog).click()
    expect(main).to_contain_text("Arch Linux · v1")
    for filename in ("pkgpod.db", "pkgpod.files", pacman_file):
        response = page.request.get(f"{url}/origin-arch/{filename}")
        assert response.ok
        (root / filename).write_bytes(response.body())
    create("mirror-arch", "mirror", "arch")
    expect(main).to_contain_text("두 색인의 서명")
    assert page.request.get(f"{url}/mirror-arch/{pacman_file}").body() == blob
    link("설치 안내").click()
    expect(main).to_contain_text("서명 없는 Arch 색인")
    expect(main).to_contain_text("[pkgpod]")
    pom = "test/pod/sample/1/sample-1.pom"
    (root / pom).parent.mkdir(parents=True)
    (root / pom).write_bytes(b"<project/>")
    create("maven-proxy", "proxy", "maven")
    destination(page, "저장소 그룹")
    link("그룹 만들기").click()
    main.get_by_label("그룹 이름").fill("maven-live")
    main.get_by_label("배포 형식").select_option("maven")
    expect(main.get_by_label("실시간 Maven 프록시", exact=True)).to_have_js_property("required", False)
    main.get_by_label("실시간 Maven 프록시", exact=True).select_option("maven-proxy")
    button("합성 미리보기").click()
    button("그룹 공개 검토").click()
    expect(dialog).to_contain_text("실시간 Maven 프록시 · maven-proxy")
    dialog.get_by_role("checkbox").check()
    button("그룹 게시", dialog).click()
    expect(main).to_contain_text("실시간 Maven 프록시 · maven-proxy")
    link("설치 안내").click()
    expect(main).to_contain_text("포크에 포함되지")
    assert page.request.get(f"{url}/maven-live/{pom}").body() == b"<project/>"
    print("Console live Maven group OK")
    print("Console sources OK: APT selections, directory, on-demand, manifest, sync, fork, APK and Arch")


def npm_archive(name, version):
    metadata = json.dumps({"name": name, "version": version}).encode()
    buffer = io.BytesIO()
    with tarfile.open(mode="w:gz", fileobj=buffer) as tar:
        info = tarfile.TarInfo("package/package.json")
        info.size = len(metadata)
        tar.addfile(info, io.BytesIO(metadata))
    return buffer.getvalue()


def registry_workflow(page, url):
    """Exercise all format selectors and publish an npm packument from a real archive."""
    main = page.locator("main")
    dialog = page.get_by_role("dialog")

    def button(label, scope=main):
        return scope.get_by_role("button", name=label, exact=True)

    initial = npm_archive("example-library", "1.2.0")
    page.locator("header .home").click()
    button("저장소 만들기").click()
    dialog.get_by_label("저장소 이름").fill("registry-web")
    button("만들기", dialog).click()
    button("파일 게시").click()
    dialog.get_by_label("파일 선택", exact=True).set_input_files(file("upload.tgz", initial))
    button("새 버전 게시", dialog).click()
    expect(main).to_contain_text("현재 v1")
    main.get_by_role("link", name="공개 배포", exact=True).click()
    picker = main.get_by_label("배포 형식")
    expect(picker.locator("option")).to_have_count(22)
    key = main.get_by_label("서명 키", exact=True)
    for fmt in ("deb", "rpm", "terraform"):
        picker.select_option(fmt)
        expect(key).to_be_visible()
        assert key.evaluate("input => input.required") == (fmt != "terraform")
    expect(main).to_contain_text("modules/NS/NAME/SYSTEM/VERSION.tar.gz")
    expect(main.get_by_label("호스트 공용")).not_to_be_visible()
    for fmt in ("files", "apk", "arch", "ipk", "pypi", "cargo", "maven", "go", "gems",
                "nuget", "composer", "pub", "cran", "conda", "helm", "galaxy", "conan",
                "swift", "npm"):
        picker.select_option(fmt)
        expect(key).not_to_be_visible()
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), fmt
    expect(main).to_contain_text("package/package.json")
    button("공개 범위 검토").click()
    expect(dialog).to_contain_text("npm")
    agree = dialog.get_by_role("checkbox")
    expect(agree).not_to_be_checked()
    agree.check()
    button("공개 배포 실행", dialog).click()
    expect(main).to_contain_text("npm · v1")
    expect(main).not_to_contain_text("공개키 주소를 켜지 않았습니다")
    expect(picker).to_have_value("npm")
    base = url + "/registry-web/"
    expect(main.locator("pre.instructions")).to_contain_text("npm install --registry")
    expect(main.locator("pre.instructions")).to_contain_text(base)
    anonymous = page.context.browser.new_context(locale="ko-KR")
    try:
        document = anonymous.request.get(base + "example-library").json()
        assert document["dist-tags"]["latest"] == "1.2.0"
        archive = document["versions"]["1.2.0"]["dist"]["tarball"]
        assert archive == base + "example-library/-/example-library-1.2.0.tgz"
        assert anonymous.request.get(archive).body() == initial
    finally:
        anonymous.close()
    print("Console registries OK: 22 hosted formats, key controls, npm publication and download")
    registry_group_workflow(page, url, initial)


def registry_group_workflow(page, url, initial):
    """Pin an old version, choose a conflicting input path and read the generated npm index."""
    main = page.locator("main")
    dialog = page.get_by_role("dialog")

    def button(label, scope=main):
        return scope.get_by_role("button", name=label, exact=True)

    api = url + "/api/v1"
    addon = npm_archive("example-addon", "1.0.0")
    # Same path but different package versions. Selecting the path chooses one archive.
    publish_entries(page, api, "registry-web", 1, {"upload.tgz": npm_archive("example-library", "1.3.0")})
    assert page.request.post(api + "/repos", data={"name": "registry-alt"}).ok
    publish_entries(page, api, "registry-alt", 0, {
        "upload.tgz": npm_archive("example-library", "1.4.0"), "addon.tgz": addon,
    })

    destination(page, "저장소 그룹")
    main.get_by_role("link", name="그룹 만들기").click()
    main.get_by_label("그룹 이름").fill("npm-suite")
    main.get_by_label("registry-web", exact=True).check()
    main.get_by_label("registry-web 멤버 버전").fill("1")
    main.get_by_label("registry-alt", exact=True).check()
    picker = main.get_by_label("배포 형식")
    expect(picker.locator("option")).to_have_count(23)
    picker.select_option("terraform")
    key = main.get_by_label("서명 키", exact=True)
    expect(key).to_be_visible()
    assert not key.evaluate("input => input.required")
    picker.select_option("npm")
    expect(key).not_to_be_visible()
    expect(main).to_contain_text("입력 경로 기준 합성")
    button("합성 미리보기").click()
    expect(main).to_contain_text("충돌 1건")
    expect(button("그룹 공개 검토")).to_have_count(0)
    expect(main.locator("details[open]")).to_contain_text("registry-web · v1")
    main.get_by_label("우선 출처 upload.tgz").select_option("registry-web")
    expect(main).to_contain_text("충돌 없음 · 2개 항목")
    button("그룹 공개 검토").click()
    expect(dialog).to_contain_text("upload.tgz → registry-web")
    dialog.get_by_role("checkbox").check()
    button("그룹 게시", dialog).click()
    expect(main).to_contain_text("npm · 그룹 v1")
    expect(main).to_contain_text("입력 경로 기준 합성")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    main.get_by_role("link", name="설치 안내").click()
    base = url + "/npm-suite/"
    expect(main.locator("pre.instructions")).to_contain_text(base)
    anonymous = page.context.browser.new_context(locale="ko-KR")
    try:
        for name, version, archive in (("example-library", "1.2.0", initial), ("example-addon", "1.0.0", addon)):
            document = anonymous.request.get(base + name).json()
            assert list(document["versions"]) == [version]
            address = document["versions"][version]["dist"]["tarball"]
            assert address.startswith(base)
            assert anonymous.request.get(address).body() == archive
    finally:
        anonymous.close()
    print("Console npm group OK: pinned version, path selection, merged index and package bytes")


def transfer_workflow(page, url):
    """Tiny files, directory paths, duplicate names, paused batches and retry messages."""
    page.set_viewport_size({"width": 1024, "height": 768})
    page.goto(url)
    api = url + "/api/v1"
    main = page.locator("main")
    dialog = page.get_by_role("dialog")

    def button(label, scope=main):
        return scope.get_by_role("button", name=label, exact=True)

    dismiss_checked(button("관리 메뉴", page))
    shortcut = button("단축키", page)
    shortcut.click()
    focus_return(shortcut, sweep=True)
    page.set_viewport_size({"width": 360, "height": 640})
    assert page.request.post(api + "/repos", data={"name": "batch-demo"}).ok
    create = button("저장소 만들기")
    create.click()
    name = dialog.get_by_label("저장소 이름")
    name.fill("batch-demo")
    button("만들기", dialog).click()
    expect(name).to_be_focused()
    expect(name).to_have_value("batch-demo")
    expect(name).to_have_attribute("aria-invalid", "true")
    expect(dialog.get_by_role("alert")).to_contain_text("예시 batch-demo-v2")
    assert dialog.get_by_role("alert").get_attribute("id") in name.get_attribute("aria-describedby")
    focus_return(create, sweep=True)

    page.goto(url + "#/batch-demo")
    publish = button("파일 게시")
    publish.click()
    expect(dialog).to_contain_text("파일당 최대 10 GiB")
    dialog.locator("summary").click()
    for value in ("게시 요청 전체는 2 MiB", "128 MiB", "Cargo", "npm", "4 GiB", "4 MiB", "프록시"):
        expect(dialog).to_contain_text(value)
    focus_return(publish, sweep=True)

    publish.click()
    with tempfile.TemporaryDirectory(prefix="pkgpod-batch-") as temp:
        folder = Path(temp)
        (folder / "nested").mkdir()
        (folder / "nested/a.txt").write_bytes(b"abc")
        with page.expect_file_chooser() as chooser:
            button("폴더 선택", dialog).click()
        assert chooser.value.element.evaluate(
            "input => input.webkitdirectory && input.closest('dialog[open]') !== null"
        )
        chooser.value.set_files(folder)
        first = dialog.get_by_label("a.txt 대상 경로")
        expect(first).to_have_value("nested/a.txt")
        expect(first).to_be_in_viewport()
        dialog.get_by_label("파일 선택", exact=True).set_input_files(file("b.txt", b"de"))
        second = dialog.get_by_label("b.txt 대상 경로")
        second.fill("nested/a.txt")
        button("새 버전 게시", dialog).click()
        expect(second).to_be_focused()
        expect(second).to_have_attribute("aria-invalid", "true")
        expect(dialog.get_by_role("alert")).to_contain_text("중복")
        second.fill("b.txt")
        expect(dialog).to_contain_text("선택 2개 · 5 B")
        requests = []

        def intercept(route):
            requests.append(route.request.method)
            if len(requests) == 1:
                button("일시 정지", dialog).press("Enter")
            elif len(requests) == 2:
                return route.fulfill(status=408, json={"code": "upload_timeout"})
            elif len(requests) == 3:
                return route.fulfill(status=413, body="proxy limit")
            elif len(requests) == 4:
                return route.abort("connectionreset")
            route.continue_()

        pattern = api + "/blobs?repo=batch-demo"
        page.route(pattern, intercept)
        try:
            button("새 버전 게시", dialog).click()
            expect(dialog).to_contain_text("일시 정지했습니다")
            bar = dialog.get_by_role("progressbar")
            assert bar.evaluate("p => [p.value, p.max]") == [3, 5]
            button("전송 계속", dialog).click()
            retry = button("전송 재시도", dialog)
            for message in ("대기 시간이 초과", "외부 프록시", "연결을 확인"):
                expect(dialog.get_by_role("alert")).to_contain_text(message)
                assert page.request.get(api + "/repos/batch-demo/files").json()["files"] == []
                retry.click()
            expect(main).to_contain_text("현재 v1")
            expect(main).to_contain_text("nested/a.txt")
            assert requests == ["PUT"] * 5, requests
            files = page.request.get(api + "/repos/batch-demo/files").json()["files"]
            assert {item["path"]: item["sha256"] for item in files} == {
                "nested/a.txt": hashlib.sha256(b"abc").hexdigest(), "b.txt": hashlib.sha256(b"de").hexdigest()
            }
        finally:
            page.unroute(pattern, intercept)
        page.evaluate("localStorage.setItem('pkgpod.language', 'en')")
        page.reload()
        compare = button("Compare folder")
        compare.click()
        with page.expect_file_chooser() as chooser:
            button("Choose local folder", dialog).click()
        chooser.value.set_files(folder)
        expect(dialog.get_by_role("status")).to_have_text("Matched 1 · Differences 1")
        expect(dialog).to_contain_text("Remote only")
        (folder / "nested/a.txt").write_bytes(b"xyz")
        (folder / "local.txt").write_bytes(b"extra")
        with page.expect_file_chooser() as chooser:
            button("Choose local folder", dialog).click()
        chooser.value.set_files(folder)
        expect(dialog.get_by_role("status")).to_have_text("Matched 0 · Differences 3")
        expect(dialog).to_contain_text("Changed")
        expect(dialog).to_contain_text("Local only")
        dialog.get_by_label("Repository folder").fill("nested/")
        with page.expect_file_chooser() as chooser:
            button("Choose local folder", dialog).click()
        chooser.value.set_files(folder / "nested")
        expect(dialog.get_by_role("status")).to_have_text("Matched 0 · Differences 1")
        focus_return(compare, sweep=True)
        page.evaluate("localStorage.removeItem('pkgpod.language')")
        assert page.request.get(api + "/repos/batch-demo/files").json()["version"] == 1
    print("Console batch OK: focus, paths, limits, pause, timeout, proxy and connection retry")


def downloads_workflow(page, url):
    """Browse pinned members and download an earlier selection after an update."""
    page.set_viewport_size({"width": 360, "height": 640})
    main = page.locator("main")
    dialog = page.get_by_role("dialog")
    api = url + "/api/v1"
    repo = "download-example"
    assert page.request.post(api + "/repos", data={"name": repo}).ok

    def button(label, scope=main):
        return scope.get_by_role("button", name=label, exact=True)

    def package(text):
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("docs/readme.md", text)
            archive.writestr("data/other.txt", "unchanged")
        return data.getvalue()

    earlier = package("first")
    publish_entries(page, api, repo, 0, {"demo.whl": earlier, "MANIFEST.json": b"original"})
    publish_entries(page, api, repo, 1, {
        "demo.whl": package("second"), "MANIFEST.json": b"replaced",
        "pixel.png": base64.b64decode(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="),
        "sample.txt": "<b>자료</b>\nsecond".encode(), "raw.bin": b"\x00\x01",
    })
    page.goto(url + "#/" + repo)
    button("demo.whl").click()
    button("파일 미리보기", dialog).click()
    search = dialog.get_by_label("패키지 내부 경로 검색")
    search.fill("readme")
    expect(dialog).to_contain_text("내부 경로 1개")
    focus_edges(page)
    button("목록 비교", dialog).click()
    expect(dialog).to_contain_text("v1 → v2")
    expect(dialog).to_contain_text("변경")
    button("docs/readme.md", dialog).click()
    expect(dialog.locator("pre")).to_contain_text("second")
    button("목록으로", dialog).click()
    expect(search).to_have_value("readme")
    focus_return(button("demo.whl"))

    previews = []
    page.on("request", lambda req: previews.append(req.url) if req.url.endswith("/file-preview") else None)
    open_checked(button("포함 경로 찾기 · 1개"))
    dialog.get_by_label("포함 경로 검색").fill("docs/readme.md")
    button("demo.whl", dialog).click()
    expect(search).to_have_value("docs/readme.md")
    expect(button("docs/readme.md", dialog)).to_be_visible()
    assert not previews
    focus_return(button("포함 경로 찾기 · 1개"))

    button("pixel.png").click()
    button("파일 미리보기", dialog).click()
    image = dialog.get_by_role("img", name="PNG 미리보기")
    expect(image).to_be_visible()
    assert image.evaluate("async img => { await img.decode(); return img.naturalWidth; }") == 1
    focus_return(button("pixel.png"))
    button("sample.txt").click()
    button("파일 미리보기", dialog).click()
    expect(dialog.locator("pre")).to_contain_text("<b>자료</b>")
    expect(dialog.locator("pre b")).to_have_count(0)
    focus_return(button("sample.txt"))
    button("raw.bin").click()
    button("파일 미리보기", dialog).click()
    expect(dialog).to_contain_text("미리보기를 지원하지 않습니다")
    focus_return(button("raw.bin"))

    page.goto(url + "#/" + repo + "/files/1")
    button("파일 선택").click()
    expect(button("포함 경로 찾기 · 1개")).to_have_count(0)
    main.get_by_label("검색된 파일 전체 선택").check()
    expect(button("2개 삭제")).to_have_count(0)
    open_checked(button("선택 다운로드"), ready=button("고정 목록 저장", dialog))
    expect(dialog).to_contain_text("v1")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    with page.expect_download() as download:
        button("고정 목록 저장", dialog).click()
    selection = json.loads(download.value.path().read_bytes())
    assert selection["version"] == 1 and selection["size"] == len(earlier) + 8
    for item in selection["items"]:
        response = page.request.get(url + item["url"])
        assert response.ok and hashlib.sha256(response.body()).hexdigest() == item["file"]["sha256"]
    with page.expect_download() as download:
        button("TAR 다운로드", dialog).click()
    raw = download.value.path().read_bytes()
    expect(dialog).to_contain_text(hashlib.sha256(raw).hexdigest())
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        assert json.load(archive.extractfile("MANIFEST.json")) == selection
        assert archive.extractfile("files/MANIFEST.json").read() == b"original"
        assert archive.extractfile("files/demo.whl").read() == earlier
    print("Console downloads OK: member filter, comparison, immutable list and TAR checksums")


def upload_workflow(page, url):
    """Lose two chunk requests, resume after reload and retry within the modal."""
    main = page.locator("main")
    dialog = page.get_by_role("dialog")

    def button(label, scope=main):
        return scope.get_by_role("button", name=label, exact=True)

    page.locator("header .home").click()
    button("저장소 만들기").click()
    dialog.get_by_label("저장소 이름").fill("transfer")
    button("만들기", dialog).click()
    chunk = 8 * 1024 ** 2
    payload = b"pkgpod42" * (chunk // 8) + bytes(56)
    offsets = []
    pattern = re.compile(r"/api/v1/repos/transfer/uploads/[^/]+[?]offset=[0-9]+$")

    def interrupt(route):
        offset = int(urlsplit(route.request.url).query.split("=")[1])
        offsets.append(offset)
        if len(offsets) == 1:
            # Exercise pause while the first actual request is still in flight.
            button("일시 정지", dialog).press("Enter")
        if offset == chunk and len(offsets) in (2, 3):
            route.abort("connectionreset")
        else:
            route.continue_()

    page.route(pattern, interrupt)
    api = url + "/api/v1/repos/transfer"
    try:
        with tempfile.TemporaryDirectory(prefix="pkgpod-upload-") as tmp:
            path = Path(tmp) / "payload.bin"
            path.write_bytes(payload)
            for attempt in range(2):
                if attempt:
                    page.reload()
                button("파일 게시").click()
                dialog.get_by_label("파일 선택", exact=True).set_input_files(path)
                expect(dialog).to_contain_text("같은 파일을 다시 선택")
                button("새 버전 게시", dialog).click()
                if not attempt:
                    expect(dialog).to_contain_text("일시 정지했습니다", timeout=30000)
                    assert dialog.get_by_role("progressbar").evaluate("p => p.value") == chunk
                    button("전송 계속", dialog).click()
                retry = button("전송 재시도", dialog)
                expect(retry).to_be_enabled(timeout=30000)
                expect(dialog).to_contain_text("저장된 위치에서 이어 올립니다")
                assert dialog.get_by_role("progressbar").evaluate("p => p.value") == chunk
                assert page.request.get(api + "/files").json()["files"] == []
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            retry.click()
            expect(main).to_contain_text("현재 v1", timeout=30000)
            assert offsets == [0, chunk, chunk, chunk], offsets
            snapshot = page.request.get(api + "/files").json()
            assert snapshot["files"] == [
                {"path": path.name, "size": len(payload), "sha256": hashlib.sha256(payload).hexdigest()}
            ]
    finally:
        page.unroute(pattern, interrupt)
    print("Console upload OK: SHA-256 boundaries, pause, interruption, reload, resume and retry")


def signed_archive(page, url):
    """Publish through the browser. Use only a temporary apt state and source."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
    try:
        from apt import apt_config, package
    finally:
        sys.path.pop(0)

    main = page.locator("main")
    dialog = page.get_by_role("dialog")
    with tempfile.TemporaryDirectory(prefix="pkgpod-apt-ui-") as path:
        root = Path(path)
        name = "pkgpod-browser"
        arch = subprocess.check_output(["dpkg", "--print-architecture"], text=True).strip()
        archive = package(root, name, arch, "browser")
        filename = f"{name}_1.0-1_{arch}.deb"
        page.locator("header .home").click()
        main.get_by_role("button", name="저장소 만들기").click()
        dialog.get_by_label("저장소 이름").fill("apt-smoke")
        dialog.get_by_role("button", name="만들기").click()
        main.get_by_role("button", name="파일 게시").click()
        dialog.get_by_label("파일 선택", exact=True).set_input_files(file(filename, archive))
        dialog.get_by_label(filename + " 대상 경로").fill("pool/main/testing/" + filename)
        dialog.get_by_role("button", name="새 버전 게시").click()
        expect(main).to_contain_text("현재 v1")
        main.get_by_role("link", name="공개 배포", exact=True).click()
        main.get_by_label("배포 형식").select_option("deb")
        main.get_by_role("button", name="배포판 추가").click()
        main.get_by_label("추가 배포판 1", exact=True).fill("testing")
        main.get_by_label("아키텍처").fill(arch)
        main.get_by_label("서명 키", exact=True).select_option("archive")
        main.get_by_label("호스트 공용").check()
        main.get_by_label("중앙 배포", exact=True).check()
        main.get_by_text("파일명·별칭과 대표 주소 설정", exact=True).click()
        main.get_by_label("공용 별칭").fill("legacy.asc")
        main.get_by_label("대표 주소").select_option("repo")
        main.get_by_role("button", name="공개 범위 검토").click()
        expect(dialog).to_contain_text("/apt-smoke/key.asc")
        expect(dialog).to_contain_text("/legacy.asc")
        dialog.get_by_label("설치할 배포판").select_option("testing")
        expect(dialog).to_contain_text("/apt-smoke/ testing main")
        dialog.get_by_label("APT 설정 형식").select_option("deb822")
        expect(dialog).to_contain_text("Suites: testing")
        expect(dialog).to_contain_text("Signed-By: /etc/apt/keyrings/pkgpod-apt-smoke.asc")
        dialog.get_by_role("checkbox").check()
        dialog.get_by_role("button", name="공개 배포 실행").click()
        instructions = main.locator("pre.instructions")
        expect(instructions).to_contain_text(url + "/apt-smoke/key.asc", timeout=60000)
        expect(instructions).to_contain_text(url + "/apt-smoke")
        expect(instructions).to_contain_text("/apt-smoke/ stable main")
        main.get_by_label("설치할 배포판").select_option("testing")
        expect(instructions).to_contain_text("/apt-smoke/ testing main")
        main.get_by_label("APT 설정 형식").select_option("deb822")
        expect(instructions).to_contain_text("pkgpod-apt-smoke.sources")
        main.get_by_label("설치할 배포판").select_option("stable")
        expect(instructions).to_contain_text("Suites: stable")
        main.get_by_label("설치할 배포판").select_option("testing")
        expect(instructions).to_contain_text("Suites: testing")
        rendered = instructions.inner_text()
        assert "Suites: stable" not in rendered and url + "/apt-smoke/key.asc" in rendered
        stanza = rendered.split("<<'EOF'\n", 1)[1].split("\nEOF", 1)[0]
        assert f"URIs: {url}/apt-smoke/" in stanza and "Types: deb\n" in stanza
        main.get_by_text("APT 서명 이력 · 1건", exact=True).click()
        expect(main).to_contain_text("pkgpod verify-apt-proof")
        with page.expect_download() as saved:
            main.get_by_role("link", name="오프라인 검증 자료 받기").click()
        proof = json.loads(saved.value.path().read_bytes())
        assert "Suite: testing" in proof["inrelease"]
        assert proof["certificate"].startswith("-----BEGIN PGP PUBLIC KEY BLOCK")
        assert proof["inrelease"].startswith("-----BEGIN PGP SIGNED MESSAGE")
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")

        config = apt_config(root)
        keyfile = root / "archive.asc"
        public = page.context.browser.new_context(locale="ko-KR")
        try:
            addresses = ["/_key.asc", "/legacy.asc", "/apt-smoke/key.asc", "/keys/archive/key.asc"]
            replies = [public.request.get(url + item) for item in addresses]
            assert all(reply.ok for reply in replies)
            assert len({reply.body() for reply in replies}) == 1
            keyfile.write_bytes(replies[0].body())
        finally:
            public.close()
        # Exercise the exact rendered deb822 stanza in an isolated APT tree.
        # Only redirect its keyring path. No shell commands or system writes.
        (root / "etc/sources.list.d/pkgpod-apt-smoke.sources").write_text(
            stanza.replace("/etc/apt/keyrings/pkgpod-apt-smoke.asc", str(keyfile)) + "\n"
        )
        env = dict(os.environ, APT_CONFIG=str(config), NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")
        for args in (["update"], ["download", name+"=1.0-1"]):
            subprocess.run(["apt-get", *args], cwd=root, env=env, check=True, timeout=60)
        assert (root / filename).read_bytes() == archive
        main.get_by_role("link", name="배포 파일", exact=True).click()
        expect(main.locator(".published-files")).to_be_visible()
        heading = main.locator("h1").element_handle()
        for folder in ("pool/", "main/", "testing/"):
            main.get_by_role("link", name=folder, exact=True).click()
        expect(main.get_by_role("link", name=filename, exact=True)).to_have_attribute(
            "href", url + "/apt-smoke/pool/main/testing/" + filename)
        assert heading.evaluate("n => n.isConnected")
        main.locator(".tabs").get_by_text("파일", exact=True).click()
        main.get_by_role("button", name="파일 게시", exact=True).click()
        dialog.get_by_label("파일 선택", exact=True).set_input_files(file(filename, archive))
        target = dialog.get_by_label(filename + " 대상 경로")
        expect(target).to_have_value("pool/main/stable/" + filename)
        dialog.get_by_label("게시할 배포판").select_option("testing")
        expect(target).to_have_value("pool/main/testing/" + filename)
        target.fill("pool/main/" + filename)
        dialog.get_by_role("button", name="새 버전 게시").click()
        expect(dialog.locator("#upload-error")).to_contain_text("pool/main/testing/")
        dialog.get_by_role("button", name="취소", exact=True).click()
        print("Console APT OK: signed archive, four key URLs, deb822 apt-get update and download")


def check_catalog():
    """Both language variants must exist before starting browser checks."""
    import ast
    rows = json.loads((VIEWS / "korean.json").read_text(), object_pairs_hook=list)
    keys = {en for en, _ in rows}
    assert len(keys) == len(rows) and all(en.strip() and ko.strip() for en, ko in rows)
    used = {ast.literal_eval(literal) for path in [*VIEWS.glob("*.js"), *(WEB / "src").glob("*.vue")]
            for literal in re.findall(r"""\btr\(\s*('(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")\s*,?\s*\)""", path.read_text())}
    assert used == keys, sorted(used ^ keys)


def published_navigation(page, filename):
    """Keep the explorer mounted and limit folder changes to one authorized read."""
    main = page.locator("main")
    explorer = main.locator(".published-files")

    def entry(label):
        return explorer.get_by_role("link", name=label, exact=True)

    main.get_by_role("link", name="배포 파일", exact=True).click()
    expect(entry("pool/")).to_be_visible()
    nodes = [main.locator(selector).element_handle()
             for selector in ("h1", ".tabs", ".more-tabs", ".published-files table", "thead")]
    main.locator(".more-tabs summary").click()
    calls = []

    def record(request):
        path = urlsplit(request.url).path
        if path.startswith("/api/v1/"):
            calls.append(path)

    page.on("request", record)
    try:
        entry("pool/").press("Enter")
        expect(entry("main/")).to_be_visible()
        expect(explorer.locator("table")).to_be_focused()
        page.keyboard.press("ArrowDown")
        expect(entry("main/")).to_be_focused()
        page.keyboard.press("Enter")
        expect(entry(filename)).to_be_visible()
        assert page.url.endswith("/published/pool%2Fmain")
        page.go_back()
        expect(entry("main/")).to_be_visible()
        page.go_forward()
        expect(entry(filename)).to_be_visible()
        entry("pool").click()
        expect(entry("main/")).to_be_visible()
        assert calls == ["/api/v1/published-directory"] * 5, calls
        assert all(node.evaluate("n => n.isConnected") for node in nodes)
        expect(main.locator(".more-tabs")).to_have_js_property("open", True)

        # Hold the child request open while going back. The old listing must
        # remain usable, and a late response must not overwrite the parent.
        held = []
        pattern = "**/api/v1/published-directory"
        page.route(pattern, lambda route: held.append(route), times=1)
        with page.expect_request(pattern):
            entry("main/").click()
        expect(explorer.locator("table")).to_have_attribute("aria-busy", "true")
        expect(entry("main/")).to_be_visible()
        page.go_back()
        expect(explorer.locator("table")).to_have_attribute("aria-busy", "false")
        held[0].abort()
        expect(entry("main/")).to_be_visible()
        expect(explorer.get_by_role("alert")).to_have_count(0)

        # Fail a folder read without losing the working directory or its links.
        page.route("**/api/v1/published-directory", lambda route: route.fulfill(
            status=503, json={"message": "offline"}), times=1)
        entry("main/").click()
        expect(explorer.get_by_role("alert")).to_contain_text("offline")
        expect(entry("main/")).to_be_visible()
        explorer.get_by_role("button", name="다시 시도").click()
        expect(entry(filename)).to_be_visible()
        expect(explorer.get_by_role("alert")).to_have_count(0)
        assert all(node.evaluate("n => n.isConnected") for node in nodes)
    finally:
        page.remove_listener("request", record)
    page.reload()
    expect(entry(filename)).to_be_visible()


def discovery_workflow(page, url):
    """Walk from a format choice to the working files and the public mapping."""
    page.set_default_timeout(10000)
    page.goto(url)
    main, dialog = page.locator("main"), page.locator("dialog")
    page.locator("#add").click()
    expect(dialog.locator("select").first.locator("option")).to_have_count(23)
    dialog.get_by_role("button", name="APT", exact=True).click()
    dialog.get_by_label("저장소 이름").fill("demo-apt")
    dialog.get_by_role("button", name="만들기", exact=True).click()
    expect(main).to_contain_text("공개 배포 없음")
    expect(main.locator(".tabs").get_by_text("OCI", exact=True)).to_have_count(0)
    main.get_by_role("button", name="파일 게시", exact=True).click()
    filename = "hello_1.2.3_amd64.deb"
    dialog.get_by_label("파일 선택", exact=True).set_input_files(file(filename, b"fixture"))
    expect(dialog.get_by_label(filename + " 대상 경로")).to_have_value("pool/main/" + filename)
    dialog.get_by_role("button", name="새 버전 게시", exact=True).click()
    expect(main).to_contain_text("현재 v1")
    main.get_by_role("button", name="폴더로 필터 pool/main/").click()
    main.get_by_role("button", name="전체 경로").click()
    main.get_by_role("link", name="패키지", exact=True).click()
    expect(main.locator("tbody")).to_contain_text("1.2.3")
    # A table may be visible and still have a wrapper intercept pointer events.
    for width in (1280, 390):
        page.set_viewport_size({"width":width, "height":820})
        column = main.locator(".package-browser th").first
        column.get_by_role("button").click()
        expect(column).to_have_attribute("aria-sort","ascending" if width==1280 else "descending")
        main.locator(".package-browser [data-entry]").first.click()
        expect(dialog).to_contain_text(filename)
        page.keyboard.press("Escape")
        expect(dialog).not_to_be_visible()
    page.set_viewport_size({"width":1280, "height":720})
    main.locator(".tabs").get_by_text("공개 배포", exact=True).click()
    expect(main.get_by_label("배포 형식", exact=True)).to_have_value("deb")
    # Publish as Files to check the difference between default and active format.
    config = dict(version=1, format="files", suite="", components=[], architectures=[],
                  host=urlsplit(url).netloc, prefix="sample", key="", host_key=False,
                  repo_key=False, central_key=False)
    assert page.request.post(url + "/api/v1/repos/demo-apt/distribution", data=config).ok
    page.goto(url + "/#/demo-apt/settings")
    expect(main).to_contain_text("Files v1")
    main.get_by_label("브라우저에 공개 디렉터리 목록 제공").check()
    with page.expect_response(lambda res: res.url.endswith("/repository-profiles") and res.request.method == "POST"):
        main.get_by_role("button", name="기본 설정 저장").click()
    published_navigation(page, filename)
    page.locator("#management").get_by_text("서버 설정", exact=True).click()
    main.get_by_role("searchbox").fill("캐시")
    expect(main).to_contain_text("cache_bytes")
    page.locator("#add").click()
    dialog.get_by_role("button", name="APT", exact=True).click()
    dialog.locator("select").nth(1).select_option("mirror")
    dialog.get_by_label("저장소 이름").fill("ubuntu")
    dialog.get_by_role("button", name="계속", exact=True).click()
    expect(main.get_by_label("새 저장소 이름")).to_have_value("ubuntu")
    expect(main.get_by_label("동기화 방식")).to_have_value("mirror")
    expect(main.get_by_label("배포 형식", exact=True)).to_have_value("deb")
    page.goto(url + "/sample")
    page.get_by_role("link", name="pool/").click()
    page.get_by_role("link", name="main/").click()
    expect(page.get_by_role("link", name=filename)).to_be_visible()
    page.close()
    print("Console discovery OK: APT, upload, package hints, settings, mirror and public directories")


def language_workflow(browser, url):
    """Default to the browser, persist a choice and keep API content unchanged."""
    page = browser.new_page(locale="en-GB")
    try:
        page.goto(url)
        expect(page.locator("html")).to_have_attribute("lang", "en")
        expect(page.locator("main h1")).to_have_text("All repositories")
        name = page.locator("main").get_by_role("button", name="Create repository")
        name.click()
        dialog = page.locator("dialog")
        dialog.get_by_label("Repository name").fill("bad/name")
        dialog.get_by_role("button", name="Create", exact=True).click()
        expect(dialog).to_contain_text("Check the name")
        page.keyboard.press("Escape")
        picker = page.get_by_role("combobox", name="Language")
        initial_picker = picker.element_handle()
        picker.select_option("ko")
        expect(page.locator("html")).to_have_attribute("lang", "ko")
        assert initial_picker.evaluate("n => n.isConnected")
        expect(page.locator("main h1")).to_have_text("전체 저장소")
        page.reload()
        expect(page.locator("html")).to_have_attribute("lang", "ko")
        korean_picker = page.get_by_role("combobox", name="언어").element_handle()
        korean_picker.select_option("en")
        expect(page.locator("html")).to_have_attribute("lang", "en")
        assert korean_picker.evaluate("n => n.isConnected")
        page.set_viewport_size({"width": 320, "height": 720})
        for route, heading in [("sources", "Mirrors and proxies"), ("operations", "Operations"),
                               ("groups", "Repository groups"), ("projects", "Projects"),
                               ("templates", "Repository templates"), ("releases", "Releases")]:
            page.goto(url + "/#/@/" + route)
            expect(page.locator("main h1")).to_have_text(heading)
            assert not re.search("[가-힣]", page.locator("main").inner_text())
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), route
        print("Console language OK: English, Korean, persistence and narrow screens")
    finally:
        page.close()


def main():
    from list_navigation import list_navigation, repository_frame
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, type=Path)
    parser.add_argument("--playwright-browser", action="store_true",
                        help="use the matching full browser from playwright install --no-shell chromium")
    parser.add_argument("--signing", action="store_true", help="also generate a signing key and verify APT publication with dpkg-deb and apt-get")
    options = parser.parse_args()
    check_catalog()
    with sync_playwright() as playwright:
        executable = (playwright.chromium.executable_path if options.playwright_browser
                      else os.getenv("CHROMIUM") or shutil.which("chromium"))
        browser = playwright.chromium.launch(executable_path=executable)
        print("Console browser:", browser.version, flush=True)
        try:
            context = browser.new_context(locale="ko-KR", permissions=["clipboard-read", "clipboard-write"])
            page = context.new_page()
            with instance(options.bin.resolve()) as url:
                language_workflow(browser, url)
                dialog_fixtures(context.new_page(), url)
                exercise(page, url)
                transfer_workflow(context.new_page(), url)
                downloads_workflow(context.new_page(), url)
                oci_workflow(context.new_page(), url)
                trash_workflow(context.new_page(), url)
            with instance(options.bin.resolve()) as url:
                discovery_workflow(context.new_page(), url)
            with instance(options.bin.resolve()) as url:
                list_navigation(context.new_page(), url)
                repository_frame(context.new_page(), url)
            context.close()
            queue_workflow(browser, options.bin.resolve())
            password = secrets.token_hex(16)
            with files_origin() as upstream:
                with instance(options.bin.resolve(), password, upstream[0]) as url:
                    identity(browser.new_page(locale="ko-KR"), url, password, options.signing, upstream)
        finally:
            browser.close()
    assert CHECKED_SITES == DIALOG_SITES, sorted(DIALOG_SITES - CHECKED_SITES)
    print(f"06-1 dialog callers verified: {len(CHECKED_SITES)} of {len(DIALOG_SITES)}")
    print(f"06-1 keyboard edges, Escape and return focus: {len(FOCUS_TITLES)} distinct dialog titles")
    print("Console OK: keyboard, mobile, publish, download, history, rollback, job, plans, users, team, token, approval, public files")


if __name__ == "__main__":
    main()
