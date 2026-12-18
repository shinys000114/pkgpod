# SPDX-License-Identifier: AGPL-3.0-only
"""Check file and package tables against a disposable development catalog."""

from urllib.parse import urlsplit

from playwright.sync_api import expect


def list_navigation(page, url):
    api = url + "/api/v1"
    repo = "list-browser"
    base = "/repos/" + repo
    assert page.request.post(api + "/repository-profiles", data={
        "name": repo, "format": "deb", "browse": False, "expected_revision": None,
    }).ok
    blob = page.request.put(api + "/blobs?repo=" + repo, data=b"sample",
                            headers={"Content-Type": "application/octet-stream"})
    assert blob.ok
    item = blob.json()
    entries = [dict(item, path=f"pool/main/sample{i:03}_1.0_amd64.deb") for i in range(205)]
    assert page.request.post(api + base + "/publish", data={
        "base": 0, "request_id": "list-navigation", "put": entries, "delete": [],
    }).ok
    page.set_default_timeout(10000)
    main = page.locator("main")
    field = main.locator("#filter")
    column = main.locator(".package-browser th").first
    rows = main.locator("tbody tr")
    table = main.locator("table")
    next_page = main.get_by_role("button", name="다음 파일", exact=True)
    reads = []

    def record(request):
        parts = urlsplit(request.url)
        if parts.path == "/api/v1" + base + "/files":
            reads.append(parts.query)

    page.on("request", record)
    try:
        page.goto(url + "/#/" + repo + "/packages")
        expect(rows).to_have_count(100)
        package_table = table.element_handle()
        column.get_by_role("button").click()
        field.fill("Sample")
        expect(column).to_have_attribute("aria-sort", "ascending")
        expect(main.locator('[aria-busy="true"]')).to_have_count(0)
        next_page.click()
        expect(rows.first).to_contain_text("sample100")
        assert package_table.evaluate("n => n.isConnected")
        expect(column).to_have_attribute("aria-sort", "ascending")

        # Preserve the previously committed rows when the search fails.
        page.route("**/files?*q=sample204", lambda r: r.fulfill(
            status=503, json={"message": "offline"}), times=1)
        field.fill("sample204")
        expect(main).to_contain_text("offline")
        expect(rows.first).to_contain_text("sample100")
        main.get_by_role("button", name="재시도", exact=True).click()
        expect(rows).to_have_count(1)
        expect(rows.first).to_contain_text("sample204")
        expect(column).to_have_attribute("aria-sort", "ascending")
        assert package_table.evaluate("n => n.isConnected")

        field.fill("Sample")
        next_page.click()
        expect(rows.first).to_contain_text("sample100")
        page.evaluate("window.scrollTo(0, 960)")
        page.evaluate("location.hash = '#/list-browser'")
        expect(main.locator("button.path")).to_have_count(100)
        file_table = table.element_handle()
        main.locator("button.path-parent").first.click()
        expect(main.get_by_role("button", name="전체 경로")).to_be_visible()
        next_page.click()
        expect(rows.first).to_contain_text("sample100")
        assert file_table.evaluate("n => n.isConnected")

        page.go_back()
        expect(column).to_have_attribute("aria-sort", "ascending")
        expect(field).to_have_value("Sample")
        expect(rows.first).to_contain_text("sample100")
        page.wait_for_function("window.scrollY === 960")
        page.go_forward()
        expect(main.get_by_role("button", name="전체 경로")).to_be_visible()
        expect(rows.first).to_contain_text("sample100")
        rows.first.get_by_role("checkbox").check()
        field.fill("sample100")
        expect(rows).to_have_count(1)
        expect(rows.first.get_by_role("checkbox")).to_be_checked()
        field.fill("sample123")
        page.evaluate("location.hash = '#/list-browser/versions'")
        expect(main.locator('a[href$="/files/1"]')).to_be_visible()
        page.wait_for_timeout(250)  # Wait out the previous tab's input debounce.
        assert not any("q=sample123" in q for q in reads), reads
        # A denied read cannot retain selectable rows from a previous response.
        main.locator(".tabs").get_by_text("파일", exact=True).click()
        expect(rows).to_have_count(100)
        page.route("**/files?*q=sample121", lambda r: r.fulfill(
            status=403, json={"message": "Denied"}), times=1)
        field.fill("sample121")
        expect(main).to_contain_text("Denied")
        expect(rows).to_have_count(0)
    finally:
        page.remove_listener("request", record)
    print("Console list navigation OK: sorting, pagination, retry, history and cancellation")


def repository_frame(page, url):
    """Keep a mounted, authorized frame but observe a new HEAD before reusing any rows."""
    repo = "list-browser"
    base = "/api/v1/repos/" + repo
    main = page.locator("main")
    page.goto(url + "/#/" + repo + "/packages")
    expect(main.locator("tbody tr")).to_have_count(100)
    frame = [main.locator(sel).element_handle() for sel in ("h1", ".tabs", ".more-tabs")]
    main.locator(".more-tabs summary").click()
    calls = []

    def record(request):
        path = urlsplit(request.url).path
        if path.startswith("/api/v1/"):
            calls.append(path)

    def tab(label):
        main.locator(".tabs").get_by_text(label, exact=True).click()

    page.on("request", record)
    try:
        # No directory/index reads from unrelated repositories and no duplicate
        # page read when switching from Packages to Files in the same snapshot.
        tab("파일")
        expect(main.locator("button.path")).to_have_count(100)
        assert calls == [base + "/context"], calls
        tab("설정")
        expect(main.get_by_text("기본 설정 저장", exact=True)).to_be_visible()
        assert calls == [base + "/context"] * 2, calls
        expect(main.locator(".more-tabs")).to_have_js_property("open", True)
        blob = page.request.put(url + "/api/v1/blobs?repo=" + repo, data=b"new",
                                headers={"Content-Type": "application/octet-stream"})
        assert blob.ok
        assert page.request.post(url + base + "/publish", data={
            "base": 1, "request_id": "external-publish",
            "put": [dict(blob.json(), path="added.txt")], "delete": [],
        }).ok
        tab("파일")
        expect(main.locator("tbody tr").first).to_contain_text("added.txt")
        expect(main).to_contain_text("현재 v2")
        assert all(node.evaluate("n => n.isConnected") for node in frame)
        # An access failure cannot restore data from the previous context.
        page.route("**/api/v1/repos/list-browser/context", lambda route: route.fulfill(
            status=403, json={"message": "denied"}), times=1)
        tab("패키지")
        expect(main.get_by_text("다시 시도", exact=True)).to_be_visible()
        expect(main.locator(".tabs, tbody")).to_have_count(0)
        calls.clear()
        main.get_by_text("다시 시도", exact=True).click()
        expect(main.locator(".package-browser tbody tr")).to_have_count(100)
        assert base + "/files" in calls
    finally:
        page.remove_listener("request", record)
    print("Console frame OK: tab identity, request reuse, external HEAD, denied access and retry")
