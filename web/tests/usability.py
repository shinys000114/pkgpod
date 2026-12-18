#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Review the embedded UI with disposable data. No external service is needed."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from urllib.parse import urlsplit

from smoke import WEB, expect, instance, sync_playwright


WIDTHS = (320, 390, 616, 815, 816, 1024, 1366)
AXE = WEB / "node_modules/axe-core/axe.min.js"


def fixture(binary, url, directory):
    def cli(*args):
        subprocess.run([binary, "--server", url, "--json", *args],
                       stdout=subprocess.DEVNULL, check=True, timeout=20)

    repo = "example-test"
    cli("repo", "create", repo, "--format", "deb")
    for i in range(1, 17):
        target = ("amd64", "arm64")[i % 2]
        path = directory / f"sample{i:02}_1.{i}-dev{130+i}_{target}.deb"
        # Exercise filename hints. These are ordinary files, not installable packages.
        path.write_bytes(bytes([i]) * i * 300)
        cli("package", "upload", repo, path, "--expected-version", str(i - 1),
            "--request-id", f"fixture{i}")
    cli("repo", "configure", repo, "--format", "files", "--browse", "true",
        "--expected-revision", "1")
    cli("distribution", "publish", repo, "--version", "16", "--format", "files",
        "--host", urlsplit(url).netloc, "--prefix", "archive", "--public")
    cli("repo", "configure", repo, "--format", "deb", "--browse", "true",
        "--expected-revision", "2")
    return repo


def review(page, url, repo, locale, output):
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.set_default_timeout(10000)

    def inspect(screen):
        page.set_viewport_size({"width": 1366, "height": 768})
        page.evaluate("document.fonts.ready")
        issues = page.evaluate("""async () => (await axe.run(document, {runOnly: {
            type: 'tag', values: ['wcag2a','wcag2aa','wcag21aa']}})).violations.map(
            v => [v.id, v.nodes.map(n => [n.target,n.failureSummary])])""")
        assert not issues, (locale, screen, issues)
        for width in WIDTHS:
            page.set_viewport_size({"width": width, "height": 840 if width < 816 else 768})
            page.evaluate("new Promise(done => requestAnimationFrame(()=>requestAnimationFrame(done)))")
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), (screen, width)
            if output and width in (390, 1366):
                page.screenshot(path=output / f"{locale}-{screen}-{width}.png", animations="disabled")
        print(locale, screen, "OK", flush=True)

    page.goto(url)
    expect(page.locator('main tbody')).to_contain_text('APT')
    expect(page.locator('main tbody')).to_contain_text('Files v16')
    assert not page.evaluate("['modal','el','navigate','mountFixtures'].some(k=>typeof window[k]==='function')")
    page.add_script_tag(path=AXE)
    inspect('home')
    page.locator('#add').click()
    dialog = page.get_by_role('dialog')
    expect(dialog).to_be_visible()
    inspect('create')
    search = dialog.get_by_role('searchbox')
    search.fill("ubuntu")
    search.press("Enter")
    expect(dialog.locator('select').first).to_have_value("deb")
    expect(dialog.locator('select').last).to_be_focused()
    page.keyboard.press('Escape')
    expect(page.locator('#add')).to_be_focused()
    for name in ('packages', 'versions', 'overview', 'published', 'settings',
                 'distribution', 'github', 'access'):
        page.goto(f"{url}/#/{repo}/{name}")
        expect(page.locator('main [aria-current=page]').first).to_have_attribute(
            "href", f"#/{repo}/{name}")
        expect(page.locator('main')).not_to_have_attribute('aria-busy', 'true')
        if name == 'packages':
            expect(page.locator('.package-browser tbody tr')).to_have_count(16)
        expect(page.locator("main h1")).to_contain_text(repo)
        inspect(name)
        if name == 'packages':
            page.locator('.package-browser th button').first.click()
            page.locator('.package-browser td button').first.click()
            expect(dialog).to_be_visible()
            inspect('details')
            page.keyboard.press('Escape')
    page.goto(url + '/archive/pool/main')
    page.add_script_tag(path=AXE)
    expect(page.locator('tr[data-size]')).to_have_count(16)
    inspect('public')
    page.locator('select').select_option('size')
    expect(page.locator('bdi').last).to_contain_text('sample01')
    page.locator('input').fill('sample06')
    rows = page.locator('tr[data-size]:visible')
    expect(rows).to_have_count(1)
    rows.locator('td button').first.click()
    expect(page.locator('output')).to_contain_text('URL')
    assert 'sample06' in page.evaluate('navigator.clipboard.readText()')
    page.goto(url + '/unpublished')
    expect(page.locator('small')).to_have_text('404')
    assert not errors, errors


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bin', required=True, type=Path)
    parser.add_argument('--screenshots', type=Path)
    options = parser.parse_args()
    binary = options.bin.resolve()
    with instance(binary) as url, sync_playwright() as pw, tempfile.TemporaryDirectory() as tmp:
        repo = fixture(binary, url, Path(tmp))
        browser = pw.chromium.launch(executable_path=os.getenv("CHROMIUM") or shutil.which("chromium"))
        for locale in ("ko-KR", "en-GB"):
            page = browser.new_page(locale=locale, permissions=["clipboard-read", "clipboard-write"])
            review(page, url, repo, locale, options.screenshots)
            page.close()
        browser.close()
