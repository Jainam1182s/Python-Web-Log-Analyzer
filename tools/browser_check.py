"""Check the built site using a Playwright engine on loopback."""
from functools import partial
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from pathlib import Path
import sys
import threading
from playwright.sync_api import sync_playwright


def check(base, engine):
    with sync_playwright() as playwright:
        browser = getattr(playwright,engine).launch()
        page = browser.new_page()
        errors = []
        page.on("pageerror",lambda error:errors.append(str(error)))
        for path in ("index.html","security.html","about.html","download.html","docs.html","demo.html"):
            page.goto(base+path)
            for width in (320,390,768,851,1024,1440):
                page.set_viewport_size(dict(width=width,height=900))
                page.wait_for_function("w=>innerWidth===w",arg=width)
                assert page.evaluate("document.documentElement.scrollWidth<=innerWidth"),(path,width)
        # A fragment change stays in the same document. Exercise both navigation paths.
        page.goto(base+"demo.html#summary")
        page.locator("#decision").wait_for(timeout=5000)
        page.click("#evidence")
        page.fill("#query","absent-synthetic-rule")
        page.get_by_role("button",name="Clear filters",exact=True).click()
        assert not page.input_value("#query")
        page.select_option("#exercise",label="HTTP response patterns")
        assert page.locator("#list button").count()==3
        for name in ("HTTP method change after rejection","Repeated HTTP protocol errors","Repeated HTTP rate limits"):
            page.locator("#list button").filter(has_text=name).click()
            assert name in page.inner_text("#title")
        page.select_option("#exercise",label="Failed sign-ins to export")
        page.get_by_text("Critical correlation",exact=False).wait_for()
        page.select_option("#state",label="Escalated")
        page.locator(".rail summary").first.click()
        page.click("#backupBtn")
        page.click("#saveLab")
        page.select_option("#exercise",label="Normal browsing")
        for _ in range(8):
            page.click("#advanceBackup")
        assert page.locator("#recoveryPoint option").count()==8
        assert "Day 1 rotated out" in page.inner_text("#scheduleStatus")
        page.select_option("#backupRole",label="Viewer")
        assert page.is_disabled("#restoreLab") and page.is_disabled("#saveLab")
        page.select_option("#backupRole",label="Administrator")
        page.select_option("#recoveryPoint",value="manual")
        page.click("#restoreLab")
        assert page.input_value("#state")=="Escalated"
        page.click("#reportsBtn")
        for selector in ("#pdf","#csv","#download"):
            with page.expect_download() as result:
                page.click(selector)
            assert Path(result.value.path()).stat().st_size>100
        page.set_viewport_size(dict(width=390,height=800))
        page.click("#menu")
        page.click("#liveBtn")
        for _ in range(3):
            page.click("#advance")
        page.locator("#results").wait_for()
        assert not errors,errors
        browser.close()


if __name__=="__main__":
    with ThreadingHTTPServer(("127.0.0.1",0),partial(SimpleHTTPRequestHandler,directory="public-build")) as server:
        threading.Thread(target=server.serve_forever,daemon=True).start()
        try:
            check(f"http://127.0.0.1:{server.server_port}/",sys.argv[1])
        finally:
            server.shutdown()
