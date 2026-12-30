"""Browser-level regression: real HTML form Origin behavior, no mocked headers."""
import os
import sys
import time
from playwright.sync_api import sync_playwright

launch = os.environ["HERDLINK_TEST_LAUNCH"]
engine_name = os.environ.get("HERDLINK_TEST_BROWSER", "chromium")
with sync_playwright() as p:
    engine = getattr(p, engine_name)
    kwargs = {"headless": True}
    executable = os.environ.get("HERDLINK_TEST_BROWSER_EXECUTABLE")
    if executable:
        kwargs["executable_path"] = executable
    browser = engine.launch(**kwargs)
    page = browser.new_page(accept_downloads=False)
    downloads = []
    page.on("download", lambda _: downloads.append(True))

    def submit(action):
        button = page.locator(f'button[name="action"][value="{action}"]')
        with page.expect_response(lambda r: r.request.method == "POST", timeout=15000) as pending:
            button.click()
        response = pending.value
        origin = response.request.header_value("origin")
        # Never print the launch URL, CSRF, pairing token, or any form data.
        if response.status != 200:
            raise AssertionError(f"{action} HTTP {response.status}; Origin null={origin == 'null'}")
        assert origin and origin != "null", f"{action}: missing usable form origin"
        page.wait_for_load_state("load")
        assert response.headers.get("content-type", "").startswith("text/html")
        assert page.get_by_role("status").inner_text() == "Done", f"{action}: action not accepted"
        assert not downloads, f"{action}: unexpectedly downloaded a response"

    response = page.goto(launch, wait_until="domcontentloaded")
    assert response.status == 200
    assert page.get_by_text("Existing bridge — migrate", exact=True).is_visible()
    page.locator('input[name="confirm"]').check()
    submit("migrate")
    assert page.get_by_text("Disabled", exact=True).is_visible()
    assert page.get_by_text("Existing bridge — migrate", exact=True).count() == 0

    assert page.locator("#devices").get_by_text("Fixture Phone").is_visible()
    page.locator('input[name="name"]').fill("Browser verified")
    submit("save")
    assert page.locator('input[name="name"]').input_value() == "Browser verified"
    assert page.locator('input[name="token"]').input_value() == ""

    submit("start")
    for _ in range(30):
        page.get_by_role("link", name="Refresh").click()
        page.wait_for_load_state("domcontentloaded")
        if page.get_by_text("Online", exact=True).is_visible():
            break
        time.sleep(0.2)
    else:
        raise AssertionError("Host did not reach Online")

    submit("pair")
    assert page.locator('input[readonly]').input_value().startswith("herdlink://pair?data=")
    page.wait_for_function('() => { const image = document.querySelector("#pair img"); return image && image.complete && image.naturalWidth > 0 }')
    submit("revoke")
    assert page.get_by_text("No paired devices yet.", exact=True).is_visible()
    submit("stop")
    assert page.get_by_text("Disabled", exact=True).is_visible()
    browser.close()

print(f"{engine_name}: all six real browser form submissions passed")
