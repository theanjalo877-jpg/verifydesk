"""Run against a fresh sandbox via python tests/browser_sandbox.py http://localhost:8501."""
import sys
from shutil import which
from playwright.sync_api import sync_playwright

with sync_playwright() as playwright:
    browser = playwright.chromium.launch(executable_path=which("chromium"), args=["--no-sandbox"])
    page = browser.new_page()
    page.set_default_timeout(45000)
    page.route("**/api/**", lambda route: route.abort())
    page.on("pageerror", lambda error: print(error))
    page.goto(sys.argv[1])
    ui = page.frame_locator("iframe").frame_locator("iframe")
    ui.locator('.persona[data-key="alex"]').click()
    ui.locator("#used-saved").check()
    print(ui.locator("#storage").inner_text(), "inbox opened")
    iban = ui.locator('.fld').filter(has_text="Proposed IBAN").locator("strong").inner_text()
    ui.locator("#suffix").fill(iban.replace(" ", "")[-4:])
    ui.locator("#note").fill("Confirmed the final four digits on the saved contact number.")
    ui.locator('[data-act="verify"]').click()
    ui.locator('#detail .badge').filter(has_text="Awaiting approval").wait_for()
    ui.locator('.pill[data-switch="sam"]').click()
    ui.locator("#attest").check()
    ui.locator("#note").fill("Reviewed the independent callback and change details.")
    ui.locator('[data-act="approve"]').click()
    ui.locator('#detail .closed').filter(has_text="Approved").wait_for()
    print("Alex verified and Sam approved")
    browser.close()
