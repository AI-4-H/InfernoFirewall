import json, re, sys, time, urllib.request
from playwright.sync_api import sync_playwright, expect

# Drives the console in a real browser through the whole first-partner flow:
# onboard a tool, write a policy from a template, run in shadow, read the report,
# switch to enforce. Needs a running demo gateway (see the README, "Console") and
# `pip install playwright && playwright install chromium`.
import os
d = json.load(open(os.environ.get("FW_DEMO_FILE", "/tmp/console_demo.json")))
OUT = os.environ.get("FW_WALK_OUT", "/tmp/walk")
os.makedirs(OUT, exist_ok=True)
URL = d["url"] + "/console"

def alice(text, session):
    req = urllib.request.Request(d["url"] + "/v1/chat/completions", method="POST",
        data=json.dumps({"model": "fast", "messages": [{"role": "user", "content": text}]}).encode(),
        headers={"Authorization": "Bearer " + d["alice"], "Content-Type": "application/json", "x-fw-session": session})
    return json.load(urllib.request.urlopen(req))["choices"][0]["message"]

expect.set_options(timeout=60000)
errors = []
with sync_playwright() as p:
    b = p.chromium.launch()
    ctx = b.new_context(viewport={"width": 1280, "height": 900})
    page = ctx.new_page()
    page.on("console", lambda m: errors.append(m.text) if m.type in ("error",) else None)
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(URL)
    # sign in
    page.get_by_label("API key").fill(d["admin"])
    page.get_by_role("button", name="Sign in").click()
    expect(page.get_by_role("heading", name="Live decisions")).to_be_visible()
    page.screenshot(path=OUT + "/01-live.png")

    # User management: create an identity, issue a key once, edit and revoke it.
    page.get_by_role("link", name="Users", exact=True).click()
    page.get_by_role("button", name="Add user", exact=True).click()
    dlg = page.get_by_role("dialog", name="Add user", exact=True)
    dlg.get_by_label("Name", exact=True).fill("walkthrough-user")
    dlg.get_by_label("Teams").fill("eng, console-viewers")
    dlg.get_by_role("button", name="Create account").click()
    dlg = page.get_by_role("dialog", name="Manage walkthrough-user", exact=True)
    expect(dlg.get_by_text("Viewer", exact=True)).to_be_visible()
    dlg.get_by_label("New API key name").fill("walkthrough-key")
    dlg.get_by_role("button", name="Issue API key", exact=True).click()
    key_dialog = page.get_by_role("dialog", name="API key created", exact=True)
    expect(key_dialog.get_by_label("API key", exact=True)).to_have_value(re.compile(r"^fwk_"))
    expect(page.get_by_role("dialog")).to_have_count(1)
    page.keyboard.press("Escape")
    expect(dlg).to_be_visible()
    dlg.get_by_label("Teams").fill("eng")
    dlg.get_by_role("button", name="Save account", exact=True).click()
    expect(dlg.get_by_text("No console access", exact=True)).to_be_visible()
    dlg.get_by_role("button", name="Revoke", exact=True).click()
    page.get_by_role("alertdialog").get_by_role("button", name="Cancel", exact=True).click()
    expect(dlg.get_by_text("Active", exact=True)).to_be_visible()
    dlg.get_by_role("button", name="Revoke", exact=True).click()
    page.get_by_role("alertdialog").get_by_role("button", name="Revoke key", exact=True).click()
    expect(dlg.get_by_text("Revoked", exact=True)).to_be_visible()
    page.keyboard.press("Escape")
    page.screenshot(path=OUT + "/01-users.png", full_page=True)

    # 1. onboard a tool
    page.get_by_role("link", name="Tools").click()
    page.get_by_role("button", name="Onboard a tool").click()
    dlg = page.get_by_role("dialog", name="Onboard a tool")
    dlg.get_by_label("Name", exact=True).fill("read_notes")
    dlg.get_by_label("Server").fill("docs")
    dlg.get_by_label("Description").fill("Read a note from the shared workspace.")
    dlg.get_by_label("reads").check()
    dlg.get_by_label("path", exact=True).fill("/path")
    dlg.get_by_label("Arguments schema (JSON Schema)").fill('{"type":"object","required":["path"],"additionalProperties":false,"properties":{"path":{"type":"string"}}}')
    page.screenshot(path=OUT + "/02-onboard.png")
    dlg.get_by_role("button", name="Store for review").click()
    expect(page.get_by_text("docs/read_notes stored for review.")).to_be_visible()
    row = page.get_by_role("row").filter(has_text="docs/read_notes")
    expect(row.get_by_text("needs_review")).to_be_visible()
    row.get_by_role("button", name="Approve").click()
    expect(page.get_by_text("docs/read_notes is now approved.")).to_be_visible()
    expect(page.get_by_text("differ from the running policy bundle").or_(page.get_by_text("differs from the running policy bundle"))).to_be_visible()
    page.screenshot(path=OUT + "/03-tools.png")

    # 2. shadow mode on, with the acknowledgement
    page.get_by_role("link", name="Shadow", exact=True).click()
    page.get_by_role("button", name="Switch to shadow…").click()
    yes = page.get_by_role("button", name="Turn on shadow mode")
    expect(yes).to_be_disabled()
    page.get_by_label("I understand").check()
    yes.click()
    expect(page.get_by_text("This tenant is in shadow mode")).to_be_visible()

    # 3. write a policy from a template
    page.get_by_role("link", name="Policies").click()
    page.get_by_label(re.compile("^Template")).select_option(label="Read files under a folder")
    page.get_by_label(re.compile("^Policy ID")).fill("grant-read-notes")
    page.get_by_label(re.compile("^Team")).fill("eng")
    page.get_by_label(re.compile("^Tool")).select_option("docs/read_notes")
    page.get_by_label(re.compile("^Folder")).fill("/workspace")
    page.get_by_role("button", name="Preview").click()
    expect(page.get_by_text('resource == Tool::"docs/read_notes"')).to_be_visible()
    page.get_by_role("button", name="Add to the policy").click()
    page.get_by_role("button", name="Check", exact=True).click()
    expect(page.get_by_text("valid", exact=True).first).to_be_visible()
    expect(page.get_by_text("newly allowed").first).to_be_visible()
    page.screenshot(path=OUT + "/04-policy-check.png", full_page=True)
    page.get_by_role("button", name="Save as a bundle").click()
    expect(page.get_by_text("Stored")).to_be_visible()
    page.get_by_role("button", name="Activate it…").click()
    # more is allowed than before: the guard asks
    expect(page.get_by_role("alertdialog", name="This allows more than the active policy")).to_be_visible()
    page.screenshot(path=OUT + "/05-loosening.png")
    page.get_by_role("button", name="Activate anyway").click()
    expect(page.get_by_text("Activated")).to_be_visible()

    # 4. traffic while in shadow mode (gateways read the switch within seconds)
    time.sleep(6)
    m1 = alice("TOOL:read_notes", "walk-1")
    m2 = alice("TOOL:danger", "walk-2")
    assert "tool_calls" in m1, m1
    assert "tool_calls" in m2, ("shadow should let the held call through", m2)
    m3 = alice("TOOL:format_disk", "walk-3")
    assert "tool_calls" not in m3, m3
    time.sleep(1.5)

    # 5. the report
    page.get_by_role("link", name="Shadow", exact=True).click()
    expect(page.get_by_text("stepup-irreversible")).to_be_visible()
    expect(page.get_by_text("would have been held for approval")).to_be_visible()
    page.get_by_role("button", name="policy").first.click()
    expect(page.get_by_text("irreversible").first).to_be_visible()
    page.screenshot(path=OUT + "/06-shadow-report.png", full_page=True)

    # live view shows the shadowed record and a drill-down
    page.get_by_role("link", name="Live").click()
    expect(page.get_by_text("shadow: would hold").first).to_be_visible()
    page.get_by_role("row").filter(has_text="shell/danger").first.click()
    drawer = page.get_by_role("dialog", name="Decision")
    expect(drawer.get_by_text("stepup-irreversible").first).to_be_visible()
    expect(drawer.get_by_text("Reading tool arguments needs the payload-viewer role")).to_be_visible()
    page.screenshot(path=OUT + "/07-drilldown.png")
    page.keyboard.press("Escape")

    # 6. enforce
    page.get_by_role("link", name="Shadow", exact=True).click()
    page.get_by_role("button", name="Switch to enforce…").click()
    page.get_by_role("button", name="Enforce", exact=True).click()
    expect(page.get_by_text("This tenant is enforcing")).to_be_visible()
    time.sleep(6)
    m4 = alice("TOOL:danger", "walk-4")
    assert "tool_calls" not in m4 and "approval_required" in m4["content"], m4
    m5 = alice("TOOL:read_notes", "walk-5")
    assert "tool_calls" in m5, m5

    # approvals inbox: root may not approve a held `danger` (nobody may), so root sees nothing to decide
    page.get_by_role("link", name="Approvals").click()
    expect(page.get_by_role("heading", name="Approvals")).to_be_visible()
    page.get_by_role("link", name="Health").click()
    expect(page.get_by_text("Latency per stage")).to_be_visible()
    page.screenshot(path=OUT + "/08-health.png", full_page=True)
    # the live view over a real socket
    page.get_by_role("link", name="Live").click()
    expect(page.get_by_text("live", exact=True)).to_be_visible(timeout=10000)
    alice("TOOL:read_notes", "walk-6")
    expect(page.get_by_text("walk-6")).to_have_count(0)  # sessions are not shown in the table
    page.wait_for_timeout(1500)
    n_rows = page.get_by_role("row").count()
    page.screenshot(path=OUT + "/09-live-after.png")
    print("rows in live table:", n_rows)
    b.close()
print("console errors:", errors)
print("WALKTHROUGH OK")
