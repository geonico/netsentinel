"""Record a narrated walkthrough of NetSentinel to a video file.

Usage (from the netsentinel folder, after ./install.sh):
    demo/record_demo.sh            # Linux / macOS
    demo\\record_demo.bat           # Windows

or directly:
    .venv/bin/python demo/record_demo.py [--url http://127.0.0.1:8000] [--out demo/netsentinel-demo.webm]

If nothing is listening at --url, the script starts the app itself and stops it
when done. Output is a WebM video; if ffmpeg is on PATH an MP4 copy is made too.
"""
import argparse
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
W, H = 1440, 900

# Injected into every page: a caption bar and a visible cursor (headless video has none).
OVERLAY_JS = """
(() => {
  const install = () => {
    if (document.getElementById('__demo_caption')) return;
    const st = document.createElement('style');
    st.textContent = `
      #__demo_caption { position: fixed; left: 50%; bottom: 28px; transform: translateX(-50%);
        max-width: 960px; padding: 14px 22px; border-radius: 10px; z-index: 99999;
        background: rgba(10,12,16,.88); color: #fff; font: 500 20px/1.4 system-ui, sans-serif;
        text-align: center; box-shadow: 0 6px 24px rgba(0,0,0,.45); transition: opacity .35s;
        pointer-events: none; opacity: 0; }
      #__demo_caption.on { opacity: 1; }
      #__demo_caption small { display: block; font-size: 14px; opacity: .75; margin-top: 2px; }
      #__demo_cursor { position: fixed; left: 0; top: 0; width: 22px; height: 22px; z-index: 100000;
        margin: -11px 0 0 -11px; border-radius: 50%; pointer-events: none;
        background: rgba(255,214,0,.55); border: 2px solid rgba(255,255,255,.9);
        transition: transform .12s; }
      #__demo_cursor.down { transform: scale(.7); background: rgba(255,140,0,.8); }`;
    document.head.appendChild(st);
    const cap = document.createElement('div'); cap.id = '__demo_caption';
    const cur = document.createElement('div'); cur.id = '__demo_cursor';
    cur.style.left = '-50px';
    document.body.append(cap, cur);
    addEventListener('mousemove', e => { cur.style.left = e.clientX + 'px'; cur.style.top = e.clientY + 'px'; }, true);
    addEventListener('mousedown', () => cur.classList.add('down'), true);
    addEventListener('mouseup', () => cur.classList.remove('down'), true);
  };
  if (document.readyState === 'loading') addEventListener('DOMContentLoaded', install); else install();
  window.__demoCaption = (title, sub) => {
    install();
    const c = document.getElementById('__demo_caption');
    if (!title) { c.classList.remove('on'); return; }
    c.innerHTML = title + (sub ? '<small>' + sub + '</small>' : '');
    c.classList.add('on');
  };
})();
"""


class Demo:
    def __init__(self, page, speed):
        self.page = page
        self.speed = speed

    def wait(self, seconds):
        self.page.wait_for_timeout(int(seconds * 1000 * self.speed))

    def say(self, title, sub="", hold=3.0):
        self.page.evaluate("([t, s]) => window.__demoCaption(t, s)", [title, sub])
        self.wait(hold)

    def move_to(self, locator):
        locator.scroll_into_view_if_needed()
        box = locator.bounding_box()
        self.page.mouse.move(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2, steps=25)
        self.wait(0.4)

    def click(self, locator, pause=1.2):
        locator = locator.first
        self.move_to(locator)
        locator.click()
        self.wait(pause)

    def type(self, locator, text, pause=1.0):
        self.click(locator, pause=0.3)
        locator.first.fill("")
        locator.first.press_sequentially(text, delay=90)
        self.wait(pause)

    def scroll(self, dy, steps=8):
        for _ in range(steps):
            self.page.mouse.wheel(0, dy / steps)
            self.wait(0.05)
        self.wait(0.8)

    def nav(self, name):
        self.click(self.page.locator(f'nav a[data-nav="{name}"]'))
        self.page.wait_for_load_state("networkidle")


def script(d: Demo):
    p = d.page
    # 1. Dashboard
    p.wait_for_selector(".kpi")
    d.say("NetSentinel", "Network configuration & compliance management", 3.5)
    d.move_to(p.locator(".kpi").nth(0))
    d.say("Dashboard: the health of the whole network at a glance",
          "Devices up, fully compliant devices, open violations, recent config changes", 4)
    d.move_to(p.locator(".bar-row").first)
    d.say("Violations by severity, and compliance by site", "Every bar links to the detail behind it", 3.5)
    d.scroll(500)
    d.say("Recent configuration changes", "Who changed what, and a link straight to the diff", 3.5)
    d.scroll(-500)

    # 2. Inventory
    d.nav("inventory")
    d.say("Inventory: 15 Cisco, Arista and Juniper devices across 4 sites", hold=3)
    d.type(p.locator("#f-q"), "9300")
    d.say("Search by hostname, IP, model or OS", hold=2.5)
    p.locator("#f-q").fill("")
    p.locator("#f-q").dispatch_event("input")
    d.wait(0.6)
    d.move_to(p.locator("#f-site"))
    p.locator("#f-site").select_option("LON-DC2")
    d.say("Filter by site, vendor or status", hold=2.5)
    p.locator("#f-site").select_option("")
    d.wait(0.6)

    # 3. Device: config history + diff
    d.click(p.locator('a[href="#/device/nyc-core-rtr01"]'))
    p.wait_for_selector(".versions")
    d.say("Device page: details, full config history and compliance", hold=3.5)
    d.move_to(p.locator("#viewer"))
    d.say("Every backup is versioned. Compare any two versions line by line",
          "Green = added, red = removed", 4.5)
    d.click(p.locator('input[name="va"]').last)
    d.say("Pick a different base version (A) to see everything that changed since", hold=3.5)
    d.click(p.locator('.seg button[data-mode="view"]'))
    d.say("Or read any version's full running config", hold=3)

    # 4. Device: compliance tab
    d.click(p.locator('.tabs button[data-tab="compliance"]'))
    d.say("Each policy rule: pass or fail, with the evidence from the config", hold=3.5)
    fix = p.locator("details summary")
    if fix.count():
        d.click(fix)
        d.say("Failed rules come with the vendor-specific fix", hold=3.5)

    # 5. Back up now
    d.click(p.locator("#backup"), pause=0.5)
    d.say("Back up now: pull the running config on demand",
          "New versions are stored and their changes shown automatically", 4)
    d.wait(1.5)

    # 6. Unreachable device
    p.goto(p.url.split("#")[0] + "#/device/chi-acc-sw02")
    p.wait_for_selector("#backup")
    d.wait(1)
    d.click(p.locator("#backup"), pause=0.5)
    d.say("Unreachable devices are reported clearly", "Nothing is stored when a backup fails", 4)

    # 7. Compliance page
    d.nav("compliance")
    d.say("Compliance: 8 policy rules checked against every device", hold=3.5)
    d.move_to(p.locator("table").first)
    d.say("Pass rate for each rule, by vendor", hold=3)
    d.click(p.locator('.chip[data-sev="critical"]'))
    d.say("Open violations, filterable by severity", hold=3)
    d.click(p.locator('.chip[data-sev=""]'))
    d.scroll(400)
    d.wait(1)

    # 8. Discovery
    d.nav("discovery")
    d.say("Discovery: find devices that aren't managed yet", hold=3)
    d.click(p.locator('.chip[data-p="10.10.0.0/24"]'), pause=0.4)
    d.click(p.locator("#scan-btn"), pause=0.3)
    d.say("ICMP sweep, then SNMP identification", hold=2.5)
    p.wait_for_selector("#scan-out table")
    d.wait(1)
    d.say("Hosts are sorted into managed, new, and ping-only", hold=3.5)
    add = p.locator("[data-add]")
    if add.count():
        d.click(add, pause=0.6)
        d.say("Add to inventory: first backup and compliance check happen immediately", hold=4)

    # 9. Back to inventory
    d.nav("inventory")
    d.say("The new device is now managed, alongside the rest", hold=3.5)
    d.nav("dashboard")
    d.say("NetSentinel", "Inventory · Config history · Compliance · Discovery", 4)
    d.say("")
    d.wait(0.5)


def reachable(url):
    try:
        urllib.request.urlopen(url + "/api/summary", timeout=2)
        return True
    except Exception:
        return False


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", default="http://127.0.0.1:8000")
    ap.add_argument("--out", default=str(ROOT / "demo" / "netsentinel-demo.webm"))
    ap.add_argument("--speed", type=float, default=1.0, help="pause multiplier: 1.5 = slower, 0.7 = faster")
    ap.add_argument("--headed", action="store_true", help="show the browser while recording")
    args = ap.parse_args()
    url = args.url.rstrip("/")

    server = None
    if not reachable(url):
        port = url.rsplit(":", 1)[-1] if url.count(":") == 2 else "8000"
        print(f"Starting NetSentinel on port {port} ...")
        server = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--port", port],
                                  cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(40):
            if reachable(url):
                break
            time.sleep(0.25)
        else:
            server.terminate()
            sys.exit(f"Could not start the app at {url}. Run ./run.sh in another terminal and retry.")
    else:
        print(f"Using the app already running at {url} (restart it first for a clean demo).")

    out = Path(args.out).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.parent / ".video-tmp"
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=not args.headed)
            ctx = browser.new_context(viewport={"width": W, "height": H},
                                      record_video_dir=str(tmp), record_video_size={"width": W, "height": H})
            ctx.add_init_script(OVERLAY_JS)
            page = ctx.new_page()
            page.goto(url + "/#/")
            print("Recording ... (about 2 minutes)")
            try:
                script(Demo(page, args.speed))
            finally:
                video = page.video
                ctx.close()  # finalises the video file
                video.save_as(str(out))
                browser.close()
                shutil.rmtree(tmp, ignore_errors=True)
    finally:
        if server:
            server.terminate()

    print(f"Saved {out}")
    if shutil.which("ffmpeg"):
        mp4 = out.with_suffix(".mp4")
        subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", str(out), "-c:v", "libx264",
                        "-pix_fmt", "yuv420p", "-crf", "20", str(mp4)], check=False)
        if mp4.exists():
            print(f"Saved {mp4}")
    else:
        print("Tip: install ffmpeg to also get an MP4 copy (WebM plays in Chrome, Firefox and VLC).")


if __name__ == "__main__":
    main()
