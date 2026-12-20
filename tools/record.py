"""Capture the running console and stills for editing. No mocked state or DOM edits."""
import json
from pathlib import Path
import signal
import subprocess
import threading

from playwright.sync_api import sync_playwright

SIZE = {'width': 1440, 'height': 810}
OUT = Path('capture')


def shoot(chromium, url):
    browser = chromium.launch()
    context = browser.new_context(viewport=SIZE, device_scale_factor=2,
                                  record_video_dir=OUT, record_video_size=SIZE)
    page = context.new_page()
    page.set_default_timeout(180_000)
    page.goto(url)
    page.locator('#trace-note').filter(has_text='Holiday delivery').wait_for()
    page.screenshot(path=OUT / 'invoice.png', full_page=True)
    page.locator('#hero[data-phase="review"]').wait_for()
    page.locator('#heal-button:enabled').wait_for()
    assert page.locator('.check[data-status="pass"]').count() == 7
    page.wait_for_timeout(1200)  # Hold frames for the edit after each transition.
    page.screenshot(path=OUT / 'review.png', full_page=True)
    page.locator('.panels').evaluate("el => el.scrollIntoView({behavior:'smooth'})")
    page.wait_for_timeout(1800)
    page.locator('.panel--feed').evaluate("el => el.scrollIntoView({behavior:'smooth'})")
    page.wait_for_timeout(1200)
    for index, text in enumerate(['#3870 sweep', 'DENIED -(0)', 'duplicate JSON object key', '1 authenticated']):
        line = page.locator('.log__msg').filter(has_text=text).first
        line.evaluate("el => el.scrollIntoView({block:'center', behavior:'smooth'})")
        page.wait_for_timeout(1050)
        page.locator('.panel--feed').screenshot(path=OUT / f'feed-{index}.png')
    page.evaluate("window.scrollTo({top:0,behavior:'smooth'})")
    page.wait_for_timeout(1200)
    button = page.locator('#heal-button')
    button.hover()
    page.wait_for_timeout(600)
    button.click()
    page.locator('#hero[data-phase="healing"]').wait_for()
    page.screenshot(path=OUT / 'healing.png', full_page=True)
    page.locator('#hero[data-phase="clean"]').wait_for()
    assert page.locator('.check[data-status="pass"]').count() == 8
    assert page.locator('#trace-successor').inner_text() == 'review-WL-1224'
    page.wait_for_timeout(1200)
    page.screenshot(path=OUT / 'clean.png', full_page=True)
    page.locator('.panel--feed').screenshot(path=OUT / 'day3.png')
    # Only public UI coordinates, never state API tokens or environment data.
    bounds = page.evaluate('''() => Object.fromEntries(
      ['#hero','#heal-button','.panel--trace','.panel--checks','#trace-note','#trace-successor',
       ...Array.from({length:8},(_, i) => `.check:nth-child(${i+1})`)].map(selector => {
        const box = document.querySelector(selector).getBoundingClientRect();
        return [selector,[box.left,box.top+scrollY,box.width,box.height]];
      }))''')
    (OUT / 'bounds.json').write_text(json.dumps(bounds))
    page.wait_for_timeout(1200)
    context.close()
    browser.close()


if __name__ == '__main__':
    OUT.mkdir(exist_ok=False)
    with sync_playwright() as playwright, subprocess.Popen(
            ['./demo.sh', '--port', '0'], stdout=subprocess.PIPE, text=True) as lab:
        try:
            for line in lab.stdout:
                if line.startswith('Open http://127.0.0.1:'):
                    threading.Thread(target=lab.stdout.read, daemon=True).start()
                    shoot(playwright.chromium, line.split()[1])
                    break
            else:
                raise RuntimeError('demo did not start')
        finally:
            lab.send_signal(signal.SIGINT)
