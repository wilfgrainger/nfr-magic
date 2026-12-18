"""Record the hero demo deterministically: the page clock is stepped frame by frame and each frame saved as JPEG.

  python demo/record.py REPORT.html OUTDIR [--fps 15] [--width 1600 --height 900]
  then: sh demo/encode.sh OUTDIR docs/assets
Needs: pip install playwright && playwright install chromium (or a local Chrome via --chrome PATH).
"""
import argparse, asyncio, os, shutil
from playwright.async_api import async_playwright

# (seconds, action) storyboard. Actions are JS run in the page at that moment.
STORY = [
    (0.0, "window.scrollTo(0,0)"),
    (2.2, "window.scrollTo({top: document.getElementById('secConsole').offsetTop - 62, behavior: 'instant'})"),
    (3.2, "window.nfrMagicFitRisks()"),
    (5.0, "window.nfrMagicStory(0)"),
    (8.6, "window.nfrMagicStory(1)"),
    (12.2, "window.nfrMagicStory(2)"),
    (15.8, "document.getElementById('sclose').click()"),
    (16.6, "document.querySelector('.node').dispatchEvent(new MouseEvent('click',{bubbles:true}))"),
    (19.4, "document.getElementById('dclose').click(); window.nfrMagicSetAudit(true); window.scrollTo({top: 0, behavior: 'instant'})"),
    (22.0, "window.scrollTo({top: document.getElementById('secChecks').offsetTop - 62, behavior: 'instant'})"),
    (24.5, None),
]


async def main(a):
    if os.path.isdir(a.out):
        shutil.rmtree(a.out)
    os.makedirs(a.out)
    async with async_playwright() as p:
        kw = {"executable_path": a.chrome} if a.chrome else {}
        b = await p.chromium.launch(args=["--no-sandbox", "--force-color-profile=srgb"], **kw)
        pg = await b.new_page(viewport={"width": a.width, "height": a.height}, device_scale_factor=1)
        await pg.clock.install()
        await pg.goto("file://" + os.path.abspath(a.report) + "?nosave=1")
        await pg.evaluate("document.body.classList.add('motion'); document.querySelectorAll('.node .pulse').forEach(()=>0)")
        step, t, frame, i = 1000 / a.fps, 0.0, 0, 0
        end = STORY[-1][0]
        while t <= end + 1e-9:
            while i < len(STORY) and STORY[i][0] <= t + 1e-9:
                if STORY[i][1]:
                    await pg.evaluate(STORY[i][1])
                i += 1
            await pg.screenshot(path=os.path.join(a.out, "f%05d.jpg" % frame), type="jpeg", quality=90)
            await pg.clock.run_for(int(step))
            t += step / 1000
            frame += 1
        await b.close()
    print("%d frames at %d fps -> %s" % (frame, a.fps, a.out))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("report"); ap.add_argument("out")
    ap.add_argument("--fps", type=int, default=15)
    ap.add_argument("--width", type=int, default=1600); ap.add_argument("--height", type=int, default=900)
    ap.add_argument("--chrome")
    asyncio.run(main(ap.parse_args()))
