import shutil, glob, os

cache_base = r"C:\Users\My Arsenal.DESKTOP-0LRRFDL\.cache\opencode\browser-exports\ea038c81faabe74823d2ffded357776a45dee1be8d0f221a0d9195d04d753629"
files = sorted(glob.glob(cache_base + "/**/screenshot.jpeg", recursive=True))
names = ["screenshot_dashboard.jpeg", "screenshot_livemonitoring.jpeg",
         "screenshot_threatintel.jpeg", "screenshot_agentworkspace.jpeg"]
os.makedirs("screenshots", exist_ok=True)
print("found", len(files), "screenshots in cache")
for i, f in enumerate(files):
    if i < len(names):
        dest = os.path.join("screenshots", names[i])
        shutil.copy2(f, dest)
        print("copied", dest)
    else:
        print("extra screenshot (not copied):", f)
