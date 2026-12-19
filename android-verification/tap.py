import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

text = sys.argv[1].casefold()
for attempt in range(8):
    subprocess.run(["adb", "shell", "uiautomator", "dump", "/data/local/tmp/preguica-window.xml"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
    data = subprocess.check_output(["adb", "shell", "cat", "/data/local/tmp/preguica-window.xml"], timeout=15)
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        time.sleep(1)
        continue
    for node in root.iter("node"):
        if not any(text in node.get(key, "").casefold() for key in ("text", "content-desc", "resource-id")):
            continue
        bounds = list(map(int, re.findall(r"\d+", node.get("bounds", ""))))
        if len(bounds) == 4 and bounds[2] > bounds[0] and bounds[3] > bounds[1]:
            x = (bounds[0] + bounds[2]) // 2
            y = (bounds[1] + bounds[3]) // 2
            subprocess.run(["adb", "shell", "input", "tap", str(x), str(y)], check=True)
            print(f"Tapped {sys.argv[1]} at {x},{y}")
            sys.exit()
    if attempt == 7:
        print([(n.get("text"), n.get("content-desc"), n.get("resource-id")) for n in root.iter("node")])
    time.sleep(1)
sys.exit(f"Couldn't find: {sys.argv[1]}")
