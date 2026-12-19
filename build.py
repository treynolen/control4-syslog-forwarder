#!/usr/bin/env python3
"""Package the driver into dist/syslog_forwarder.c4z (a .c4z is a zip file)."""
import os, zipfile, xml.dom.minidom

ROOT = os.path.dirname(os.path.abspath(__file__))
FILES = ["driver.xml", "driver.lua", "www/documentation.html"]
OUT = os.path.join(ROOT, "dist", "syslog_forwarder.c4z")

os.makedirs(os.path.dirname(OUT), exist_ok=True)
xml.dom.minidom.parse(os.path.join(ROOT, "driver.xml"))  # fail early on bad XML
tmp = OUT + ".tmp"
with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
    for f in FILES:
        z.write(os.path.join(ROOT, f), f)
os.replace(tmp, OUT)
print("Built", OUT)
