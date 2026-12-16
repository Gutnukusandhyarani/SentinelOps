from pathlib import Path
p=Path(r"C:\Users\guntu\Projects\SentinelOps\web\app.js")
s=p.read_text(encoding="utf-8-sig")
s=s.replace(chr(92)+'"', '"').replace(chr(92)+chr(96), chr(96))
p.write_text(s,encoding="utf-8")
print("Normalized timeline template quoting.")
