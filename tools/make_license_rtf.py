"""Convert LICENSE (plain text) to the RTF the WiX license dialog shows."""
import sys

src, dst = sys.argv[1], sys.argv[2]
text = open(src, encoding="utf-8").read()
esc = text.replace("\\", "\\\\").replace("{", "\\{").replace("}", "\\}")
body = "\\par\n".join(esc.splitlines())
header = r"{\rtf1\ansi\deff0{\fonttbl{\f0 Segoe UI;}}\fs16" + "\n"
open(dst, "w", encoding="ascii", errors="replace").write(header + body + "\n}")
