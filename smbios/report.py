"""Self-contained HTML report generation for a parsed SMBIOS table."""
from __future__ import annotations

import html
import socket
from datetime import datetime

from .parser import DecodedStructure, type_name
from .reader import RawSmbios

CSS = """
:root {
  --bg: #f5f6f8; --panel: #ffffff; --text: #1b1e23; --muted: #6b7280;
  --border: #e2e4e9; --accent: #2f6fed; --accent-bg: #eaf1ff;
  --mono-bg: #f1f2f5; --code: #1b1e23;
}
@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) {
    --bg: #14161a; --panel: #1c1f26; --text: #e7e9ee; --muted: #9aa1ad;
    --border: #2b2f38; --accent: #6a9bff; --accent-bg: #1f2b45;
    --mono-bg: #23262e; --code: #d9dce3;
  }
}
:root[data-theme="dark"] {
  --bg: #14161a; --panel: #1c1f26; --text: #e7e9ee; --muted: #9aa1ad;
  --border: #2b2f38; --accent: #6a9bff; --accent-bg: #1f2b45;
  --mono-bg: #23262e; --code: #d9dce3;
}
* { box-sizing: border-box; }
body {
  margin: 0; height: 100vh; display: flex; flex-direction: column; overflow: hidden;
  background: var(--bg); color: var(--text); font: 14px/1.5 -apple-system, "Segoe UI", Roboto, sans-serif;
}
a { color: var(--accent); }
header.top {
  flex: 0 0 auto; max-height: 40vh; overflow-y: auto; background: var(--panel);
  border-bottom: 1px solid var(--border); padding: 14px 20px;
}
header.top h1 { margin: 0 0 6px; font-size: 18px; }
.summary-grid {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
  gap: 6px 20px; font-size: 13px; color: var(--muted); max-width: 1100px;
}
.summary-grid b { color: var(--text); }
#search {
  margin-top: 10px; width: 100%; max-width: 420px; padding: 8px 10px;
  border-radius: 6px; border: 1px solid var(--border); background: var(--mono-bg);
  color: var(--text); font-size: 13px;
}
.layout { display: flex; flex: 1; min-height: 0; }
nav.index {
  width: 260px; flex: 0 0 260px; overflow-y: auto; padding: 16px;
  border-right: 1px solid var(--border);
}
nav.index a { display: block; padding: 3px 0; color: var(--text); text-decoration: none; font-size: 13px; }
nav.index a:hover { color: var(--accent); }
nav.index .count { color: var(--muted); font-size: 11px; }
main { flex: 1; overflow-y: auto; padding: 16px 24px 60px; min-width: 0; }
.struct {
  background: var(--panel); border: 1px solid var(--border); border-radius: 8px;
  padding: 14px 18px; margin-bottom: 14px;
}
.struct h3 { margin: 0 0 8px; font-size: 15px; }
.struct h3 .meta { color: var(--muted); font-weight: normal; font-size: 12px; margin-left: 8px; }
table.fields { width: 100%; border-collapse: collapse; font-size: 13px; }
table.fields tr { border-top: 1px solid var(--border); }
table.fields tr:first-child { border-top: none; }
table.fields td { padding: 5px 6px; vertical-align: top; }
table.fields td.label { color: var(--muted); width: 260px; white-space: nowrap; }
table.fields td.value { word-break: break-word; }
details { margin-top: 8px; }
details summary { cursor: pointer; color: var(--muted); font-size: 12px; }
pre.hex {
  background: var(--mono-bg); color: var(--code); padding: 8px 10px;
  border-radius: 6px; overflow-x: auto; font-size: 12px; margin: 6px 0 0;
}
.type-heading { margin: 26px 0 10px; font-size: 13px; text-transform: uppercase;
  letter-spacing: .04em; color: var(--muted); }
.badge {
  display: inline-block; background: var(--accent-bg); color: var(--accent);
  border-radius: 4px; padding: 1px 6px; font-size: 11px; margin-left: 6px;
}
.hidden { display: none !important; }
@media print {
  body { display: block; height: auto; overflow: visible; }
  header.top { max-height: none; }
  main { overflow: visible; }
  nav.index { display: none; }
}
footer { color: var(--muted); font-size: 12px; padding: 20px 0 0; }
"""

JS = """
const search = document.getElementById('search');
search.addEventListener('input', () => {
  const q = search.value.trim().toLowerCase();
  document.querySelectorAll('.struct').forEach(el => {
    const hit = !q || el.dataset.search.includes(q);
    el.classList.toggle('hidden', !hit);
  });
  document.querySelectorAll('.type-heading').forEach(h => {
    let n = h.nextElementSibling, any = false;
    while (n && !n.classList.contains('type-heading')) {
      if (n.classList.contains('struct') && !n.classList.contains('hidden')) any = true;
      n = n.nextElementSibling;
    }
    h.classList.toggle('hidden', !any);
  });
});
"""


def _e(value) -> str:
    return html.escape(str(value), quote=True)


def _find_first(decoded: list, type_id: int) -> DecodedStructure | None:
    for d in decoded:
        if d.raw.type == type_id:
            return d
    return None


def _field_lookup(d: DecodedStructure | None, label: str) -> str:
    if d is None:
        return "N/A"
    for lbl, val in d.fields:
        if lbl == label:
            return val
    return "N/A"


def build_report(decoded: list[DecodedStructure], raw: RawSmbios, source_label: str) -> str:
    sys_info = _find_first(decoded, 1)
    bios_info = _find_first(decoded, 0)

    by_type: dict[int, list[DecodedStructure]] = {}
    for d in decoded:
        by_type.setdefault(d.raw.type, []).append(d)

    generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        hostname = socket.gethostname()
    except OSError:
        hostname = "unknown"

    summary_items = [
        ("SMBIOS Version", f"{raw.major_version}.{raw.minor_version} (DMI rev {raw.dmi_revision})"),
        ("Structures Found", str(len(decoded))),
        ("Structure Types Present", str(len(by_type))),
        ("Manufacturer", _field_lookup(sys_info, "Manufacturer")),
        ("Product Name", _field_lookup(sys_info, "Product Name")),
        ("Serial Number", _field_lookup(sys_info, "Serial Number")),
        ("UUID", _field_lookup(sys_info, "UUID")),
        ("BIOS Version", _field_lookup(bios_info, "BIOS Version")),
        ("BIOS Release Date", _field_lookup(bios_info, "BIOS Release Date")),
        ("Host", hostname),
        ("Source", source_label),
        ("Generated", generated),
    ]
    summary_html = "".join(
        f'<div><b>{_e(label)}</b><br>{_e(value)}</div>' for label, value in summary_items
    )

    nav_html = []
    for t in sorted(by_type):
        nav_html.append(
            f'<a href="#type-{t}">{_e(type_name(t))} <span class="count">({len(by_type[t])})</span></a>'
        )

    body_html = []
    for t in sorted(by_type):
        body_html.append(f'<h2 class="type-heading" id="type-{t}">{_e(type_name(t))} &mdash; Type {t}</h2>')
        for d in by_type[t]:
            search_blob = " ".join(
                [type_name(t), str(t), f"0x{d.raw.handle:04X}"]
                + [f"{lbl} {val}" for lbl, val in d.fields]
                + d.raw.strings
            ).lower()
            rows = "".join(
                f'<tr><td class="label">{_e(lbl)}</td><td class="value">{_e(val)}</td></tr>'
                for lbl, val in d.fields
            )
            hexdump = d.raw.formatted.hex(" ").upper()
            strings_block = ""
            if d.raw.strings:
                strings_block = "<br>".join(
                    f"#{i}: {_e(s)}" for i, s in enumerate(d.raw.strings, start=1)
                )
            body_html.append(f"""
<div class="struct" data-search="{_e(search_blob)}">
  <h3>{_e(type_name(t))}<span class="meta">Handle 0x{d.raw.handle:04X} &middot; Length {d.raw.length} bytes &middot; Offset 0x{d.raw.offset:04X}</span></h3>
  <table class="fields">{rows}</table>
  <details>
    <summary>Raw formatted area &amp; string table</summary>
    <pre class="hex">{_e(hexdump)}</pre>
    {f'<div style="margin-top:6px;font-size:12px;color:var(--muted)">{strings_block}</div>' if strings_block else ''}
  </details>
</div>
""")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SMBIOS Report - {_e(_field_lookup(sys_info, "Product Name"))}</title>
<style>{CSS}</style>
</head>
<body>
<header class="top">
  <h1>SMBIOS Crawler Report</h1>
  <div class="summary-grid">{summary_html}</div>
  <input id="search" type="text" placeholder="Filter structures (type, handle, field, value)...">
</header>
<div class="layout">
  <nav class="index">{"".join(nav_html)}</nav>
  <main>{"".join(body_html)}
  <footer>Generated by SMBIOS Crawler on {_e(generated)} from {_e(source_label)}.</footer>
  </main>
</div>
<script>{JS}</script>
</body>
</html>
"""
