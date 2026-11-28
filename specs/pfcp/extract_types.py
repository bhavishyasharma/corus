#!/usr/bin/env python3
"""Extract the PFCP message types (Table 7.3-1) and IE types (Table 8.1.2-1)
of TS 29.244 into TSVs.

Input: the specification as HTML, made on macOS with
    textutil -convert html -output 29244.html 29244-j60.docx
Output: <out>/ts29244-j60-messages.tsv and <out>/ts29244-j60-ies.tsv
    python3 specs/pfcp/extract_types.py 29244.html specs/pfcp
"""
import html.parser
import re
import sys


def clean(text):
    return " ".join(text.replace("\xa0", " ").split())


class Doc(html.parser.HTMLParser):
    """Paragraphs and top-level tables, in document order."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.items, self.depth = [], 0
        self.rows = self.row = self.cell = self.para = None

    def handle_starttag(self, tag, attrs):
        if tag == "table":
            self.depth += 1
            if self.depth == 1:
                self.rows = []
        elif self.depth == 1 and tag == "tr":
            self.row = []
        elif self.depth == 1 and tag in ("td", "th"):
            self.cell = []
        elif self.depth == 0 and tag == "p":
            self.para = []

    def handle_endtag(self, tag):
        if tag == "table":
            if self.depth == 1 and self.rows is not None:
                self.items.append(("table", self.rows))
                self.rows = None
            self.depth -= 1
        elif self.depth == 1 and tag in ("td", "th") and self.cell is not None and self.row is not None:
            self.row.append(clean(" ".join(self.cell)))
            self.cell = None
        elif self.depth == 1 and tag == "tr" and self.row is not None and self.rows is not None:
            self.rows.append(self.row)
            self.row = None
        elif self.depth == 0 and tag == "p" and self.para is not None:
            self.items.append(("p", clean("".join(self.para))))
            self.para = None

    def handle_data(self, data):
        if self.cell is not None:
            self.cell.append(data)
        elif self.para is not None:
            self.para.append(data)


doc = Doc()
doc.feed(open(sys.argv[1], encoding="utf-8", errors="replace").read())
out = sys.argv[2]


def table_after(caption):
    seen = False
    for kind, value in doc.items:
        if kind == "p" and value.startswith(caption):
            seen = True
        elif kind == "table" and seen:
            return value
    raise SystemExit(f"no table after {caption!r}")


def values(cell):
    """A value or range ('1', '3 to 4', '180-255') as a list of ints."""
    m = re.fullmatch(r"(\d+)(?:\s*(?:to|-)\s*(\d+))?", cell)
    if not m:
        return []
    lo, hi = int(m.group(1)), int(m.group(2) or m.group(1))
    return list(range(lo, hi + 1)) if hi - lo < 4 else []


with open(f"{out}/ts29244-j60-messages.tsv", "w") as f:
    f.write("type\tname\n")
    for row in table_after("Table 7.3-1: Message Types"):
        if len(row) >= 2:
            for v in values(row[0]):
                name = row[1]
                if name and not name.lower().startswith(("spare", "reserved", "for future")):
                    f.write(f"{v}\t{name}\n")

with open(f"{out}/ts29244-j60-ies.tsv", "w") as f:
    f.write("type\tname\treference\n")
    for row in table_after("Table 8.1.2-1: Information Element Types"):
        if len(row) >= 2:
            for v in values(row[0]):
                name = row[1]
                ref = row[2] if len(row) > 2 else ""
                if name and not name.lower().startswith(("spare", "reserved", "for future")):
                    f.write(f"{v}\t{name}\t{ref}\n")
