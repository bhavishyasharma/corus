#!/usr/bin/env python3
"""Extract the message content tables of TS 24.501 (clause 8) into a TSV.

Input: the specification as HTML, made on macOS with
    textutil -convert html -output 24501.html 24501-j80.docx
(HTML keeps table cells apart; a plain text dump does not when a cell holds
more than one paragraph.)

Output (stdout): one row per information element:
    clause  message  iei  ie  type  reference  presence  format  length

Run when moving to a new version of TS 24.501, then regenerate
crates/nas/src/ie_tables.rs with gen_ie_tables.py.
"""
import html.parser
import re
import sys

CAPTION = re.compile(r"^Table (8\.[23]\.[0-9.]+): (.+) message content$")
HEADER = ["IEI", "Information Element", "Type/Reference", "Presence", "Format", "Length"]


def clean(text):
    return " ".join(text.replace("\xa0", " ").split())


class Doc(html.parser.HTMLParser):
    """The document as a sequence of paragraphs (outside tables) and tables."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.items = []  # ("p", text) or ("table", rows)
        self.depth = 0  # table nesting
        self.rows = None
        self.row = None
        self.cell = None
        self.para = None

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

print("clause\tmessage\tiei\tie\ttype\treference\tpresence\tformat\tlength")
caption = None
for kind, value in doc.items:
    if kind == "p":
        m = CAPTION.match(value)
        if m:
            caption = (m.group(1), m.group(2).strip())
        elif value:
            caption = caption if caption and not value.startswith(("8.", "9.")) else None
        continue
    rows = value
    if caption is None or not rows or rows[0] != HEADER:
        continue
    clause, message = caption
    caption = None
    for r in rows[1:]:
        if len(r) != 6:
            raise SystemExit(f"{clause} {message}: unexpected row {r}")
        iei, ie, typeref, presence, fmt, length = r
        # Type/Reference holds the type name followed by its clause.
        m = re.fullmatch(r"(.*?)\s*((?:9|10)\.[0-9A-Z.]+)", typeref)
        type_name, reference = (m.group(1), m.group(2)) if m else (typeref, "")
        print("\t".join([clause, message, iei, ie, type_name, reference, presence, fmt, length]))
