"""Compare this homepage to the approved CTI Butler checkout supplied as argv[1]."""
from difflib import unified_diff
from html.parser import HTMLParser
from pathlib import Path
import re
import sys


class Structure(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.lines = []
        self.feed(html)
        self.close()

    def handle_starttag(self, tag, attrs):
        # Keep behaviour and layout attributes, ignoring product content and media sizes.
        variable = {"href", "src", "srcset", "alt", "aria-label", "data-video-label",
                    "data-desktop-video", "width", "height"}
        fields = [k if k in variable and (v or k == "alt") else f"{k}={v}" for k, v in sorted(attrs)]
        self.lines.append(" ".join([tag, *fields]))

    def handle_endtag(self, tag):
        self.lines.append("/" + tag)


def components(root):
    html = (root / "index.html").read_text()
    # Feature copy can include extra paragraphs, links and emphasis.
    html = re.sub(r'(<h3\b[^>]*>).*?</h3>\s*(?:<p>.*?</p>\s*)+',
                  r'\1</h3><p></p>', html, flags=re.S)
    parts = re.split(r'(<section>.*?</section>)', html, flags=re.S)
    yield "hero, demo and closing action", Structure("".join(parts[::2])).lines
    if len(parts) < 3:
        raise SystemExit("Missing homepage feature rows")
    for i, row in enumerate(parts[1::2], 1):
        yield f"feature row {i}", Structure(row).lines
    css = (root / "assets/css/app.css").read_text()
    start = css.index(".homepage-hero {")
    end = css.index("header .site-nav.compact-nav", start)
    yield "responsive homepage CSS", css[start:end].strip().splitlines()
    yield "video behaviour", (root / "assets/js/product-videos.js").read_text().splitlines()


reference = dict(components(Path(sys.argv[1])))
failed = False
for name, actual in components(Path(".")):
    expected = reference["feature row 1" if name.startswith("feature row") else name]
    if expected != actual:
        failed = True
        print("\n".join(unified_diff(expected, actual, "approved template", name, lineterm="")))
if "assets/js/product-videos.js" not in Path("_layouts/default.html").read_text():
    raise SystemExit("Missing product video script in default layout")
sys.exit(int(failed))
