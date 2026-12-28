"""Compare the shared website templates to the approved CTI Butler checkout supplied as argv[1]."""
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


def homepage(root):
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

def shared_files(reference):
    yield from ("404.html", "assets/css/app.css", "assets/css/agents.css",
                "assets/css/screen.scss", "assets/js/product-videos.js", "assets/js/plan-picker.js")
    for folder in ("_layouts", "_includes", "_sass"):
        for file in sorted((reference / folder).rglob("*")):
            if file.is_file() and file.name != "structured-data.html":
                yield str(file.relative_to(reference))


def normalized(root, name):
    text = (root / name).read_text()
    # Only product colour values vary. Keep token names, breakpoints and selectors.
    if name == "assets/css/app.css":
        text = re.sub(r"^(  --(?:product-field-ink|primary-fill|primary-ink|primary-hover|field-hover):) [^;]+;",
                      r"\1 COLOR;", text, flags=re.M)
    elif name == "_sass/variables.scss":
        text = re.sub(r"^(\$(?:brand-color|secondary-brand-color|pricing-fill|pricing-ink):) [^;]+;",
                      r"\1 COLOR;", text, flags=re.M)
    elif name == "assets/css/screen.scss" and (root / "CNAME").read_text().strip() == "www.siemrules.com":
        text = text.replace('@import "register-interest";\n', '')
    return text.splitlines()


def compare(name, expected, actual):
    if expected == actual:
        return True
    print("\n".join(unified_diff(expected, actual, "approved template", name, lineterm="")))
    return False


def main(reference):
    site = Path(".")
    expected = dict(homepage(reference))
    ok = True
    for name, actual in homepage(site):
        key = "feature row 1" if name.startswith("feature row") else name
        ok &= compare(name, expected[key], actual)
    for name in shared_files(reference):
        ok &= compare(name, normalized(reference, name), normalized(site, name))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1])))
