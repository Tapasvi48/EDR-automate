"""Release gate for the single-document preview. Read files only; never run JS."""
import argparse
from hashlib import sha256
from html.parser import HTMLParser
from pathlib import Path, PurePosixPath
import re


class ScriptList(HTMLParser):
    """Only the script tags and release marker of the packaging format."""
    def __init__(self, source):
        super().__init__(convert_charrefs=False)
        self.scripts = []
        self.markers = []
        self._body = None
        self.feed(source)
        self.close()
        if self._body is not None:
            raise ValueError("Unterminated script")

    def handle_starttag(self, tag, attrs):
        if tag == "meta" and dict(attrs).get("name") == "easm-preview-source":
            self.markers.append(dict(attrs).get("content"))
        if tag == "script":
            self._body = []
            self.scripts.append((attrs, self._body))

    def handle_data(self, data):
        if self._body is not None:
            self._body.append(data)

    def handle_endtag(self, tag):
        if tag == "script":
            self._body = None


def packed_script(source):
    # build_preview.py escapes closing tag literals before embedding JS, then
    # strips trailing whitespace from every line of the complete document.
    escaped = re.sub(r"</script", lambda m: m[0].replace("/", r"\/"), source, flags=re.I)
    return "\n" + trimmed_lines(escaped) + "\n"


def trimmed_lines(text):
    return "\n".join(line.rstrip() for line in text.split("\n"))


def verify(dist, shell, source_commit):
    if not re.fullmatch(r"[a-f0-9]{40}", source_commit):
        raise ValueError("Expected the full source commit SHA")
    packaged = (dist / "index.html").read_bytes()
    actual = ScriptList(packaged.decode("utf-8"))
    template = ScriptList(shell.read_text(encoding="utf-8"))
    if not template.scripts or len(template.scripts) != len(actual.scripts):
        raise ValueError("Script count differs from preview shell or is zero")
    if actual.markers != [source_commit] or template.markers != [source_commit]:
        raise ValueError("Preview source marker is missing, duplicated, or stale")
    for i, ((attrs, shell_body), (inline_attrs, inline_body)) in enumerate(
            zip(template.scripts, actual.scripts), 1):
        if inline_attrs:
            raise ValueError(f"Unexpected attributes or external script in packed script {i}")
        label = f"inline block {i}"
        if attrs:
            if len(attrs) != 1 or attrs[0][0] != "src":
                raise ValueError(f"Unexpected shell script attributes at {i}")
            src = attrs[0][1] or ""
            if not re.fullmatch(r"/static/[\w./-]+\.js", src) or ".." in PurePosixPath(src).parts:
                raise ValueError(f"Unexpected local script path in shell at {i}")
            label = src
            src_path = (dist / src.lstrip("/")).resolve()
            if not src_path.is_relative_to((dist / "static").resolve()):
                raise ValueError(f"Script outside static directory at {i}")
            expected = packed_script(src_path.read_text(encoding="utf-8"))
        else:
            # The closing tag follows the final line, so its indent survives.
            lines = "".join(shell_body).split("\n")
            expected = "\n".join([*(line.rstrip() for line in lines[:-1]), lines[-1]])
        if "".join(inline_body) != expected:
            raise ValueError(f"Packed script {i} differs from {label}")
    return sha256(packaged).hexdigest()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dist", type=Path, help="staged dist/ containing index.html and static/")
    parser.add_argument("shell", type=Path, help="reviewed source preview-shell.html")
    parser.add_argument("source_commit", help="full source SHA used to build the preview")
    args = parser.parse_args()
    try:
        print("Verified inline scripts and source marker; index.html SHA256:",
              verify(args.dist, args.shell, args.source_commit))
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Preview not verified: {exc}\n")
