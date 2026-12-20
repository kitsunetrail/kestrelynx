"""Check the static GitHub App registration pages in deploy/github-app.

Usage: python scripts/check_github_app_pages.py [deploy/github-app]
Every inline script and style must be listed by SHA-256 in the page's
Content-Security-Policy, and the policy must be the one the page is meant to
have. The start and callback pages must not load anything at all, whatever the
form of the URL, and no page may use inline event handlers.
"""

import base64
from html.parser import HTMLParser
import hashlib
from pathlib import Path
import re
import sys

PAGES = ("start", "callback", "installed")
STRICT_PAGES = ("start", "callback")

# What each page may add to the common policy: default-src 'none' and
# base-uri 'none', hashes for its own script and style, and these values.
EXPECTED = {
    "start": {"form-action": ["https://github.com"], "script-extra": [], "connect-src": None},
    "callback": {"form-action": ["'none'"], "script-extra": [], "connect-src": None},
    "installed": {
        "form-action": ["'none'"],
        "script-extra": ["https://static.cloudflareinsights.com"],
        "connect-src": ["https://cloudflareinsights.com"],
    },
}

ALLOWED_DIRECTIVES = {
    "start": {"default-src", "base-uri", "script-src", "style-src", "form-action"},
    "callback": {"default-src", "base-uri", "script-src", "style-src", "form-action"},
    "installed": {"default-src", "base-uri", "script-src", "style-src", "form-action", "connect-src"},
}

BEACON_SRC = "https://static.cloudflareinsights.com/beacon.min.js"
SITE_TEMPLATE = Path(__file__).resolve().parent.parent / "overrides" / "main.html"
SITE_BEACON = re.compile(r"""<script\b[^>]*\bdata-cf-beacon='([^']*)'""", re.DOTALL)

LOADING_TAGS =("img", "iframe", "object", "embed", "video", "audio", "source")
HASH = re.compile(r"^'sha256-[A-Za-z0-9+/]{43}='$")
CSS_LOAD = re.compile(r"@import|url\s*\(", re.IGNORECASE)


class PageParts(HTMLParser):
    def __init__(self, html):
        super().__init__(convert_charrefs=False)
        self.count = 0
        self.policies = []  # (position, content)
        self.metas = []  # attributes of the <meta> tags inside <head>
        self.stray_metas = 0  # <meta> tags outside <head>
        self.in_head = False
        self.scripts = []  # attributes of every <script> that has a src
        self.first_code = None  # position of the first <script> or <style>
        self.inline = {"script": [], "style": []}
        self.loads = []
        self.handlers = []
        self._open = None
        self._text = []
        self.feed(html)
        self.close()

    def handle_starttag(self, tag, attrs):
        self.count += 1
        attrs = dict(attrs)
        if tag == "head":
            self.in_head = True
        if tag == "meta":
            if not self.in_head:
                self.stray_metas += 1
            elif (attrs.get("http-equiv") or "").lower() == "content-security-policy":
                self.policies.append((self.count, attrs.get("content", "")))
            else:
                self.metas.append(attrs)
        if tag == "script" and "src" in attrs:
            self.scripts.append(attrs)
        if tag in ("script", "style") and self.first_code is None:
            self.first_code = self.count
        for name in attrs:
            if name.startswith("on"):
                self.handlers.append(f"{tag} {name}")
        if tag in LOADING_TAGS:
            self.loads.append(f"<{tag}>")
        if tag == "script" and "src" in attrs:
            self.loads.append(f"<script src={attrs['src']!r}>")
        if tag == "link" and "href" in attrs:
            self.loads.append(f"<link href={attrs['href']!r}>")
        if "srcset" in attrs:
            self.loads.append(f"<{tag} srcset>")
        if tag in self.inline and "src" not in attrs:
            self._open = tag
            self._text = []

    def handle_data(self, data):
        if self._open:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "head":
            self.in_head = False
        if tag == self._open:
            self.inline[tag].append("".join(self._text))
            self._open = None


def digest(text):
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode() + "'"


def directives(policy, errors, name):
    result = {}
    for part in policy.split(";"):
        words = part.split()
        if not words:
            continue
        if words[0] in result:
            errors.append(f"{name}: duplicate CSP directive {words[0]}")
        else:
            result[words[0]] = words[1:]
    return result


def check_policy(name, page, errors):
    expected = EXPECTED[name]
    if len(page.policies) != 1:
        errors.append(f"{name}: expected one Content-Security-Policy meta tag in <head>, found {len(page.policies)}")
        return
    position, content = page.policies[0]
    if page.first_code is not None and position > page.first_code:
        errors.append(f"{name}: Content-Security-Policy comes after the first <script> or <style>")
    policy = directives(content, errors, name)

    for directive in sorted(set(policy) - ALLOWED_DIRECTIVES[name]):
        errors.append(f"{name}: CSP directive not allowed: {directive}")
    for directive in ("default-src", "base-uri"):
        if policy.get(directive) != ["'none'"]:
            errors.append(f"{name}: {directive} must be 'none', found {policy.get(directive)}")
    if policy.get("form-action") != expected["form-action"]:
        errors.append(f"{name}: form-action must be {expected['form-action']}, found {policy.get('form-action')}")
    if policy.get("connect-src") != expected["connect-src"]:
        errors.append(f"{name}: connect-src must be {expected['connect-src']}, found {policy.get('connect-src')}")

    for kind in ("script", "style"):
        allowed = policy.get(f"{kind}-src")
        if allowed is None:
            errors.append(f"{name}: no {kind}-src")
            continue
        extra = expected["script-extra"] if kind == "script" else []
        for source in allowed:
            if not HASH.match(source) and source not in extra:
                errors.append(f"{name}: {kind}-src allows {source}")
        for source in extra:
            if source not in allowed:
                errors.append(f"{name}: {kind}-src is missing {source}")
        for text in page.inline[kind]:
            wanted = digest(text)
            if wanted not in allowed:
                errors.append(f"{name}: {kind}-src is missing {wanted}")


def check_meta(name, page, errors):
    for key, value in (("referrer", "no-referrer"), ("robots", "noindex")):
        found = [m for m in page.metas if (m.get("name") or "").lower() == key]
        if len(found) != 1 or (found[0].get("content") or "").lower() != value:
            errors.append(f'{name}: expected exactly one <meta name="{key}" content="{value}"> in <head>')
    if page.stray_metas:
        errors.append(f"{name}: {page.stray_metas} <meta> tag(s) outside <head>")


def site_beacon():
    match = SITE_BEACON.search(SITE_TEMPLATE.read_text(encoding="utf-8"))
    if not match:
        raise SystemExit(f"No data-cf-beacon found in {SITE_TEMPLATE}")
    return match.group(1)


def check_beacon(name, page, errors):
    if len(page.scripts) != 1:
        errors.append(f"{name}: expected exactly one external <script>, found {len(page.scripts)}")
        return
    attrs = page.scripts[0]
    if attrs.get("src") != BEACON_SRC:
        errors.append(f"{name}: the external <script> must load {BEACON_SRC}, found {attrs.get('src')}")
    if attrs.get("data-cf-beacon") != site_beacon():
        errors.append(f"{name}: data-cf-beacon differs from {SITE_TEMPLATE.name}")


def check(name, path):
    page = PageParts(path.read_text(encoding="utf-8"))
    errors = []
    check_policy(name, page, errors)
    check_meta(name, page, errors)
    if name not in STRICT_PAGES:
        check_beacon(name, page, errors)
    if name in STRICT_PAGES:
        errors += [f"{name}: loads a resource: {item}" for item in page.loads]
        for text in page.inline["style"]:
            if CSS_LOAD.search(text):
                errors.append(f"{name}: <style> uses @import or url(")
    errors += [f"{name}: inline event handler: {item}" for item in page.handlers]
    return errors


def main(root):
    errors = []
    for name in PAGES:
        path = root / name / "index.html"
        if not path.is_file():
            errors.append(f"{name}: missing {path}")
            continue
        errors += check(name, path)
    if errors:
        print("\n".join(errors))
        sys.exit(1)
    print(
        f"Verified CSP, meta tags, and inline hashes on {len(PAGES)} pages; "
        f"no external resources on {', '.join(STRICT_PAGES)}; "
        f"analytics tag on {', '.join(p for p in PAGES if p not in STRICT_PAGES)}."
    )


if __name__ == "__main__":
    main(Path(sys.argv[1] if len(sys.argv) > 1 else "deploy/github-app"))
