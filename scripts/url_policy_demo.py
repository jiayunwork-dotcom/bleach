#!/usr/bin/env python3
"""Terminal demonstration of Bleach's ``url_policy`` capability.

Run from the repository root with::

    python3 scripts/url_policy_demo.py

It walks through every requirement of the feature: one callable decides
the fate of URLs in HTML attributes, CSS ``url()`` and generated links,
with decoded input, callback ordering, injection-safe rewrites and full
backward compatibility.

All input is inline literals (no external/untrusted files are read), so
isolated mode is not required.
"""

import os
import sys

# Make the in-tree bleach importable when the script is run directly.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import bleach  # noqa: E402
from bleach.css_sanitizer import CSSSanitizer  # noqa: E402
from bleach.linkifier import Linker, LinkifyFilter  # noqa: E402
from bleach.sanitizer import Cleaner  # noqa: E402
from bleach.url_policy import CSS_URL, HTML_ATTRIBUTE, LINK  # noqa: E402


def heading(number, title):
    print()
    print("=" * 72)
    print(f" {number}. {title}")
    print("=" * 72)


def show(label, value):
    print(f"  {label:<22}{value!r}")


def main():
    # A single policy used for most demonstrations: it logs what it saw,
    # rewrites "old" hosts and rejects anything mentioning "evil".
    decisions = []

    def policy(url, kind):
        kind_name = {
            HTML_ATTRIBUTE: "HTML attr",
            CSS_URL: "CSS url()",
            LINK: "link     ",
        }[kind]
        decisions.append((kind_name, url))
        if "evil" in url:
            return None
        if "old" in url:
            return url.replace("old", "new")
        return url

    # ------------------------------------------------------------------
    heading(1, "One hook, three distinguishable, decoded sources")
    # ------------------------------------------------------------------
    cleaner = Cleaner(
        tags={"a", "p"},
        attributes={"a": ["href"], "p": ["style"]},
        css_sanitizer=CSSSanitizer(allowed_css_properties=["background"]),
        filters=[LinkifyFilter],
        url_policy=policy,
    )
    cleaner.clean(
        '<p style="background: url(http://old.com/a.png)">'
        '<a href="http://ex&#x61;mple.com/b">t</a> http://old.org/c</p>'
    )
    for kind_name, url in decisions:
        print(f"  kind={kind_name}  decoded_url={url}")
    # Three kinds are exercised; the existing href is seen twice--once as
    # an HTML attribute, once more as a link after the linkify callbacks.
    assert {kind for kind, _ in decisions} == {
        "HTML attr",
        "CSS url()",
        "link     ",
    }
    decisions.clear()

    # ------------------------------------------------------------------
    heading(2, "HTML URI attributes: entity-decoded, reject drops attr")
    # ------------------------------------------------------------------
    attr_cleaner = Cleaner(
        tags={"a"}, attributes={"a": ["href", "title"]}, url_policy=policy
    )
    show(
        "entity-encoded input",
        attr_cleaner.clean('<a href="http://&#x65;vil.com/x" title="t">x</a>'),
    )
    show(
        "rewritten output",
        attr_cleaner.clean('<a href="http://old.com/x">x</a>'),
    )

    def to_javascript(url, kind):
        return "javascript:alert(1)"

    strict_cleaner = Cleaner(
        tags={"a"}, attributes={"a": ["href"]}, url_policy=to_javascript
    )
    show(
        "dangerous rewrite dropped",
        strict_cleaner.clean('<a href="http://ok.com/x">x</a>'),
    )

    # ------------------------------------------------------------------
    heading(3, "CSS: every url() checked; one reject kills declaration")
    # ------------------------------------------------------------------
    css_cleaner = Cleaner(
        tags={"p"},
        attributes={"p": ["style"]},
        css_sanitizer=CSSSanitizer(
            allowed_css_properties=["background", "color", "cursor"]
        ),
        url_policy=policy,
    )
    show(
        "siblings kept",
        css_cleaner.clean(
            '<p style="color: red; background: url(http://evil.com/x); '
            'cursor: default">t</p>'
        ),
    )
    show(
        "quoted+escaped rewrite",
        css_cleaner.clean("<p style='background: url(\"http://ol\\64 .com/x\")'>t</p>"),
    )
    show(
        "nested var() rejected",
        css_cleaner.clean('<p style="background: url(var(--x))">t</p>'),
    )

    # ------------------------------------------------------------------
    heading(4, "Links: policy runs AFTER callbacks; reject keeps content")
    # ------------------------------------------------------------------

    def gatekeeper(attrs, new=False):
        key = (None, "href")
        if key in attrs:
            attrs[key] = "http://gate.com/?to=" + attrs[key]
        return attrs

    linker = Linker(callbacks=[gatekeeper], url_policy=policy)
    show(
        "callback then policy",
        linker.linkify('<a href="http://old.com/x"><b>bold</b> text</a>'),
    )
    reject_linker = Linker(url_policy=lambda url, kind: None)
    show(
        "rejected, children kept",
        reject_linker.linkify('<a href="http://evil.com/x"><b>bold</b> text</a>'),
    )
    mail_linker = Linker(parse_email=True, url_policy=policy)
    show("email rejected", mail_linker.linkify("mail jim@evil.com now"))

    # ------------------------------------------------------------------
    heading(5, "Single Cleaner policy spans all layers")
    # ------------------------------------------------------------------
    combined = Cleaner(
        tags={"a", "p"},
        attributes={"a": ["href"], "p": ["style"]},
        css_sanitizer=CSSSanitizer(allowed_css_properties=["background"]),
        filters=[LinkifyFilter],
        url_policy=policy,
    )
    sample = (
        '<p style="background: url(http://old.com/a.png)">'
        '<a href="http://evil.com/drop">link</a> '
        "and http://old.org/auto</p>"
    )
    show("input", sample)
    show("output", combined.clean(sample))
    print(
        "  note: the sanitizer drops the evil href (the allowed <a> shell and\n"
        "        its text survive); a standalone Linker would unwrap fully."
    )

    # ------------------------------------------------------------------
    heading(6, "Hostile policy returns stay one inert URL")
    # ------------------------------------------------------------------
    hostile_html = 'http://x.com/" onclick="alert(1)'
    safe_cleaner = Cleaner(
        tags={"a"},
        attributes={"a": ["href"]},
        url_policy=lambda url, kind: hostile_html,
    )
    rendered = safe_cleaner.clean('<a href="http://original.test/">z</a>')
    show("attribute injection attempt", rendered)
    # Browser-semantics reparse must recover the exact return value.
    from bleach._vendor.html5lib import HTMLParser, getTreeWalker

    dom = HTMLParser(namespaceHTMLElements=False).parseFragment(rendered)
    reparsed = next(
        token["data"][(None, "href")]
        for token in getTreeWalker("etree")(dom)
        if token.get("name") == "a"
    )
    print(f"  browser reparse equals policy return: {reparsed == hostile_html}")

    hostile_css = 'http://x/a");} body {content: "pwned'
    css_san = CSSSanitizer(
        allowed_css_properties=["background"],
        url_policy=lambda url, kind: hostile_css,
    )
    show("css injection attempt", css_san.sanitize_css("background: url(http://o)"))

    # ------------------------------------------------------------------
    heading(7, "Shared CSSSanitizer never crosses Cleaner policies")
    # ------------------------------------------------------------------
    shared = CSSSanitizer(allowed_css_properties=["background"])
    one = Cleaner(
        tags={"p"},
        attributes={"p": ["style"]},
        css_sanitizer=shared,
        url_policy=lambda url, kind: url.replace("a.com", "one.com"),
    )
    two = Cleaner(
        tags={"p"},
        attributes={"p": ["style"]},
        css_sanitizer=shared,
        url_policy=lambda url, kind: url.replace("b.com", "two.com"),
    )
    style_a = '<p style="background: url(http://a.com/x)">t</p>'
    style_b = '<p style="background: url(http://b.com/y)">t</p>'
    show("cleaner one on a.com", one.clean(style_a))
    show("cleaner two on a.com", two.clean(style_a))
    show("cleaner one on b.com", one.clean(style_b))
    show("cleaner two on b.com", two.clean(style_b))
    print(f"  shared sanitizer stays policy-free: {shared.url_policy is None}")

    # ------------------------------------------------------------------
    heading(8, "No url_policy => byte-identical historical behavior")
    # ------------------------------------------------------------------
    legacy_samples = [
        '<a href="http://example.com/a&amp;b">x</a>',
        '<a href="javascript:alert(1)">x</a>',
        "see http://example.com now",
    ]
    for sample in legacy_samples:
        if sample.startswith("see"):
            without = bleach.linkify(sample)
            with_none = Linker(url_policy=None).linkify(sample)
        else:
            without = bleach.clean(sample, tags={"a"}, attributes={"a": ["href"]})
            with_none = Cleaner(
                tags={"a"},
                attributes={"a": ["href"]},
                url_policy=None,
            ).clean(sample)
        print(f"  identical={without == with_none}  output={without!r}")

    print()
    print("All demonstrations completed successfully.")


if __name__ == "__main__":
    main()
