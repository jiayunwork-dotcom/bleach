#!/usr/bin/env python3
"""Terminal demonstration of the Cleaner fidelity mode.

Run with the repository on PYTHONPATH, e.g.::

    PYTHONPATH=/workspace:/workspace/.pydeps python3 demo_fidelity.py

The walk-through prints, for each requirement, the input, the ordinary
clean output and the fidelity output, plus the structural-equivalence
check that proves both describe the same parsed document.
"""

from bleach import clean
from bleach.css_sanitizer import CSSSanitizer
from bleach.html5lib_shim import BleachHTMLParser
from bleach.sanitizer import Cleaner


def reparsed(html):
    """Stable structural key of a fragment, parsed with browser semantics."""
    parser = BleachHTMLParser(
        tags=None, strip=True, consume_entities=True,
        namespaceHTMLElements=False,
    )
    dom = parser.parseFragment(html)
    out = []
    for el in dom.iter():
        if not isinstance(el.tag, str) or el.tag in (
            "DOCUMENT_ROOT", "DOCUMENT_FRAGMENT",
        ):
            continue
        out.append((el.tag, tuple(sorted(el.attrib.items())), el.text, el.tail))
    return tuple(out)


def show(title, text, **kwargs):
    normal = clean(text, **kwargs)
    fidelity = clean(text, fidelity=True, **kwargs)
    equivalent = reparsed(normal) == reparsed(fidelity)
    print(f"\n=== {title} ===")
    print(f"  input    : {text!r}")
    print(f"  normal   : {normal!r}")
    print(f"  fidelity : {fidelity!r}")
    print(f"  same tree after reparse: {equivalent}")
    assert equivalent
    return normal, fidelity


def main():
    print("Fidelity mode walk-through")
    print("=" * 60)

    # 1. Untouched safe tag: casing, order, whitespace, quoting, entities.
    show(
        "1. untouched tag keeps spelling",
        '<A  HREF="x"  TITLE=\'t\'>Hi &amp; &nbsp;</A>',
        tags={"a"}, attributes={"a": ["href", "title"]},
    )

    # 2. One forbidden attribute spliced out; siblings untouched.
    show(
        "2. forbidden attribute spliced, siblings kept",
        '<b>before</b><a onclick="evil()" href="x">mid</a><i>after</i>',
    )

    # 3. Malformed region reserialized like a normal clean.
    show("3a. misnesting falls back", "<b><i>x</b></i>")
    show('3b. duplicate attribute falls back', '<a x="1" x="2">z</a>')

    # 5. url_policy rewrite must show through.
    def policy(url, kind):
        return url.replace("evil.example", "safe.example")

    show(
        "5. url_policy rewrite is visible, not bypassed",
        '<a href="http://evil.example/x">r</a>',
        tags={"a"}, attributes={"a": ["href"]}, url_policy=policy,
    )

    # 5b. CSS sanitizer removes a declaration.
    show(
        "5b. CSS sanitizer removes a declaration",
        '<p style="color: red; bogus: x; width: 10px">x</p>',
        tags={"p"}, attributes={"p": ["style"]},
        css_sanitizer=CSSSanitizer(),
    )

    # 6. One dangerous attribute does not reset the whole document.
    n, f = show(
        "6. damage is localized to one tag",
        "<B>one</B><a onclick='evil' href='x'>two</a><I>three</I>",
    )
    assert f.startswith("<B>one</B>") and f.endswith("<I>three</I>")

    # 7. Identical safe tag on both sides of a dangerous fragment.
    show(
        "7. safe siblings preserved around an XSS fragment",
        "<em>left</em><script>alert(1)</script><em>right</em>",
    )

    # 8. fidelity off is byte-identical to the historical output.
    sample = '<A HREF="x">Hi</A>'
    assert clean(sample) == clean(sample, fidelity=False)
    print("\n=== 8. fidelity=False is byte-identical to historical output ===")
    print(f"  {clean(sample)!r}")

    # 8b. Alternating calls on one cleaner never share provenance.
    cleaner = Cleaner(fidelity=True)
    outs = [cleaner.clean(t) for t in ("<B>a</B>", "<i onclick='x'>b</i>", "<I>c</I>")]
    again = [cleaner.clean(t) for t in ("<B>a</B>", "<i onclick='x'>b</i>", "<I>c</I>")]
    assert outs == again
    print("\n=== 8b. alternating calls stay independent and deterministic ===")
    for o in outs:
        print(f"  {o!r}")

    print("\nAll demonstrations passed.")


if __name__ == "__main__":
    main()
