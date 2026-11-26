"""Tests for the optional ``url_policy`` hook.

Covers, in order:

1. the hook exists on Cleaner, CSSSanitizer, Linker and LinkifyFilter and
   receives decoded URLs with distinguishable kinds;
2. HTML URI attributes are entity-decoded for the policy, rejection drops
   the attribute and rewrites are re-checked against the protocols;
3. every CSS url() (quoted, escaped, nested) is checked and one rejection
   removes the whole declaration while sibling declarations survive;
4. the link policy runs after all callbacks for existing, auto and email
   links and rejection keeps the final text/children;
5. one policy on the Cleaner spans attributes, CSS and the linkify chain;
6. hostile policy return values cannot inject markup/declarations and
   re-parse to the very same URL;
7. a shared CSSSanitizer does not cross policies between two Cleaners;
8. without a policy the historical behavior is byte-for-byte unchanged.
"""

import pytest

from bleach._vendor.html5lib import HTMLParser, getTreeWalker
from bleach.css_sanitizer import CSSSanitizer
from bleach.linkifier import Linker, LinkifyFilter
from bleach.sanitizer import BleachSanitizerFilter, Cleaner
from bleach.url_policy import (
    CSS_URL,
    HTML_ATTRIBUTE,
    LINK,
    apply_url_policy,
    find_css_urls,
)


TAGS = {"a", "p", "b", "i", "img", "span"}
ATTRS = {
    "a": ["href", "title"],
    "p": ["style"],
    "img": ["src"],
    "span": ["style"],
}
PROTOCOLS = {"http", "https", "mailto"}


def make_cleaner(policy, **kwargs):
    kwargs.setdefault("tags", TAGS)
    kwargs.setdefault("attributes", ATTRS)
    kwargs.setdefault("protocols", PROTOCOLS)
    kwargs["url_policy"] = policy
    return Cleaner(**kwargs)


def browser_attributes(html):
    """Parse with an entity-consuming (browser-semantics) html5lib parser."""
    parser = HTMLParser(namespaceHTMLElements=False)
    dom = parser.parseFragment(html)
    result = []
    for token in getTreeWalker("etree")(dom):
        if token.get("type") in ("StartTag", "EmptyTag"):
            result.append((token.get("name"), dict(token.get("data", {}))))
    return result


def browser_href(html):
    for name, attrs in browser_attributes(html):
        if name == "a":
            return attrs.get((None, "href"))
    return None


class RecordingPolicy:
    """Records (kind, decoded-url) calls and applies a simple rule set."""

    def __init__(self, reject=(), rewrites=None):
        self.calls = []
        self.reject = tuple(reject)
        self.rewrites = rewrites or {}

    def __call__(self, url, kind):
        self.calls.append((kind, url))
        for needle in self.reject:
            if needle in url:
                return None
        for needle, replacement in self.rewrites.items():
            if needle in url:
                return url.replace(needle, replacement)
        return url


# ---------------------------------------------------------------------------
# 1. Hook surface and kind discrimination
# ---------------------------------------------------------------------------


def test_policy_kinds_are_distinct():
    assert HTML_ATTRIBUTE != CSS_URL != LINK and HTML_ATTRIBUTE != LINK


def test_cleaner_passes_decoded_html_attribute_url():
    policy = RecordingPolicy()
    cleaner = make_cleaner(policy)
    cleaner.clean('<a href="http://ex&#x61;mple.com/path">x</a>')

    assert (HTML_ATTRIBUTE, "http://example.com/path") in policy.calls


def test_css_sanitizer_passes_decoded_css_url():
    policy = RecordingPolicy()
    sanitizer = CSSSanitizer(allowed_css_properties=["background"], url_policy=policy)
    sanitizer.sanitize_css('background: url("http://ex\\61 mple.com/x")')

    assert policy.calls == [(CSS_URL, "http://example.com/x")]


def test_linker_passes_link_kind_for_all_link_sources():
    policy = RecordingPolicy()
    linker = Linker(parse_email=True, url_policy=policy)
    linker.linkify(
        'auto http://auto.com/ <a href="http://existing.com/">e</a> ' "jim@mail.org"
    )

    kinds = [kind for kind, _ in policy.calls]
    assert kinds.count(LINK) == 3
    assert all(kind == LINK for kind in kinds)
    hrefs = [url for _, url in policy.calls]
    assert "http://auto.com/" in hrefs
    assert "http://existing.com/" in hrefs
    assert "mailto:jim@mail.org" in hrefs


def test_apply_url_policy_validates_return_type():
    with pytest.raises(TypeError):
        apply_url_policy(lambda url, kind: 42, "http://x", LINK)
    assert apply_url_policy(None, "http://x", LINK) == "http://x"
    assert apply_url_policy(lambda u, k: None, "http://x", LINK) is None


# ---------------------------------------------------------------------------
# 2. HTML URI attributes
# ---------------------------------------------------------------------------


def test_html_attribute_rejection_drops_attribute_only():
    policy = RecordingPolicy(reject=("evil",))
    cleaner = make_cleaner(policy)
    out = cleaner.clean('<a href="http://evil.example/x" title="t">x</a>')
    assert out == '<a title="t">x</a>'


def test_html_attribute_entity_decoded_before_policy_decision():
    # The dangerous host is hidden behind a numeric character reference.
    policy = RecordingPolicy(reject=("evil",))
    cleaner = make_cleaner(policy)
    out = cleaner.clean('<a href="http://&#x65;vil.example/x">x</a>')
    assert "href" not in out
    assert (HTML_ATTRIBUTE, "http://evil.example/x") in policy.calls


def test_html_attribute_rewrite_is_used():
    policy = RecordingPolicy(rewrites={"old.example": "new.example"})
    cleaner = make_cleaner(policy)
    out = cleaner.clean('<a href="http://old.example/x">x</a>')
    assert out == '<a href="http://new.example/x">x</a>'


def test_rewrite_cannot_inherit_original_protocol_approval():
    # The original value is an allowed http URL; the rewrite points at a
    # disallowed protocol and must be dropped even though the original was
    # fine.
    def to_javascript(url, kind):
        return "javascript:alert(1)"

    cleaner = make_cleaner(to_javascript)
    out = cleaner.clean('<a href="http://ok.example/x">x</a>')
    assert out == "<a>x</a>"


def test_protocol_check_runs_even_when_policy_keeps_value():
    # Policy says "keep", but the protocols still reject javascript:.
    cleaner = make_cleaner(lambda url, kind: url)
    out = cleaner.clean('<a href="javascript:alert(1)">x</a>')
    assert out == "<a>x</a>"


def test_policy_runs_on_every_uri_attribute_in_set():
    policy = RecordingPolicy(reject=("evil",))
    cleaner = make_cleaner(policy)
    out = cleaner.clean(
        '<a href="http://evil.example/">a</a>'
        '<img src="http://evil.example/i.png">'
        '<img src="http://good.example/i.png">'
    )
    assert "href" not in out
    assert 'src="http://evil.example' not in out
    assert 'src="http://good.example/i.png"' in out
    assert sum(kind == HTML_ATTRIBUTE for kind, _ in policy.calls) == 3


def test_policy_sees_decoded_named_and_hex_entities():
    seen = []
    cleaner = make_cleaner(lambda url, kind: seen.append(url) or url)
    cleaner.clean('<a href="http://a.example/?x=1&amp;y=2&#33;">z</a>')
    assert seen == ["http://a.example/?x=1&y=2!"]


def test_entity_style_return_roundtrips_to_that_exact_url():
    # The policy returns text that *looks* like an entity.  It must be
    # encoded so a browser re-parse yields the literal return value, not
    # the entity's decoded form.
    def policy(url, kind):
        return "http://a.example/a&amp;b"

    cleaner = make_cleaner(policy)
    out = cleaner.clean('<a href="http://a.example/a&amp;b">z</a>')
    assert browser_href(out) == "http://a.example/a&amp;b"


def test_identity_policy_normalizes_source_entities_but_keeps_url():
    # The decoded URL is unchanged; the source entity spelling is
    # neutralized yet still resolves to the same URL in a browser.
    cleaner = make_cleaner(lambda url, kind: url)
    out = cleaner.clean('<a href="http://a.example/a&amp;b">z</a>')
    assert browser_href(out) == "http://a.example/a&b"


def test_numeric_entity_rewrite_cannot_smuggle_a_path():
    # A policy returning &#x2f; text must not have it decoded into "/" by a
    # browser re-parse.
    cleaner = make_cleaner(lambda url, kind: "http://a.example/&#x2f;evil")
    out = cleaner.clean('<a href="http://a.example/start">z</a>')
    assert browser_href(out) == "http://a.example/&#x2f;evil"
    assert browser_href(out) != "http://a.example//evil"


# ---------------------------------------------------------------------------
# 3. CSS url() handling
# ---------------------------------------------------------------------------


@pytest.fixture
def css_cleaner():
    def _make(policy, properties=("background", "color", "cursor")):
        return Cleaner(
            tags={"p"},
            attributes={"p": ["style"]},
            css_sanitizer=CSSSanitizer(allowed_css_properties=list(properties)),
            url_policy=policy,
        )

    return _make


def test_css_unquoted_url_is_checked(css_cleaner):
    policy = RecordingPolicy()
    out = css_cleaner(policy).clean(
        '<p style="background: url(http://x.example/a.png)">t</p>'
    )
    assert (CSS_URL, "http://x.example/a.png") in policy.calls
    assert "http://x.example/a.png" in out


def test_css_quoted_and_escaped_urls_are_decoded(css_cleaner):
    policy = RecordingPolicy(rewrites={"old": "new"})
    out = css_cleaner(policy).clean(
        "<p style='background: url(\"http://ol\\64 .example/a.png\")'>t</p>"
    )
    assert (CSS_URL, "http://old.example/a.png") in policy.calls
    assert "http://new.example/a.png" in out


def test_css_rejection_removes_whole_declaration_keeps_siblings(css_cleaner):
    policy = RecordingPolicy(reject=("evil",))
    out = css_cleaner(policy).clean(
        '<p style="color: red; '
        'background: url(http://evil.example/x.png); cursor: default">t</p>'
    )
    assert "background" not in out
    assert "color: red" in out
    assert "cursor: default" in out


def test_every_url_in_one_declaration_is_checked(css_cleaner):
    policy = RecordingPolicy(reject=("evil",))
    out = css_cleaner(policy).clean(
        '<p style="cursor: url(http://good.cur), url(http://evil.cur)">t</p>'
    )
    # one bad url kills the whole cursor declaration
    assert "cursor" not in out
    assert (CSS_URL, "http://good.cur") in policy.calls
    assert (CSS_URL, "http://evil.cur") in policy.calls


def test_nested_function_url_is_reached(css_cleaner):
    policy = RecordingPolicy(rewrites={"old": "new"})
    out = css_cleaner(policy).clean(
        "<p style=\"background: image-set(url('http://old.example/a') 1x)\">t</p>"
    )
    assert (CSS_URL, "http://old.example/a") in policy.calls
    assert "http://new.example/a" in out


def test_unresolvable_css_url_rejects_declaration(css_cleaner):
    policy = RecordingPolicy()
    for style in (
        "background: url(var(--x))",
        "background: url()",
        "background: url( )",
        "background: url(http://evil.example/a(b).png)",
        'background: url("")',
    ):
        out = css_cleaner(policy).clean(f'<p style="{style}">t</p>')
        assert "background" not in out, style


def test_css_rewrite_cannot_inject_another_declaration(css_cleaner):
    import tinycss2

    hostile_url = 'http://x/a");} body {content: "pwned'

    def hostile(url, kind):
        return hostile_url

    out = css_cleaner(hostile).clean(
        '<p style="background: url(http://old.example/x)">t</p>'
    )
    # The hostile text may appear literally, but only as inert content of
    # the single quoted url() token.
    attrs = dict(browser_attributes(out)[0][1])
    decls = [
        d
        for d in tinycss2.parse_declaration_list(attrs[(None, "style")])
        if d.type == "declaration"
    ]
    assert [d.lower_name for d in decls] == ["background"]
    urls, unresolvable = find_css_urls(decls[0].value)
    assert not unresolvable
    assert urls == [hostile_url]


def test_css_without_url_is_unaffected(css_cleaner):
    policy = RecordingPolicy()
    out = css_cleaner(policy).clean('<p style="color: hsl(0, 100%, 50%)">t</p>')
    assert out == '<p style="color: hsl(0, 100%, 50%);">t</p>'
    assert policy.calls == []


def test_css_rewrite_roundtrips_through_full_html_pipeline(css_cleaner):
    policy = RecordingPolicy(rewrites={"old": "new"})
    html = "<p style='background: url(\"http://old.example/a;b(c)\")'>t</p>"
    out = css_cleaner(policy).clean(html)
    # re-parse the style attribute and confirm one url with the new value
    attrs = dict(browser_attributes(out)[0][1])
    import tinycss2

    decls = tinycss2.parse_declaration_list(attrs[(None, "style")])
    urls, bad = find_css_urls(decls[0].value)
    assert not bad
    assert urls == ["http://new.example/a;b(c)"]


def test_css_rewrite_with_html_special_chars_roundtrips(css_cleaner):
    # The replacement carries characters that are special both in CSS
    # strings and HTML attributes; after the full pipeline a browser and
    # CSS parser must still recover the exact single URL.
    import tinycss2

    expected = 'http://new.example/a?x=1&y=2"<>/z'

    def policy(url, kind):
        return expected

    out = css_cleaner(policy).clean(
        "<p style='background: url(\"http://old.example/x\")'>t</p>"
    )
    attrs = dict(browser_attributes(out)[0][1])
    decls = [
        d
        for d in tinycss2.parse_declaration_list(attrs[(None, "style")])
        if d.type == "declaration"
    ]
    assert [d.lower_name for d in decls] == ["background"]
    urls, unresolvable = find_css_urls(decls[0].value)
    assert not unresolvable
    assert urls == [expected]


# ---------------------------------------------------------------------------
# 4. Link policy ordering and rejection
# ---------------------------------------------------------------------------


def test_link_policy_runs_after_callbacks():
    def callback(attrs, new=False):
        key = (None, "href")
        if key in attrs:
            attrs[key] = "http://gatekeeper.example/?to=" + attrs[key]
        return attrs

    seen = []
    linker = Linker(
        callbacks=[callback], url_policy=lambda url, kind: seen.append(url) or url
    )
    linker.linkify('<a href="http://original.example/p">x</a>')
    assert seen == ["http://gatekeeper.example/?to=http://original.example/p"]


def test_policy_rejects_callback_rewritten_target():
    def callback(attrs, new=False):
        key = (None, "href")
        if key in attrs:
            attrs[key] = attrs[key].replace("ok", "evil")
        return attrs

    linker = Linker(
        callbacks=[callback],
        url_policy=lambda url, kind: None if "evil" in url else url,
    )
    assert linker.linkify('<a href="http://ok.example/">keep text</a>') == "keep text"


def test_existing_link_rejection_keeps_child_content():
    linker = Linker(url_policy=lambda url, kind: None)
    out = linker.linkify(
        '<a href="http://evil.example/"><b>bold</b> and <i>italic</i></a>'
    )
    assert out == "<b>bold</b> and <i>italic</i>"


def test_auto_link_rejection_keeps_text():
    linker = Linker(url_policy=lambda url, kind: None)
    assert linker.linkify("see http://evil.example/ here") == (
        "see http://evil.example/ here"
    )


def test_email_link_rejection_keeps_address_text():
    linker = Linker(parse_email=True, url_policy=lambda url, kind: None)
    assert linker.linkify("mail jim@evil.example now") == "mail jim@evil.example now"


def test_email_link_rewrite_goes_through_policy():
    linker = Linker(
        parse_email=True,
        url_policy=lambda url, kind: url.replace("mailto:", "http://mail.example/"),
    )
    out = linker.linkify("jim@mail.com")
    assert 'href="http://mail.example/jim@mail.com"' in out


def test_link_rewrite_is_used():
    linker = Linker(url_policy=lambda url, kind: url.replace("old", "new"))
    out = linker.linkify("http://old.com/x")
    assert 'href="http://new.com/x"' in out


def test_linkifyfilter_accepts_url_policy_directly():
    cleaner = Cleaner(
        tags=TAGS,
        attributes=ATTRS,
        filters=[LinkifyFilter],
        url_policy=lambda url, kind: None if "evil" in url else url,
    )
    out = cleaner.clean("x http://evil.example/ y")
    assert "<a" not in out
    assert "http://evil.example/" in out


# ---------------------------------------------------------------------------
# 5. One policy spans attributes + CSS + linkify in a Cleaner
# ---------------------------------------------------------------------------


def test_single_cleaner_policy_covers_all_three_layers():
    policy = RecordingPolicy(reject=("evil",), rewrites={"old": "new"})
    cleaner = Cleaner(
        tags=TAGS,
        attributes=ATTRS,
        protocols=PROTOCOLS,
        css_sanitizer=CSSSanitizer(allowed_css_properties=["background", "color"]),
        filters=[LinkifyFilter],
        url_policy=policy,
    )
    html = (
        '<p style="color: red; background: url(http://old.com/a.png)">'
        '<a href="http://evil.com/drop">link</a> '
        "http://old.org/auto</p>"
    )
    out = cleaner.clean(html)

    kinds = {kind for kind, _ in policy.calls}
    assert kinds == {HTML_ATTRIBUTE, CSS_URL, LINK}
    # CSS rewrite applied
    assert "http://new.com/a.png" in out
    # evil existing link: the sanitizer layer drops the href attribute
    # (the allowed <a> element itself remains, text preserved), then the
    # linkifier sees an href-less anchor it cannot turn into a link.
    assert "evil.com" not in out
    assert "link" in out
    assert 'href="http://evil.com/drop"' not in out
    # auto link rewrite applied inside the generated anchor
    assert 'href="http://new.org/auto"' in out


def test_generated_link_cannot_bypass_policy():
    # The sanitizer layer has no say over links LinkifyFilter generates
    # from text; the same policy must still gate them.
    cleaner = Cleaner(
        filters=[LinkifyFilter],
        url_policy=lambda url, kind: None if "evil" in url else url,
    )
    out = cleaner.clean("go to http://evil.org/ now")
    assert "<a" not in out


# ---------------------------------------------------------------------------
# 6. Injection safety of policy return values
# ---------------------------------------------------------------------------


HOSTILE_URLS = [
    'http://x/" onclick="alert(1)',
    "http://x/' onclick='alert(1)",
    'http://x/"><img src=x onerror=alert(1)>',
    "http://x/&amp;copy=2",
    "http://x/&#x2f;evil",
    "http://x/a<b>c",
    "http://x/a>b",
    "http://x/a&b",
    "http://x/ok?x=1&y=2",
    "http://x/(parens)",
]


@pytest.mark.parametrize("hostile", HOSTILE_URLS)
def test_html_attribute_rewrite_roundtrips_exactly(hostile):
    cleaner = make_cleaner(lambda url, kind: hostile)
    out = cleaner.clean('<a href="http://original.example/">z</a>')
    attrs = browser_attributes(out)
    if not attrs:
        # Rejected outright is also safe.
        assert "<a" not in out or "href" not in out
        return
    # Exactly one tag, one href, and its browser-decoded value equals the
    # policy return verbatim.
    assert len(attrs) == 1
    assert attrs[0][0] == "a"
    assert attrs[0][1].get((None, "href")) == hostile


@pytest.mark.parametrize("hostile", HOSTILE_URLS)
def test_link_rewrite_roundtrips_exactly(hostile):
    linker = Linker(url_policy=lambda url, kind: hostile)
    out = linker.linkify('<a href="http://original.example/">z</a>')
    attrs = browser_attributes(out)
    if not attrs:
        assert out == "z"
        return
    assert len(attrs) == 1
    assert attrs[0][1].get((None, "href")) == hostile


HOSTILE_CSS_URLS = [
    'http://x/a");color:red;x:url("b',
    'http://x/a");}body{content:"b',
    "http://x/a')",
    "http://x/a(b)c",
    'http://x/a"b',
    "http://x/;color:red",
    "http://x/} .y{color:red",
]


@pytest.mark.parametrize("hostile", HOSTILE_CSS_URLS)
def test_css_rewrite_cannot_escape_url_token(hostile):
    import tinycss2

    sanitizer = CSSSanitizer(
        allowed_css_properties=["background"],
        url_policy=lambda url, kind: hostile,
    )
    out = sanitizer.sanitize_css('background: url("http://original/x")')
    decls = [d for d in tinycss2.parse_declaration_list(out) if d.type == "declaration"]
    # No extra declarations may appear.
    assert [d.lower_name for d in decls] == ["background"]
    urls, unresolvable = find_css_urls(decls[0].value)
    assert not unresolvable
    assert urls == [hostile]


# ---------------------------------------------------------------------------
# 7. Shared CSSSanitizer isolation
# ---------------------------------------------------------------------------


def test_shared_css_sanitizer_does_not_cross_policies():
    shared = CSSSanitizer(allowed_css_properties=["background"])
    cleaner_one = Cleaner(
        tags={"p"},
        attributes={"p": ["style"]},
        css_sanitizer=shared,
        url_policy=lambda url, kind: url.replace("a.example", "one.example"),
    )
    cleaner_two = Cleaner(
        tags={"p"},
        attributes={"p": ["style"]},
        css_sanitizer=shared,
        url_policy=lambda url, kind: url.replace("b.example", "two.example"),
    )
    html_a = '<p style="background: url(http://a.example/x)">t</p>'
    html_b = '<p style="background: url(http://b.example/y)">t</p>'

    assert "one.example" in cleaner_one.clean(html_a)
    # cleaner two has no rule for a.example, so the URL passes untouched
    assert "http://a.example/x" in cleaner_two.clean(html_a)
    assert "http://b.example/y" in cleaner_one.clean(html_b)
    assert "two.example" in cleaner_two.clean(html_b)

    # Interleaved reuse still stays consistent and never mutates the
    # shared sanitizer.
    assert "one.example" in cleaner_one.clean(html_a)
    assert "two.example" in cleaner_two.clean(html_b)
    assert shared.url_policy is None


def test_per_call_policy_overrides_constructor_policy():
    sanitizer = CSSSanitizer(
        allowed_css_properties=["background"],
        url_policy=lambda url, kind: url.replace("a", "CTOR"),
    )
    style = "background: url(http://a.example/)"
    assert "CTOR" in sanitizer.sanitize_css(style)
    assert "CALL" in sanitizer.sanitize_css(
        style, url_policy=lambda url, kind: url.replace("a", "CALL")
    )
    # falls back to the constructor policy afterwards
    assert "CTOR" in sanitizer.sanitize_css(style)


# ---------------------------------------------------------------------------
# 8. No policy => historical behavior unchanged
# ---------------------------------------------------------------------------


def test_no_policy_output_identical_to_module_level_clean():
    from bleach import clean as bleach_clean

    css_sanitizer = CSSSanitizer(allowed_css_properties=["background"])
    samples = [
        '<a href="http://example.com/a&amp;b">x</a>',
        '<a href="javascript:alert(1)">x</a>',
        '<a href="http://example.com/#frag">x</a>',
        '<p style="background: url(http://x.example/a.png); color: red">t</p>',
        '<img src="http://x.example/i.png">',
        '<a href="http://&#x65;vil.example/">x</a>',
    ]
    for sample in samples:
        class_based = Cleaner(
            tags=TAGS,
            attributes=ATTRS,
            protocols=PROTOCOLS,
            css_sanitizer=css_sanitizer,
        ).clean(sample)
        functional = bleach_clean(
            sample,
            tags=TAGS,
            attributes=ATTRS,
            protocols=PROTOCOLS,
            css_sanitizer=css_sanitizer,
        )
        assert class_based == functional


def test_css_sanitizer_without_policy_unchanged():
    sanitizer = CSSSanitizer(allowed_css_properties=["background"])
    assert sanitizer.sanitize_css("background: url( )") == "background: url();"
    assert (
        sanitizer.sanitize_css('background: url("x.png")')
        == 'background: url("x.png");'
    )


def test_linker_without_policy_unchanged():
    assert Linker().linkify("see http://example.com now") == (
        'see <a href="http://example.com" rel="nofollow">' "http://example.com</a> now"
    )


def test_custom_filter_without_url_policy_support_still_works():
    from bleach._vendor.html5lib.filters.base import Filter

    class MooFilter(Filter):
        def __iter__(self):
            for token in Filter.__iter__(self):
                if token["type"] in ("StartTag", "EmptyTag") and token["data"]:
                    for attr in token["data"]:
                        token["data"][attr] = "moo"
                yield token

    cleaner = Cleaner(
        tags={"img"},
        attributes={"img": ["src"]},
        filters=[MooFilter],
        url_policy=lambda url, kind: url,
    )
    assert cleaner.clean('<img src="http://example.com/p.jpg">') == ('<img src="moo">')


def test_bleach_sanitizer_filter_defaults_url_policy_none():
    # Direct construction without the kwarg must keep working.
    flt = BleachSanitizerFilter(source=iter([]))
    assert flt.url_policy is None


def test_partial_linkify_filter_factory_inherits_cleaner_policy():
    from functools import partial

    cleaner = Cleaner(
        filters=[partial(LinkifyFilter, callbacks=[])],
        url_policy=lambda url, kind: None if "evil" in url else url,
    )
    out = cleaner.clean("go http://evil.org now")
    assert "<a" not in out
    assert "http://evil.org" in out


def test_partial_filter_with_prebound_policy_is_not_double_passed():
    from functools import partial

    prebound = partial(
        LinkifyFilter,
        url_policy=lambda url, kind: None if "evil" in url else url,
    )
    # No url_policy on the Cleaner; the pre-bound one must run and the
    # construction must not raise a duplicate-keyword TypeError.
    cleaner = Cleaner(filters=[prebound])
    out = cleaner.clean("go http://evil.org now")
    assert "<a" not in out
    assert "http://evil.org" in out
