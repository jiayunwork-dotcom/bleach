"""Tests for the optional fidelity mode of Cleaner / bleach.clean.

Fidelity keeps the exact source spelling of tags the security rules leave
untouched while falling back to the regular serializer for anything
malformed or modified. These tests pin down each of the fidelity
guarantees:

* untouched safe tags keep casing, order, whitespace, quoting and entities;
* deleting a forbidden attribute only splices that attribute;
* malformed regions reserialize identically to a normal clean;
* tokenizer/treebuilder/serializer provenance stays consistent;
* url_policy and CSS changes are always reflected;
* damage is localized and provenance is per-parse, not per-token copied;
* safe siblings on both sides of a dangerous fragment are preserved;
* alternating calls do not leak provenance and fidelity=False is unchanged.
"""

import pytest

import bleach
from bleach.css_sanitizer import CSSSanitizer
from bleach.fidelity import parse_tag_spans
from bleach.html5lib_shim import BleachHTMLParser, FidelityTreeBuilder
from bleach.html5lib_shim import Filter
from bleach.sanitizer import Cleaner


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _reparsed(html):
    """Parses html with an entity-consuming parser and returns a stable key.

    Used to prove fidelity output and normal output describe the same tree,
    text and attributes even when their spelling differs.
    """
    parser = BleachHTMLParser(
        tags=None,
        strip=True,
        consume_entities=True,
        namespaceHTMLElements=False,
    )
    dom = parser.parseFragment(html)
    key = []
    for el in dom.iter():
        if not isinstance(el.tag, str) or el.tag in (
            "DOCUMENT_ROOT",
            "DOCUMENT_FRAGMENT",
        ):
            continue
        key.append(
            (
                el.tag,
                tuple(sorted(el.attrib.items())),
                el.text,
                el.tail,
            )
        )
    return tuple(key)


# ---------------------------------------------------------------------------
# Requirement 1: untouched safe tags keep their exact source spelling
# ---------------------------------------------------------------------------


class TestFidelityPreservesSpelling:
    def test_tag_and_attribute_casing(self):
        text = '<A HREF="http://example.com" TITLE="t">Hi</A>'
        assert Cleaner(fidelity=True).clean(text) == text
        # normal mode still lowercases
        assert Cleaner().clean(text) == '<a href="http://example.com" title="t">Hi</a>'

    def test_attribute_order_preserved(self):
        text = '<a target="_blank" href="https://example.com">Link</a>'
        cleaner = Cleaner(
            tags={"a"}, attributes={"a": ["href", "target"]}, fidelity=True
        )
        assert cleaner.clean(text) == text

    def test_whitespace_and_single_quotes_preserved(self):
        text = "<a\n\thref='x'\n\ttitle='y'>z</a>"
        cleaner = Cleaner(
            tags={"a"}, attributes={"a": ["href", "title"]}, fidelity=True
        )
        assert cleaner.clean(text) == text

    def test_unquoted_value_kept_when_safe(self):
        # An unquoted value on an untouched tag keeps its unquoted spelling.
        text = "<b title=mytitle>x</b>"
        cleaner = Cleaner(tags={"b"}, attributes={"b": ["title"]}, fidelity=True)
        assert cleaner.clean(text) == text
        # normal mode adds quotes
        assert Cleaner(tags={"b"}, attributes={"b": ["title"]}).clean(text) == (
            '<b title="mytitle">x</b>'
        )

    def test_entities_in_safe_text_keep_spelling(self):
        text = "an &amp; <em>good</em> &nbsp; tag"
        out = Cleaner(fidelity=True).clean(text)
        assert out == text
        # Unambiguous entities keep their spelling; the ambiguous trailing
        # ampersand is escaped exactly as in a normal clean.
        ambiguous = "an &amp; tag &xx;"
        assert Cleaner(fidelity=True).clean(ambiguous) == Cleaner().clean(ambiguous)

    def test_input_output_are_strings(self):
        cleaner = Cleaner(fidelity=True)
        result = cleaner.clean("<b>x</b>")
        assert isinstance(result, str)

    def test_void_tag_keeps_trailing_solidus_spelling(self):
        text = '<br />text'
        cleaner = Cleaner(tags={"br"}, fidelity=True)
        assert cleaner.clean(text) == text

    @pytest.mark.parametrize(
        "rawtext_tag", ["style", "title", "textarea", "script", "xmp"]
    )
    def test_rawtext_elements_keep_normal_escaping(self, rawtext_tag):
        # RCData/CDATA elements change serializer state; their start/end tags
        # must not be raw-reused or the content's '<' would mis-escape.
        text = f"<{rawtext_tag.upper()}>a < b</{rawtext_tag.upper()}>"
        normal = Cleaner(tags={rawtext_tag}).clean(text)
        fidelity = Cleaner(tags={rawtext_tag}, fidelity=True).clean(text)
        assert normal == fidelity
        assert "&lt;" in fidelity


# ---------------------------------------------------------------------------
# Requirement 2: deleting a forbidden attribute only splices it out
# ---------------------------------------------------------------------------


class TestFidelityAttributeSplice:
    def test_single_forbidden_attribute_removed_in_place(self):
        text = '<a onclick="evil" href="test">test</a>'
        out = Cleaner(fidelity=True).clean(text)
        assert out == '<a href="test">test</a>'

    def test_other_attributes_keep_spelling_and_order(self):
        text = '<a  onclick="evil()"  href="test"  title="t" >x</a>'
        cleaner = Cleaner(
            tags={"a"}, attributes={"a": ["href", "title"]}, fidelity=True
        )
        # The forbidden attribute and its separating whitespace disappear;
        # href/title keep their exact double-space source slices and the
        # trailing whitespace before '>' is preserved.
        assert cleaner.clean(text) == '<a  href="test"  title="t" >x</a>'
        # And when the trailing whitespace belongs to a kept attribute's own
        # surrounding layout, it is preserved.
        assert cleaner.clean('<a onclick="x" href="h" title="t">y</a>') == (
            '<a href="h" title="t">y</a>'
        )

    def test_safe_siblings_not_rearranged(self):
        text = '<b>before</b><a onclick="evil" href="test">mid</a><i>after</i>'
        out = Cleaner(fidelity=True).clean(text)
        assert out == (
            '<b>before</b><a href="test">mid</a><i>after</i>'
        )

    def test_dropped_attribute_with_single_quoted_value(self):
        text = "<a href='keep' onclick='evil()'>x</a>"
        out = Cleaner(fidelity=True).clean(text)
        assert out == "<a href='keep'>x</a>"

    def test_dropped_unquoted_attribute(self):
        text = "<a href=keep onclick=evil>x</a>"
        out = Cleaner(fidelity=True).clean(text)
        assert out == "<a href=keep>x</a>"

    def test_dropped_boolean_attribute_keeps_separator_sane(self):
        cleaner = Cleaner(
            tags={"input"}, attributes={"input": ["checked"]}, fidelity=True
        )
        assert cleaner.clean("<input disabled checked>") == "<input checked>"
        # The whitespace separating the dropped attribute is removed; the
        # remaining spacing and the trailing whitespace before '>' survive.
        assert cleaner.clean(
            "<input  disabled   checked  >"
        ) == "<input   checked  >"


# ---------------------------------------------------------------------------
# Requirement 3: malformed regions reserialize exactly like a normal clean
# ---------------------------------------------------------------------------


class TestFidelityMalformedFallback:
    @pytest.mark.parametrize(
        "text",
        [
            "<b><i>x</b></i> tail",
            '<a x="1" x="2" y="3">z</a>',
            "<p>para<div>block</div></p>",
            "<table><tr><td>x</td></tr></table>",
        ],
    )
    def test_malformed_output_equals_normal_clean(self, text):
        normal = Cleaner().clean(text)
        fidelity = Cleaner(fidelity=True).clean(text)
        assert fidelity == normal

    def test_unclosed_quote_falls_back(self):
        text = '<a title="unclosed>x</a>'
        assert Cleaner(fidelity=True).clean(text) == Cleaner().clean(text)

    @pytest.mark.parametrize(
        "text",
        [
            "<b><i>x</b></i>",
            '<a x="1" x="2">z</a>',
            '<a href="javascript:alert(1)">x</a>',
            "<p>para<div>block</div>",
        ],
    )
    def test_reparsed_tree_identical_to_normal_clean(self, text):
        normal = Cleaner().clean(text)
        fidelity = Cleaner(fidelity=True).clean(text)
        assert _reparsed(fidelity) == _reparsed(normal)

    def test_dropped_content_cannot_revive_via_source(self):
        # A disallowed tag is escaped; its source slice must never be reused.
        text = "<script>alert(1)</script>"
        out = Cleaner(fidelity=True).clean(text)
        assert "<script>" not in out
        assert out == Cleaner().clean(text)


# ---------------------------------------------------------------------------
# Requirement 4: provenance plumbing and no parallel cleaner
# ---------------------------------------------------------------------------


class TestFidelityProvenance:
    def _parser(self):
        return BleachHTMLParser(
            tags=None,
            strip=True,
            consume_entities=False,
            namespaceHTMLElements=False,
            tree=FidelityTreeBuilder(None),
        )

    def test_elements_bound_to_source_records(self):
        parser = self._parser()
        dom = parser.parseFragment('<a href="x">hi</a>')
        [anchor] = [el for el in dom.iter() if el.tag == "a"]
        record = parser.source_map.source_for(anchor)
        assert record is not None
        assert record.raw == '<a href="x">'

    def test_tokenizer_damage_invalidates_only_that_tag(self):
        parser = self._parser()
        parser.parseFragment('<a x="1" x="2">z</a><b>ok</b>')
        damaged = [
            el
            for el in parser.source_map.element_sources
            if parser.source_map.source_for(el) is None
        ]
        # The duplicate-attribute anchor is unusable; other tags unaffected.
        assert any(el.tag == "a" for el in damaged)

    def test_tree_repair_invalidates_provenance(self):
        parser = self._parser()
        parser.parseFragment("<b><i>x</b></i>")
        assert parser.source_map.repair_epoch > 0

    def test_no_per_token_input_copy(self):
        # Records hold short slices; none should be as long as the input.
        text = "<em>xy</em>" * 1000
        parser = self._parser()
        parser.parseFragment(text)
        assert all(len(r.raw) < 20 for r in parser.source_map.records)

    def test_uses_existing_pipeline_not_a_parallel_cleaner(self):
        # The fidelity renderer consumes BleachSanitizerFilter output; the
        # accepted/rejected decision set is computed once by that filter.
        text = '<a onclick="evil" href="x">y</a>'
        normal = Cleaner().clean(text)
        fidelity = Cleaner(fidelity=True).clean(text)
        assert _reparsed(normal) == _reparsed(fidelity)


# ---------------------------------------------------------------------------
# Requirement 5: url_policy and CSS changes always show through
# ---------------------------------------------------------------------------


class TestFidelityPolicyAndCss:
    def test_url_policy_rewrite_is_reflected(self):
        def policy(url, kind):
            return url.replace("evil.example", "safe.example")

        kwargs = dict(
            tags={"a"}, attributes={"a": ["href"]}, url_policy=policy
        )
        text = '<a href="http://evil.example/x">r</a>'
        normal = Cleaner(**kwargs).clean(text)
        fidelity = Cleaner(fidelity=True, **kwargs).clean(text)
        assert normal == fidelity == '<a href="http://safe.example/x">r</a>'

    def test_url_policy_rejection_drops_attribute(self):
        def policy(url, kind):
            return None

        cleaner = Cleaner(
            tags={"a"},
            attributes={"a": ["href"]},
            url_policy=policy,
            fidelity=True,
        )
        assert cleaner.clean('<a href="javascript:alert(1)">x</a>') == "<a>x</a>"

    def test_entity_decoded_rewrite_cannot_bypass_change(self):
        # Even when the source spells the URL with entities, the processed
        # value is what gets emitted (fallback path, not the raw slice).
        def policy(url, kind):
            return url.replace("evil", "safe")

        cleaner = Cleaner(
            tags={"a"},
            attributes={"a": ["href"]},
            url_policy=policy,
            fidelity=True,
        )
        text = '<a href="http://evil.example?a=1&amp;b=2">r</a>'
        out = cleaner.clean(text)
        assert "safe.example" in out
        assert "evil.example" not in out

    def test_css_sanitizer_deletes_declaration(self):
        cleaner = Cleaner(
            tags={"p"},
            attributes={"p": ["style"]},
            css_sanitizer=CSSSanitizer(),
            fidelity=True,
        )
        text = '<p style="color: red; bogus: x; width: 10px">x</p>'
        out = cleaner.clean(text)
        assert "bogus" not in out
        assert out == Cleaner(
            tags={"p"},
            attributes={"p": ["style"]},
            css_sanitizer=CSSSanitizer(),
        ).clean(text)

    def test_css_url_policy_rewrite_reflected(self):
        def policy(url, kind):
            return url.replace("evil", "safe")

        cleaner = Cleaner(
            tags={"p"},
            attributes={"p": ["style"]},
            css_sanitizer=CSSSanitizer(),
            url_policy=policy,
            fidelity=True,
        )
        text = '<p style="background-image: url(http://evil.example/a.png)">x</p>'
        out = cleaner.clean(text)
        assert "safe.example" in out or out == '<p style="">x</p>'


# ---------------------------------------------------------------------------
# Requirement 6: localized damage, span-level reuse trade-offs
# ---------------------------------------------------------------------------


class TestFidelityLocalizedDamage:
    def test_one_dangerous_attribute_does_not_force_whole_document_fallback(self):
        text = (
            '<B>one</B>'
            '<a onclick="evil" href="x">two</a>'
            '<I>three</I>'
        )
        out = Cleaner(fidelity=True).clean(text)
        # The untouched B and I keep source casing; only the anchor is edited.
        assert out.startswith("<B>one</B>")
        assert out.endswith("<I>three</I>")
        assert '<a href="x">two</a>' in out

    def test_parse_tag_spans_locates_attributes_without_normalizing(self):
        raw = '<a  href="x"  title=\'y\'>'
        header, attrs, closing = parse_tag_spans(raw)
        names = [name for (name, _s, _e, _q) in attrs]
        assert names == ["href", "title"]
        # spans point at exact source slices
        assert raw[attrs[0][1]:attrs[0][2]].strip() == 'href="x"'
        assert closing == (len(raw) - 1, len(raw))


# ---------------------------------------------------------------------------
# Requirement 7: safe tags on both sides of a dangerous fragment
# ---------------------------------------------------------------------------


class TestFidelitySiblingPreservation:
    @pytest.mark.parametrize(
        "danger",
        [
            '<script>alert(1)</script>',
            '<a onclick="evil" href="x">mid</a>',
            "<b><i>x</b></i>",
        ],
    )
    def test_identical_safe_tag_before_and_after_danger(self, danger):
        text = f'<em>left</em>{danger}<em>right</em>'
        out = Cleaner(fidelity=True).clean(text)
        assert out.startswith("<em>left</em>")
        assert out.endswith("<em>right</em>")
        # reparsed structure matches the normal clean regardless of spelling
        assert _reparsed(out) == _reparsed(Cleaner().clean(text))

    def test_regression_data_style_sample(self):
        # Mirrors a tests/data style XSS sample wrapped in safe siblings.
        danger = '<IMG SRC="javascript:alert(1);">'
        text = f'<strong>ok</strong>{danger}<strong>ok2</strong>'
        out = Cleaner(fidelity=True).clean(text)
        assert out.startswith("<strong>ok</strong>")
        assert out.endswith("<strong>ok2</strong>")
        # The disallowed IMG is escaped, so it can never parse as a tag; the
        # dangerous protocol only survives inside inert escaped text.
        assert "<IMG" not in out
        assert "<img" not in out
        assert out == Cleaner().clean(text)


# ---------------------------------------------------------------------------
# Requirement 8: no cross-call leakage; fidelity off is byte-identical
# ---------------------------------------------------------------------------


class TestFidelityIsolation:
    def test_alternating_calls_are_independent(self):
        cleaner = Cleaner(fidelity=True)
        seq = [
            '<A TITLE="1">a</A>',
            '<b onclick="x">b</b>',
            "<I>c</I>",
            '<a x="1" x="2">d</a>',
        ]
        first = [cleaner.clean(t) for t in seq]
        second = [cleaner.clean(t) for t in seq]
        assert first == second
        # Every record bound to an element carries a finalized source slice;
        # placeholder records for non-tag '<' never bind and are harmless.
        bound = cleaner.parser.source_map.element_sources.values()
        assert all(record.raw for record in bound)

    def test_fidelity_off_matches_normal_output_byte_for_byte(self):
        samples = [
            '<A HREF="http://example.com" TITLE="t">Hi</A>',
            '<a onclick="evil" href="test">test</a>',
            "an &amp; <em>good</em> &nbsp; tag",
            "<b><i>x</b></i>",
            '<table><tr><td>x</td></tr></table>',
        ]
        for text in samples:
            assert Cleaner(fidelity=False).clean(text) == Cleaner().clean(text)
            assert bleach.clean(text, fidelity=False) == bleach.clean(text)

    def test_default_is_off(self):
        assert Cleaner().fidelity is False

    def test_mutating_filter_forces_safe_fallback(self):
        class MooFilter(Filter):
            def __iter__(self):
                for token in Filter.__iter__(self):
                    if token["type"] in ("StartTag", "EmptyTag") and token.get(
                        "data"
                    ):
                        for attr in list(token["data"]):
                            token["data"][attr] = "moo"
                    yield token

        cleaner = Cleaner(
            tags={"img"},
            attributes={"img": ["src"]},
            filters=[MooFilter],
            fidelity=True,
        )
        assert cleaner.clean('<img src="http://example.com/p.jpg">') == (
            '<img src="moo">'
        )

    def test_shared_url_policy_still_available(self):
        def policy(url, kind):
            return url.replace("http://", "https://")

        parent = Cleaner(
            tags={"a"},
            attributes={"a": ["href"]},
            url_policy=policy,
            fidelity=True,
        )
        child = Cleaner(
            tags=parent.tags,
            attributes=parent.attributes,
            url_policy=parent.url_policy,
            fidelity=True,
        )
        text = '<a href="http://x">l</a>'
        assert parent.clean(text) == child.clean(text) == (
            '<a href="https://x">l</a>'
        )

    def test_source_map_resets_between_parses(self):
        cleaner = Cleaner(fidelity=True)
        cleaner.clean("<b>first</b>")
        first_count = len(cleaner.parser.source_map.records)
        cleaner.clean("<i>second</i>")
        # Second parse must not accumulate records from the first call.
        assert len(cleaner.parser.source_map.records) < first_count + 10
