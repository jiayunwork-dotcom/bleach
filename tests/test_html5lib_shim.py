import pytest

from bleach import html5lib_shim
from bleach.fidelity import SourceMap


@pytest.mark.parametrize(
    "data, expected",
    [
        # Strings without character entities pass through as is
        ("", ""),
        ("abc", "abc"),
        # Handles character entities--both named and numeric
        ("&nbsp;", "\xa0"),
        ("&#32;", " "),
        ("&#x20;", " "),
        # Handles ambiguous ampersand
        ("&xx;", "&xx;"),
        # Handles multiple entities in the same string
        ("this &amp; that &amp; that", "this & that & that"),
        # Handles empty decimal and hex encoded code points
        ("&#x;", "&#x;"),
        ("&#;", "&#;"),
        # Handles too high unicode points
        ("&#x110000;", "&#x110000;"),
        ("&#x110111;", "&#x110111;"),
        ("&#9277809;", "&#9277809;"),
        # Handles negative unicode points
        ("&#-1;", "&#-1;"),
        ("&#x-1;", "&#x-1;"),
    ],
)
def test_convert_entities(data, expected):
    assert html5lib_shim.convert_entities(data) == expected


@pytest.mark.parametrize(
    "data, expected",
    [
        ("", ""),
        ("text", "text"),
        # & in Characters is escaped
        ("&", "&amp;"),
        # FIXME(willkg): This happens because the BleachHTMLTokenizer is ignoring
        # character entities. What it should be doing is creating Entity tokens
        # for character entities.
        #
        # That was too hard at the time I was fixing it, so I fixed it in
        # BleachSanitizerFilter. When that gest fixed correctly in the tokenizer,
        # then this test cases will get fixed.
        ("a &amp; b", "a &amp;amp; b"),  # should be 'a &amp; b'
        # & in HTML attribute values are escaped
        (
            '<a href="http://example.com?key=value&key2=value">tag</a>',
            '<a href="http://example.com?key=value&amp;key2=value">tag</a>',
        ),
        # & marking character entities in HTML attribute values aren't escaped
        (
            '<a href="http://example.com?key=value&amp;key2=value">tag</a>',
            '<a href="http://example.com?key=value&amp;key2=value">tag</a>',
        ),
        # & marking ambiguous character entities in attribute values are escaped
        # (&curren; is a character entity)
        (
            '<a href="http://example.com?key=value&current=value">tag</a>',
            '<a href="http://example.com?key=value&amp;current=value">tag</a>',
        ),
    ],
)
def test_serializer(data, expected):
    # Build a parser, walker, and serializer just like we do in clean()
    parser = html5lib_shim.BleachHTMLParser(
        tags=None, strip=True, consume_entities=False, namespaceHTMLElements=False
    )
    walker = html5lib_shim.getTreeWalker("etree")
    serializer = html5lib_shim.BleachHTMLSerializer(
        quote_attr_values="always",
        omit_optional_tags=False,
        escape_lt_in_attrs=True,
        resolve_entities=False,
        sanitize=False,
        alphabetical_attributes=False,
    )

    # Parse, walk, and then serialize the output
    dom = parser.parseFragment(data)
    serialized = serializer.render(walker(dom))

    assert serialized == expected


@pytest.mark.parametrize(
    "parser_args, data, expected",
    [
        # Make sure InputStreamWithMemory has charEncoding and changeEncoding
        ({}, '<meta charset="utf-8">', '<meta charset="utf-8">'),
        # Handle consume entities False--all entities are passed along and then
        # escaped when serialized
        (
            {"consume_entities": False},
            "text &amp;&gt;&quot;",
            "text &amp;amp;&amp;gt;&amp;quot;",
        ),
        # Handle consume entities True--all entities are consumed and converted
        # to their character equivalents and then &, <, and > are escaped when
        # serialized
        ({"consume_entities": True}, "text &amp;&gt;&quot;", 'text &amp;&gt;"'),
        # Test that "invalid-character-in-attribute-name" errors in tokenizing
        # result in attributes with invalid names getting dropped
        ({}, '<a href="http://example.com"">', '<a href="http://example.com"></a>'),
        ({}, "<a href='http://example.com''>", '<a href="http://example.com"></a>'),
        # Test that "expected-closing-tag-but-got-char" works when tags is None
        (
            {},
            "</ chars",
            "<!-- chars-->",
        ),
    ],
)
def test_bleach_html_parser(parser_args, data, expected):
    args = {"tags": None, "strip": True, "consume_entities": True}
    args.update(parser_args)

    # Build a parser, walker, and serializer just like we do in clean()
    parser = html5lib_shim.BleachHTMLParser(**args)
    walker = html5lib_shim.getTreeWalker("etree")
    serializer = html5lib_shim.BleachHTMLSerializer(
        quote_attr_values="always",
        omit_optional_tags=False,
        escape_lt_in_attrs=True,
        resolve_entities=False,
        sanitize=False,
        alphabetical_attributes=False,
    )

    # Parse, walk, and then serialize the output
    dom = parser.parseFragment(data)
    serialized = serializer.render(walker(dom))

    assert serialized == expected


# ---------------------------------------------------------------------------
# Fidelity provenance (SourceMap / FidelityParser / FidelityTreeBuilder)
# ---------------------------------------------------------------------------


def _fidelity_parser(tags=None):
    return html5lib_shim.BleachHTMLParser(
        tags=tags,
        strip=True,
        consume_entities=False,
        namespaceHTMLElements=False,
        tree=html5lib_shim.FidelityTreeBuilder(None),
    )


def _real_elements(dom):
    return [
        el
        for el in dom.iter()
        if isinstance(el.tag, str)
        and el.tag not in ("DOCUMENT_ROOT", "DOCUMENT_FRAGMENT")
    ]


def test_fidelity_records_source_slices():
    parser = _fidelity_parser()
    dom = parser.parseFragment('<a href="x">hi</a>')
    [anchor] = _real_elements(dom)
    record = parser.source_map.source_for(anchor)
    assert record is not None
    assert record.raw == '<a href="x">'
    # end tag recorded under the lowercased tag name
    end_record = parser.source_map.take_end_tag("a")
    assert end_record.raw == "</a>"


def test_fidelity_duplicate_attribute_marks_tag_damaged():
    parser = _fidelity_parser()
    dom = parser.parseFragment('<a x="1" x="2">z</a>')
    [anchor] = _real_elements(dom)
    assert parser.source_map.source_for(anchor) is None


def test_fidelity_tree_repair_advances_epoch():
    parser = _fidelity_parser()
    parser.parseFragment("<b><i>x</b></i>")
    assert parser.source_map.repair_epoch > 0
    assert parser.source_map.end_tags_usable is False


def test_fidelity_clean_parse_keeps_all_elements_reusable():
    parser = _fidelity_parser()
    dom = parser.parseFragment("<b>x</b><i>y</i>")
    elements = _real_elements(dom)
    assert all(parser.source_map.source_for(el) is not None for el in elements)


def test_fidelity_source_map_resets_per_parse():
    parser = _fidelity_parser()
    parser.parseFragment("<b>first</b>")
    assert len(parser.source_map.records) == 2
    parser.parseFragment("<i>second</i>")
    # Records from the first parse must not survive into the second.
    raws = [r.raw for r in parser.source_map.records]
    assert "<b>" not in raws and "</b>" not in raws
    assert "<i>" in raws


def test_fidelity_source_map_is_independent_per_parser():
    first = _fidelity_parser()
    second = _fidelity_parser()
    first.parseFragment("<b>x</b>")
    # The second parser never saw the first input; its map stays empty until
    # it parses something of its own.
    assert second.source_map.records == []
    second.parseFragment("<i>y</i>")
    assert all(r.raw in ("<i>", "</i>") for r in second.source_map.records)


def test_fidelity_does_not_change_stock_parser_output():
    data = '<A HREF="x" TITLE="y">text &amp; end</A>'
    stock = html5lib_shim.BleachHTMLParser(
        tags=None, strip=True, consume_entities=False, namespaceHTMLElements=False
    )
    fidelity = _fidelity_parser()
    serializer = html5lib_shim.BleachHTMLSerializer(
        quote_attr_values="always",
        omit_optional_tags=False,
        escape_lt_in_attrs=True,
        resolve_entities=False,
        sanitize=False,
        alphabetical_attributes=False,
    )
    walker = html5lib_shim.getTreeWalker("etree")
    # Provenance tracking must not alter the parse/serialize result.
    assert serializer.render(walker(stock.parseFragment(data))) == (
        serializer.render(walker(fidelity.parseFragment(data)))
    )


def test_source_map_begin_parse_clears_everything():
    sm = SourceMap()
    sm.open_tag()
    sm.mark_repair()
    sm.begin_parse()
    assert sm.records == []
    assert sm.repair_epoch == 0
    assert sm.open_tag_index is None
    assert sm.end_tags_usable is True
