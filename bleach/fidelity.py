"""Source provenance tracking and fragment reuse for fidelity cleaning.

When :class:`~bleach.sanitizer.Cleaner` runs with ``fidelity=True`` it tries
to keep the *source spelling* of every tag that the security rules leave
untouched: original tag/attribute casing, whitespace, quoting and the
spelling of character entities in safe text are preserved byte for byte.

The security decision itself never changes--the same
:class:`~bleach.sanitizer.BleachSanitizerFilter` accepts or rejects the same
tags, attributes and values.  This module only decides *how* an accepted
token is rendered:

* a tag whose source slice is still an accurate picture of the output token
  is emitted by reusing that slice (optionally with individual forbidden
  attributes spliced out), and
* everything else is handed back to the regular html5lib serializer, so the
  reparsed element tree, text and attributes stay identical to a normal
  (non-fidelity) clean.

Three components cooperate and none of them reimplements cleaning:

1. :class:`SourceMap` -- per-parse storage, owned by the parser.  The
   tokenizer records one :class:`TagSource` per tag token (the exact short
   source slice plus whether tokenizing the tag raised a parse error), the
   treebuilder binds source records to the elements it creates, and the
   parser marks the region after any *tree-level* repair as unusable.
   Records hold only each tag's own slice instead of copying the whole
   input, so a document with thousands of tokens does not pay for thousands
   copies of the input.

2. :class:`~bleach.html5lib_shim.FidelityTreeBuilder` /
   :class:`~bleach.html5lib_shim.FidelityParser` -- thin html5lib
   subclasses (in :mod:`bleach.html5lib_shim`) that attach the source map
   to the parse without changing the parse itself.

3. :class:`~bleach.sanitizer.FidelityRenderer` and the attribute decisions
   recorded by :class:`~bleach.sanitizer.BleachSanitizerFilter` -- the
   security filter marks how each attribute was decided and the renderer
   splices or falls back locally.  A single dangerous attribute only
   invalidates the tag it belongs to (or even just that one attribute); it
   never forces the whole document back to regular output.
"""

from itertools import count


#: Marker key used inside the sanitizer token's ``data`` dict to remember how
#: each surviving attribute was decided.  It carries no namespace so it can
#: never collide with a real ``(namespace, name)`` attribute key.
ATTR_DECISIONS_KEY = "__bleach_attr_decisions__"


class TagSource:
    """Source spelling of one tag token.

    Only the short source slice of the tag itself is stored (not the whole
    input), so memory stays O(number of tags) rather than
    O(input * tags).

    :ivar str raw: the exact source text of the tag, including the angle
        brackets
    :ivar bool tokenizer_damaged: True when the tokenizer emitted a parse
        error while reading this tag (duplicate attribute, unclosed quote,
        attributes on an end tag, ...).  Such a slice can never be reused
        because the tree token does not mirror the source one to one.
    :ivar bool self_closing: whether the source tag carried a trailing
        solidus
    """

    __slots__ = ("raw", "tokenizer_damaged", "self_closing")

    def __init__(self, raw, tokenizer_damaged, self_closing):
        self.raw = raw
        self.tokenizer_damaged = tokenizer_damaged
        self.self_closing = self_closing

    def __repr__(self):
        return (
            f"TagSource({self.raw!r}, damaged={self.tokenizer_damaged}, "
            f"self_closing={self.self_closing})"
        )


class SourceMap:
    """Per-parse provenance table binding tokens, elements and source slices.

    A fresh instance is created for every ``clean()`` call, so source
    information can never leak from one cleaned text into the next.  The map
    is reset whenever the underlying html5lib parser resets (including the
    internal "reparse" path), which is exactly when previously recorded
    provenance stops describing the token stream.
    """

    def __init__(self):
        #: Ordered list of TagSource records in emission order.  Tag tokens
        #: carry the list index, elements inherit the index of the token that
        #: created them.
        self.records = []
        #: element (xml.etree Element) -> TagSource
        self.element_sources = {}
        #: Monotonic counter of tree-level repairs (misnesting, foster
        #: parenting, implied end tags, active-formatting reconstruction,
        #: ...).  Elements created at or after a repair cannot reuse their
        #: source slice because their position/structure no longer matches
        #: the source.
        self._repair_counter = count()
        self.repair_epoch = 0
        #: Epoch at which each element was created; records older than the
        #: current repair epoch are reusable only when untouched.
        self.element_epochs = {}
        #: Index of the TagSource for the tag currently being tokenized, or
        #: None while the tokenizer is in text/comment state.
        self.open_tag_index = None
        #: Parse errors seen since the current tag opened.  Kept here rather
        #: than on the tokenizer so the counter survives the html5lib
        #: tokenizer's internal state transitions.
        self.tag_error_count = 0

    # -- tokenizer side -----------------------------------------------------

    def begin_parse(self):
        """Reset all provenance for a new parse (or an html5lib reparse)."""
        self.records = []
        self.element_sources = {}
        self.repair_epoch = 0
        self.element_epochs = {}
        self.open_tag_index = None
        self.tag_error_count = 0
        # Per-tag-name queue of TagSource records for *end* tags, in source
        # order.  Consumed FIFO by the renderer.  Only populated when no
        # tree-level repair occurred.
        self.end_tag_queues = {}
        # Whether any element-creating token went through the treebuilder.
        # End-tag reuse is offered only on repair-free parses; implicit end
        # tags inserted by repairs have no source slice anyway.
        self.end_tags_usable = True

    def open_tag(self):
        """Marks the start of a new tag token at the tokenizer."""
        self.open_tag_index = len(self.records)
        self.tag_error_count = 0
        # The raw text is filled in by close_tag; until then the empty slice
        # makes the record unbindable even if it were looked up.
        self.records.append(TagSource("", False, False))
        return self.open_tag_index

    def note_tokenizer_error(self):
        """Counts a ParseError emitted while the current tag was tokenized."""
        if self.open_tag_index is not None:
            self.tag_error_count += 1

    def close_tag(self, raw, self_closing):
        """Finalizes the current tag record with its source text."""
        if self.open_tag_index is None:
            return None
        record = self.records[self.open_tag_index]
        record.raw = raw
        if self.tag_error_count:
            record.tokenizer_damaged = True
        record.self_closing = self_closing
        index = self.open_tag_index
        self.open_tag_index = None
        self.tag_error_count = 0
        return index

    def abandon_tag(self):
        """Marks the open record unusable when no tag token is emitted.

        The record stays in the list (indices handed out must remain
        stable), but its empty raw text and damaged flag ensure it can
        never be bound to an element.
        """
        if self.open_tag_index is not None:
            self.records[self.open_tag_index].tokenizer_damaged = True
            self.open_tag_index = None
            self.tag_error_count = 0

    # -- parser side --------------------------------------------------------

    def mark_repair(self):
        """Notes a tree-level parse repair.

        Every element inserted afterwards is born in a damaged epoch and is
        ineligible for raw reuse.  Already-built elements keep their
        provenance--a misplaced end tag does not retroactively change the
        spelling of a tag that was parsed correctly earlier.  End-tag reuse
        is disabled for the whole document because implicit end tags can no
        longer be aligned with source end tags.
        """
        self.repair_epoch = next(self._repair_counter) + 1
        self.end_tags_usable = False

    def register_end_tag(self, record_index, lower_name):
        """Records an end-tag source slice under its lowercased tag name."""
        if record_index is None or not self.end_tags_usable:
            return
        record = self.records[record_index]
        if not record.tokenizer_damaged and record.raw:
            self.end_tag_queues.setdefault(lower_name, []).append(record)

    def take_end_tag(self, lower_name):
        """Pops the next source end tag for a name, or ``None`` on mismatch."""
        queue = self.end_tag_queues.get(lower_name)
        if queue:
            return queue.pop(0)
        return None

    # -- treebuilder side ---------------------------------------------------

    def bind_element(self, element, record_index):
        """Binds a freshly created element to the token's source record."""
        if record_index is not None and 0 <= record_index < len(self.records):
            self.element_sources[element] = self.records[record_index]
        self.element_epochs[element] = self.repair_epoch

    # -- renderer side ------------------------------------------------------

    def source_for(self, element):
        """Returns the reusable TagSource for an element, or ``None``.

        ``None`` means "fall back to the regular serializer" and covers every
        case where source and tree may diverge: tokenizer-level damage,
        parser-level repairs, reconstructed/cloned elements and elements
        created without a tag token at all.
        """
        record = self.element_sources.get(element)
        if record is None or record.tokenizer_damaged:
            return None
        # Elements born before the most recent tree-level repair may have
        # been moved or reparented by it, so their source position is no
        # longer a faithful description of the output tree.
        if self.element_epochs.get(element, 0) < self.repair_epoch:
            return None
        return record


def splice_attributes(raw_tag, kept_spans):
    """Removes attributes from a raw start/empty tag by span splicing.

    :arg str raw_tag: the exact source text of the tag, including the
        angle brackets
    :arg list kept_spans: ordered, non-overlapping ``(start, end)`` offsets
        *relative to the tag* of the pieces to keep: the tag name/opening
        section, each kept attribute with its own leading separator
        whitespace, and the closing section (``>`` or ``/>``)

    :returns: the tag text with every unlisted attribute and only the
        whitespace that separated it removed
    """
    return "".join(raw_tag[start:end] for start, end in kept_spans)


#: Whitespace recognized between attributes.
_WHITESPACE = frozenset(" \t\n\f\r")


def parse_tag_spans(raw_tag):
    """Splits a well-formed tag's source text into attribute spans.

    The tag must already have passed the "no tokenizer damage" gate, so this
    is a *lexical* parse of a tag the spec tokenizer accepted: attribute
    names, quoted/unquoted values and the closing solidus are located by
    character scanning.  Nothing is normalized--the returned spans point at
    exact source slices, preserving casing, whitespace, quoting and entity
    spellings.

    :returns: ``(header_end, attrs, closing)`` where

        * ``header_end`` is the offset just past the tag name
        * ``attrs`` is an ordered list of
          ``(lower_name, sep_start, attr_end, quote)`` tuples.  ``sep_start``
          points at the first whitespace separating the attribute from the
          previous one (or from the tag name for the first attribute);
          ``attr_end`` is just past the value (or name for boolean attrs);
          ``quote`` is the source quote character (``"``/``'``) or ``""``.
        * ``closing`` is the ``(start, end)`` span of the final ``>`` or
          ``/>``, including any whitespace before a trailing solidus.
    """
    length = len(raw_tag)
    pos = 1  # skip '<'
    # Tag name: scan to first whitespace, '/' or '>'.
    while pos < length and raw_tag[pos] not in _WHITESPACE and raw_tag[pos] not in (
        "/",
        ">",
    ):
        pos += 1
    header_end = pos
    attrs = []
    # Start of the run of whitespace (and optional solidus) leading into the
    # closing '>'. Tracked separately so trailing whitespace after the last
    # attribute is preserved in the closing span rather than dropped.
    close_start = header_end
    while pos < length:
        # Skip separator whitespace, remembering where it started.
        sep_start = pos
        while pos < length and raw_tag[pos] in _WHITESPACE:
            pos += 1
        if pos >= length or raw_tag[pos] in ("/", ">"):
            # The whitespace we just skipped belongs to the closing region.
            close_start = sep_start
            break
        # Attribute name.
        name_start = pos
        while (
            pos < length
            and raw_tag[pos] not in _WHITESPACE
            and raw_tag[pos] not in ("=", "/", ">")
        ):
            pos += 1
        name = raw_tag[name_start:pos].lower()
        quote = ""
        # Remember where the attribute proper ends so trailing whitespace
        # after a boolean (value-less) attribute is not swallowed into it.
        attr_end = pos
        # Optional whitespace before '='.
        ws_before_eq = pos
        while pos < length and raw_tag[pos] in _WHITESPACE:
            pos += 1
        if pos < length and raw_tag[pos] == "=":
            pos += 1
            while pos < length and raw_tag[pos] in _WHITESPACE:
                pos += 1
            if pos < length and raw_tag[pos] in ('"', "'"):
                quote = raw_tag[pos]
                pos += 1
                while pos < length and raw_tag[pos] != quote:
                    pos += 1
                # Skip the closing quote (the tag was accepted, so it exists).
                pos = min(pos + 1, length)
            else:
                while (
                    pos < length
                    and raw_tag[pos] not in _WHITESPACE
                    and raw_tag[pos] not in (">",)
                ):
                    pos += 1
            attr_end = pos
        else:
            # No '=': this is a boolean attribute. Rewind any whitespace we
            # tentatively consumed so it stays in the separator/closing
            # region rather than being removed together with the attribute.
            pos = ws_before_eq
        attrs.append((name, sep_start, attr_end, quote))
    # Whatever remains (whitespace, optional '/', '>') is the closing span.
    return header_end, attrs, (close_start, length)


def rebuild_tag_with_attrs(raw_tag, kept_lower_names):
    """Splice a raw tag keeping only the named attributes.

    :arg set kept_lower_names: lowercased attribute names that survived the
        security filter, in source order is not required

    :returns: ``(new_text, ok)``.  ``ok`` is False when the lexical parse
        cannot prove the splice is structure-preserving, in which case the
        caller must fall back to the regular serializer.
    """
    try:
        header_end, attrs, (close_start, close_end) = parse_tag_spans(raw_tag)
    except Exception:
        return raw_tag, False

    kept_spans = [(0, header_end)]
    for name, sep_start, attr_end, _quote in attrs:
        if name in kept_lower_names:
            kept_spans.append((sep_start, attr_end))
    kept_spans.append((close_start, close_end))
    return splice_attributes(raw_tag, kept_spans), True


def tag_reparses_equivalently(raw_tag, token_attrs):
    """Defense-in-depth gate for verbatim tag reuse.

    Parses the candidate source slice with a stock, *entity-consuming*
    html5lib parser (browser semantics, unlike Bleach's entity-preserving
    parser) and checks that the decoded attribute map equals the sanitizer's
    final attribute map.  This guarantees that reusing the source spelling
    can never smuggle a different attribute set or a different decoded
    value--for example an ambiguous ampersand or a numeric entity--past the
    security decision.

    The parse is a tiny single-tag parse and only runs for tags that are
    candidates for verbatim reuse.
    """
    try:
        from bleach._vendor.html5lib import HTMLParser, getTreeWalker

        parser = HTMLParser(namespaceHTMLElements=False)
        dom = parser.parseFragment(raw_tag)
        walker = getTreeWalker("etree")
        reparsed_attrs = None
        for sub in walker(dom):
            if sub.get("type") in ("StartTag", "EmptyTag"):
                reparsed_attrs = {
                    name: value for (_ns, name), value in sub["data"].items()
                }
                break
        if reparsed_attrs is None:
            return False
        expected = {
            name: value for (_ns, name), value in token_attrs.items()
        }
        return reparsed_attrs == expected
    except Exception:
        return False
