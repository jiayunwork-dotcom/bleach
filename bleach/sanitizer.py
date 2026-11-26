from itertools import chain
import re
import warnings

from xml.sax.saxutils import unescape

from bleach import html5lib_shim
from bleach import parse_shim
from bleach import url_policy as url_policy_module
from bleach.fidelity import (
    ATTR_DECISIONS_KEY,
    rebuild_tag_with_attrs,
    tag_reparses_equivalently,
)
from bleach._vendor.html5lib.constants import voidElements
from bleach._vendor.html5lib.constants import rcdataElements
from bleach._vendor.html5lib.constants import cdataElements


#: Elements whose content uses an alternative text tokenization (raw text or
#: CDATA). Their start/end tags must stay inside one serializer run so the
# serializer's in_cdata tracking remains consistent.
_RAWTEXT_ELEMENT_NAMES = frozenset(rcdataElements) | frozenset(cdataElements)


#: Attribute decision recorded for fidelity rendering.
#:
#: ``"kept"``   -- the attribute survived with its exact source value, so
#:                 its source span can be reused verbatim.
#: ``"changed"``-- the attribute survived but its value was rewritten
#:                 (url_policy replacement, CSS sanitization, SVG IRI fixup),
#:                 so its source span must not be reused.
#: ``"dropped"``-- the attribute was rejected; the span splice removes it.
ATTR_KEPT = "kept"
ATTR_CHANGED = "changed"
ATTR_DROPPED = "dropped"


#: Set of allowed tags
ALLOWED_TAGS = frozenset(
    (
        "a",
        "abbr",
        "acronym",
        "b",
        "blockquote",
        "code",
        "em",
        "i",
        "li",
        "ol",
        "strong",
        "ul",
    )
)


#: Map of allowed attributes by tag
ALLOWED_ATTRIBUTES = {
    "a": ["href", "title"],
    "abbr": ["title"],
    "acronym": ["title"],
}

#: List of allowed protocols
ALLOWED_PROTOCOLS = frozenset(("http", "https", "mailto"))

#: Invisible characters--0 to and including 31 except 9 (tab), 10 (lf), and 13 (cr)
INVISIBLE_CHARACTERS = "".join(
    [chr(c) for c in chain(range(0, 9), range(11, 13), range(14, 32))]
)

#: Regexp for characters that are invisible
INVISIBLE_CHARACTERS_RE = re.compile("[" + INVISIBLE_CHARACTERS + "]", re.UNICODE)

#: String to replace invisible characters with. This can be a character, a
#: string, or even a function that takes a Python re matchobj
INVISIBLE_REPLACEMENT_CHAR = "?"


class NoCssSanitizerWarning(UserWarning):
    pass


class Cleaner:
    """Cleaner for cleaning HTML fragments of malicious content

    This cleaner is a security-focused function whose sole purpose is to remove
    malicious content from a string such that it can be displayed as content in
    a web page.

    To use::

        from bleach.sanitizer import Cleaner

        cleaner = Cleaner()

        for text in all_the_yucky_things:
            sanitized = cleaner.clean(text)

    .. Note::

       This cleaner is not designed to use to transform content to be used in
       non-web-page contexts.

    .. Warning::

       This cleaner is not thread-safe--the html parser has internal state.
       Create a separate cleaner per thread!


    """

    def __init__(
        self,
        tags=ALLOWED_TAGS,
        attributes=ALLOWED_ATTRIBUTES,
        protocols=ALLOWED_PROTOCOLS,
        strip=False,
        strip_comments=True,
        filters=None,
        css_sanitizer=None,
        url_policy=None,
        fidelity=False,
    ):
        """Initializes a Cleaner

        :arg set tags: set of allowed tags; defaults to
            ``bleach.sanitizer.ALLOWED_TAGS``

        :arg dict attributes: allowed attributes; can be a callable, list or dict;
            defaults to ``bleach.sanitizer.ALLOWED_ATTRIBUTES``

        :arg list protocols: allowed list of protocols for links; defaults
            to ``bleach.sanitizer.ALLOWED_PROTOCOLS``

        :arg bool strip: whether or not to strip disallowed elements

        :arg bool strip_comments: whether or not to strip HTML comments

        :arg list filters: list of html5lib Filter classes to pass streamed content through

            .. seealso:: http://html5lib.readthedocs.io/en/latest/movingparts.html#filters

            .. Warning::

               Using filters changes the output of ``bleach.Cleaner.clean``.
               Make sure the way the filters change the output are secure.

        :arg CSSSanitizer css_sanitizer: instance with a "sanitize_css" method for
            sanitizing style attribute values and style text; defaults to None

        :arg url_policy: optional callable with the ``(url, kind)``
            signature.  It is called with the *decoded* URL and one of the
            kinds in :mod:`bleach.url_policy` and must return either a
            replacement URL string or ``None`` to reject the URL (dropping
            the offending attribute, CSS declaration or link).  A single
            policy given here is threaded through attribute cleaning, CSS
            cleaning (including the shared ``css_sanitizer``, without
            mutating it) and any :class:`~bleach.linkifier.LinkifyFilter`
            in ``filters``.  Rewritten HTML attribute URLs are still
            subject to ``protocols``--a rewrite cannot inherit the
            original value's allow decision.  Defaults to ``None`` which
            preserves the historical behavior exactly.

        :arg bool fidelity: when True, tags whose structure needed no repair,
            whose attributes do not collide and that the security rules leave
            completely untouched keep their exact source spelling--tag and
            attribute casing, order, whitespace, quoting and the spelling of
            entities in safe text.  Removing a forbidden attribute only
            splices that attribute out; surrounding safe tags and text are
            not reserialized.  Malformed regions (misnesting, duplicate
            attributes, unclosed quotes, entity ambiguity) and values changed
            by a url policy or CSS sanitizer fall back to the regular
            serializer, so the reparsed result is identical to an ordinary
            clean.  Defaults to ``False``, which preserves the historical
            output byte for byte.

        """
        self.tags = tags
        self.attributes = attributes
        self.protocols = protocols
        self.strip = strip
        self.strip_comments = strip_comments
        self.filters = filters or []
        self.css_sanitizer = css_sanitizer
        self.url_policy = url_policy
        self.fidelity = bool(fidelity)

        # With custom filters the token stream can be rewritten after the
        # security decision, so source provenance cannot be trusted to still
        # describe the output. Fidelity still runs, but every tag falls back
        # to the serializer unless the filter leaves it untouched; this
        # keeps the feature safe without special-casing third-party filters.
        self._fidelity_active = self.fidelity

        parser_kwargs = {
            "tags": self.tags,
            "strip": self.strip,
            "consume_entities": False,
            "namespaceHTMLElements": False,
        }
        if self.fidelity:
            parser_kwargs["tree"] = html5lib_shim.FidelityTreeBuilder(None)
        self.parser = html5lib_shim.BleachHTMLParser(**parser_kwargs)
        self.walker = html5lib_shim.getTreeWalker("etree")
        self.serializer = html5lib_shim.BleachHTMLSerializer(
            quote_attr_values="always",
            omit_optional_tags=False,
            escape_lt_in_attrs=True,
            # We want to leave entities as they are without escaping or
            # resolving or expanding
            resolve_entities=False,
            # Bleach has its own sanitizer, so don't use the html5lib one
            sanitize=False,
            # clean preserves attr order
            alphabetical_attributes=False,
        )

        if css_sanitizer is None:
            # FIXME(willkg): this doesn't handle when attributes or an
            # attributes value is a callable
            attributes_values = []
            if isinstance(attributes, list):
                attributes_values = attributes

            elif isinstance(attributes, dict):
                attributes_values = []
                for values in attributes.values():
                    if isinstance(values, (list, tuple)):
                        attributes_values.extend(values)

            if "style" in attributes_values:
                warnings.warn(
                    "'style' attribute specified, but css_sanitizer not set.",
                    category=NoCssSanitizerWarning,
                )

    def clean(self, text):
        """Cleans text and returns sanitized result as unicode

        :arg str text: text to be cleaned

        :returns: sanitized text as unicode

        :raises TypeError: if ``text`` is not a text type

        """
        if not isinstance(text, str):
            message = (
                f"argument cannot be of {text.__class__.__name__!r} type, "
                + "must be of text type"
            )
            raise TypeError(message)

        if not text:
            return ""

        dom = self.parser.parseFragment(text)
        walker_stream = self.walker(dom)

        if self.fidelity:
            # Stamp walker tag tokens with their etree element so the
            # renderer can look up source provenance. The annotation happens
            # before the security filter and never alters its decisions.
            walker_stream = _ElementAnnotatingFilter(walker_stream, dom)

        filtered = BleachSanitizerFilter(
            source=walker_stream,
            allowed_tags=self.tags,
            attributes=self.attributes,
            strip_disallowed_tags=self.strip,
            strip_html_comments=self.strip_comments,
            css_sanitizer=self.css_sanitizer,
            allowed_protocols=self.protocols,
            url_policy=self.url_policy,
        )

        # Apply any filters after the BleachSanitizerFilter.  A url_policy
        # set on the Cleaner is handed to filters that understand it
        # (notably LinkifyFilter) so one policy covers every URL that can
        # end up in the output--including URLs generated or rewritten
        # downstream.
        if self.filters and self.fidelity:
            # Snapshot the security filter's tag tokens before downstream
            # filters can touch them.  A filter that changes, adds or
            # removes an attribute invalidates source reuse for that tag,
            # because the source slice no longer describes the final token.
            filtered = _TagSnapshotFilter(filtered)
        for filter_class in self.filters:
            if self.url_policy is not None and _filter_accepts_url_policy(filter_class):
                filtered = filter_class(source=filtered, url_policy=self.url_policy)
            else:
                filtered = filter_class(source=filtered)

        if self.fidelity:
            return FidelityRenderer(
                self.serializer, self.parser.source_map
            ).render(filtered)

        return self.serializer.render(filtered)


def _filter_accepts_url_policy(filter_class):
    """Whether a filter can be constructed with a ``url_policy`` keyword.

    Custom third-party filters keep working unchanged: the extra argument
    is only passed when the filter's constructor declares support.  The
    callable itself is inspected (rather than its ``__init__``) so factory
    wrappers such as :func:`functools.partial` are recognized too.  A
    wrapper that has *already* bound a ``url_policy`` reports False so it
    is not passed the keyword a second time.
    """
    bound_keywords = getattr(filter_class, "keywords", None)
    if bound_keywords and "url_policy" in bound_keywords:
        return False
    try:
        import inspect

        return "url_policy" in inspect.signature(filter_class).parameters
    except (TypeError, ValueError):
        # Built-in/C-extension callables without inspectable signatures
        return False


def attribute_filter_factory(attributes):
    """Generates attribute filter function for the given attributes value

    The attributes value can take one of several shapes. This returns a filter
    function appropriate to the attributes value. One nice thing about this is
    that there's less if/then shenanigans in the ``allow_token`` method.

    """
    if callable(attributes):
        return attributes

    if isinstance(attributes, dict):

        def _attr_filter(tag, attr, value):
            if tag in attributes:
                attr_val = attributes[tag]
                if callable(attr_val):
                    return attr_val(tag, attr, value)

                if attr in attr_val:
                    return True

            if "*" in attributes:
                attr_val = attributes["*"]
                if callable(attr_val):
                    return attr_val(tag, attr, value)

                return attr in attr_val

            return False

        return _attr_filter

    if isinstance(attributes, list):

        def _attr_filter(tag, attr, value):
            return attr in attributes

        return _attr_filter

    raise ValueError("attributes needs to be a callable, a list or a dict")


class BleachSanitizerFilter(html5lib_shim.SanitizerFilter):
    """html5lib Filter that sanitizes text

    This filter can be used anywhere html5lib filters can be used.

    """

    def __init__(
        self,
        source,
        allowed_tags=ALLOWED_TAGS,
        attributes=ALLOWED_ATTRIBUTES,
        allowed_protocols=ALLOWED_PROTOCOLS,
        attr_val_is_uri=html5lib_shim.attr_val_is_uri,
        svg_attr_val_allows_ref=html5lib_shim.svg_attr_val_allows_ref,
        svg_allow_local_href=html5lib_shim.svg_allow_local_href,
        strip_disallowed_tags=False,
        strip_html_comments=True,
        css_sanitizer=None,
        url_policy=None,
    ):
        """Creates a BleachSanitizerFilter instance

        :arg source: html5lib TreeWalker stream as an html5lib TreeWalker

        :arg set allowed_tags: set of allowed tags; defaults to
            ``bleach.sanitizer.ALLOWED_TAGS``

        :arg dict attributes: allowed attributes; can be a callable, list or dict;
            defaults to ``bleach.sanitizer.ALLOWED_ATTRIBUTES``

        :arg list allowed_protocols: allowed list of protocols for links; defaults
            to ``bleach.sanitizer.ALLOWED_PROTOCOLS``

        :arg attr_val_is_uri: set of attributes that have URI values

        :arg svg_attr_val_allows_ref: set of SVG attributes that can have
            references

        :arg svg_allow_local_href: set of SVG elements that can have local
            hrefs

        :arg bool strip_disallowed_tags: whether or not to strip disallowed
            tags

        :arg bool strip_html_comments: whether or not to strip HTML comments

        :arg CSSSanitizer css_sanitizer: instance with a "sanitize_css" method for
            sanitizing style attribute values and style text; defaults to None

        :arg url_policy: optional ``(url, kind)`` callable applied to every
            URI-valued attribute and, via the css sanitizer, every CSS
            ``url()``; defaults to None

        """
        # NOTE(willkg): This is the superclass of
        # html5lib.filters.sanitizer.Filter. We call this directly skipping the
        # __init__ for html5lib.filters.sanitizer.Filter because that does
        # things we don't need to do and kicks up the deprecation warning for
        # using Sanitizer.
        html5lib_shim.Filter.__init__(self, source)

        self.allowed_tags = frozenset(allowed_tags)
        self.allowed_protocols = frozenset(allowed_protocols)

        self.attr_filter = attribute_filter_factory(attributes)
        self.strip_disallowed_tags = strip_disallowed_tags
        self.strip_html_comments = strip_html_comments

        self.attr_val_is_uri = attr_val_is_uri
        self.svg_attr_val_allows_ref = svg_attr_val_allows_ref
        self.css_sanitizer = css_sanitizer
        self.svg_allow_local_href = svg_allow_local_href
        self.url_policy = url_policy

    def sanitize_stream(self, token_iterator):
        for token in token_iterator:
            ret = self.sanitize_token(token)

            if not ret:
                continue

            if isinstance(ret, list):
                yield from ret
            else:
                yield ret

    def merge_characters(self, token_iterator):
        """Merge consecutive Characters tokens in a stream"""
        characters_buffer = []

        for token in token_iterator:
            if characters_buffer:
                if token["type"] == "Characters":
                    characters_buffer.append(token)
                    continue
                else:
                    # Merge all the characters tokens together into one and then
                    # operate on it.
                    new_token = {
                        "data": "".join(
                            [char_token["data"] for char_token in characters_buffer]
                        ),
                        "type": "Characters",
                    }
                    characters_buffer = []
                    yield new_token

            elif token["type"] == "Characters":
                characters_buffer.append(token)
                continue

            yield token

        new_token = {
            "data": "".join([char_token["data"] for char_token in characters_buffer]),
            "type": "Characters",
        }
        yield new_token

    def __iter__(self):
        return self.merge_characters(
            self.sanitize_stream(html5lib_shim.Filter.__iter__(self))
        )

    def sanitize_token(self, token):
        """Sanitize a token either by HTML-encoding or dropping.

        Unlike sanitizer.Filter, allowed_attributes can be a dict of {'tag':
        ['attribute', 'pairs'], 'tag': callable}.

        Here callable is a function with two arguments of attribute name and
        value. It should return true of false.

        Also gives the option to strip tags instead of encoding.

        :arg dict token: token to sanitize

        :returns: token or list of tokens

        """
        token_type = token["type"]
        if token_type in ["StartTag", "EndTag", "EmptyTag"]:
            if token["name"] in self.allowed_tags:
                return self.allow_token(token)

            elif self.strip_disallowed_tags:
                return None

            else:
                return self.disallowed_token(token)

        elif token_type == "Comment":
            if not self.strip_html_comments:
                # call lxml.sax.saxutils to escape &, <, and > in addition to " and '
                token["data"] = html5lib_shim.escape(
                    token["data"], entities={'"': "&quot;", "'": "&#x27;"}
                )
                return token
            else:
                return None

        elif token_type == "Characters":
            return self.sanitize_characters(token)

        else:
            return token

    def sanitize_characters(self, token):
        """Handles Characters tokens

        Our overridden tokenizer doesn't do anything with entities. However,
        that means that the serializer will convert all ``&`` in Characters
        tokens to ``&amp;``.

        Since we don't want that, we extract entities here and convert them to
        Entity tokens so the serializer will let them be.

        :arg token: the Characters token to work on

        :returns: a list of tokens

        """
        data = token.get("data", "")

        if not data:
            return token

        data = INVISIBLE_CHARACTERS_RE.sub(INVISIBLE_REPLACEMENT_CHAR, data)
        token["data"] = data

        # If there isn't a & in the data, we can return now
        if "&" not in data:
            return token

        new_tokens = []

        # For each possible entity that starts with a "&", we try to extract an
        # actual entity and re-tokenize accordingly
        for part in html5lib_shim.next_possible_entity(data):
            if not part:
                continue

            if part.startswith("&"):
                entity = html5lib_shim.match_entity(part)
                if entity is not None:
                    if entity == "amp":
                        # LinkifyFilter can't match urls across token boundaries
                        # which is problematic with &amp; since that shows up in
                        # querystrings all the time. This special-cases &amp;
                        # and converts it to a & and sticks it in as a
                        # Characters token. It'll get merged with surrounding
                        # tokens in the BleachSanitizerfilter.__iter__ and
                        # escaped in the serializer.
                        new_tokens.append({"type": "Characters", "data": "&"})
                    else:
                        new_tokens.append({"type": "Entity", "name": entity})

                    # Length of the entity plus 2--one for & at the beginning
                    # and one for ; at the end
                    remainder = part[len(entity) + 2 :]
                    if remainder:
                        new_tokens.append({"type": "Characters", "data": remainder})
                    continue

            new_tokens.append({"type": "Characters", "data": part})

        return new_tokens

    def sanitize_uri_value(self, value, allowed_protocols):
        """Checks a uri value to see if it's allowed

        :arg value: the uri value to sanitize
        :arg allowed_protocols: list of allowed protocols

        :returns: allowed value or None

        """
        # NOTE(willkg): This transforms the value into a normalized one that's
        # easier to match and verify, but shouldn't get returned since it's
        # vastly different than the original value.

        # Convert all character entities in the value
        normalized_uri = html5lib_shim.convert_entities(value)

        # Nix backtick, space characters, and control characters
        normalized_uri = re.sub(r"[`\000-\040\177-\240\s]+", "", normalized_uri)

        # Remove REPLACEMENT characters
        normalized_uri = normalized_uri.replace("\ufffd", "")

        # Lowercase it--this breaks the value, but makes it easier to match
        # against
        normalized_uri = normalized_uri.lower()

        try:
            # Drop attributes with uri values that have protocols that aren't
            # allowed
            parsed = parse_shim.urlparse(normalized_uri)
        except ValueError:
            # URI is impossible to parse, therefore it's not allowed
            return None

        if parsed.scheme:
            # If urlparse found a scheme, check that
            if parsed.scheme in allowed_protocols:
                return value

        else:
            # Allow uris that are just an anchor
            if normalized_uri.startswith("#"):
                return value

            # Handle protocols that urlparse doesn't recognize like "myprotocol"
            if (
                ":" in normalized_uri
                and normalized_uri.split(":")[0] in allowed_protocols
            ):
                return value

            # If there's no protocol/scheme specified, then assume it's "http" or
            # "https" and see if that's allowed
            if "http" in allowed_protocols or "https" in allowed_protocols:
                return value

        return None

    def apply_attribute_url_policy(self, value):
        """Applies the url_policy to one URI-valued HTML attribute.

        The policy receives the *decoded* address: HTML character entities
        in the attribute value are resolved first so the policy never has
        to reason about source spellings such as ``java&#x73;cript:``.

        A ``None`` decision (or a rewrite that fails either the protocol
        check or the HTML round-trip check) drops the whole attribute.  A
        rewritten value is checked against the allowed protocols itself;
        the original value's allow decision is never reused for the new
        value.

        :arg str value: the raw (entity-bearing) attribute value

        :returns: the attribute value to serialize, or ``None`` to drop
            the attribute
        """
        decoded = html5lib_shim.convert_entities(value)

        decision = url_policy_module.apply_url_policy(
            self.url_policy, decoded, url_policy_module.HTML_ATTRIBUTE
        )
        if decision is None:
            return None

        # Every surviving value--whether kept or rewritten--must pass the
        # protocol check itself.  The check normalizes entities/whitespace
        # internally, so it is run against the actual URL string.
        if self.sanitize_uri_value(decision, self.allowed_protocols) is None:
            return None

        if decision == value == decoded:
            # The policy kept the value and the raw spelling had no
            # entities, so it is already the exact URL string. Preserve
            # the historical output byte-for-byte and skip the re-parse.
            return value

        # Anything else--a rewrite, or source text that carried HTML
        # entities (even when the policy effectively kept the decoded
        # URL)--goes through neutralization plus a round-trip check, so
        # entity-style text in the return value can never silently
        # re-parse as a different URL.
        neutralized = url_policy_module.neutralize_html_url(decision)
        if not url_policy_module.verify_html_url_roundtrip(decision, neutralized):
            return None

        return neutralized

    def allow_token(self, token):
        """Handles the case where we're allowing the tag"""
        if "data" in token:
            # Loop through all the attributes and drop the ones that are not
            # allowed, are unsafe or break other rules. Additionally, fix
            # attribute values that need fixing.
            #
            # At the end of this loop, we have the final set of attributes
            # we're keeping.
            attrs = {}
            # Per-attribute decisions keyed by the original (namespace, name)
            # tuple; consumed by the fidelity renderer to decide between
            # verbatim span reuse, span splicing and full reserialization.
            decisions = {}
            for namespaced_name, val in token["data"].items():
                namespace, name = namespaced_name

                # Drop attributes that are not explicitly allowed
                #
                # NOTE(willkg): We pass in the attribute name--not a namespaced
                # name.
                if not self.attr_filter(token["name"], name, val):
                    decisions[namespaced_name] = ATTR_DROPPED
                    continue

                original_val = val
                changed = False

                # Drop attributes with uri values that use a disallowed protocol
                # Sanitize attributes with uri values
                if namespaced_name in self.attr_val_is_uri:
                    if self.url_policy is not None:
                        new_value = self.apply_attribute_url_policy(val)
                        if new_value is None:
                            decisions[namespaced_name] = ATTR_DROPPED
                            continue
                        val = new_value
                    else:
                        new_value = self.sanitize_uri_value(val, self.allowed_protocols)
                        if new_value is None:
                            decisions[namespaced_name] = ATTR_DROPPED
                            continue
                        val = new_value

                # Drop values in svg attrs with non-local IRIs
                if namespaced_name in self.svg_attr_val_allows_ref:
                    new_val = re.sub(r"url\s*\(\s*[^#\s][^)]+?\)", " ", unescape(val))
                    new_val = new_val.strip()
                    if not new_val:
                        decisions[namespaced_name] = ATTR_DROPPED
                        continue

                    else:
                        # Replace the val with the unescaped version because
                        # it's a iri
                        val = new_val

                # Drop href and xlink:href attr for svg elements with non-local IRIs
                if (None, token["name"]) in self.svg_allow_local_href:
                    if namespaced_name in [
                        (None, "href"),
                        (html5lib_shim.namespaces["xlink"], "href"),
                    ]:
                        if re.search(r"^\s*[^#\s]", val):
                            decisions[namespaced_name] = ATTR_DROPPED
                            continue

                # If it's a style attribute, sanitize it
                if namespaced_name == (None, "style"):
                    if self.css_sanitizer:
                        # Pass the Cleaner's policy per call so a shared
                        # CSSSanitizer never leaks one Cleaner's policy
                        # into another.
                        val = self.css_sanitizer.sanitize_css(
                            val, url_policy=self.url_policy
                        )
                    else:
                        # FIXME(willkg): if style is allowed, but no
                        # css_sanitizer was set up, then this is probably a
                        # mistake and we should raise an error here
                        #
                        # For now, we're going to set the value to "" because
                        # there was no sanitizer set
                        val = ""

                if val != original_val:
                    changed = True

                # At this point, we want to keep the attribute, so add it in
                attrs[namespaced_name] = val
                decisions[namespaced_name] = (
                    ATTR_CHANGED if changed else ATTR_KEPT
                )

            token["data"] = attrs
            token[ATTR_DECISIONS_KEY] = decisions

        return token

    def disallowed_token(self, token):
        token_type = token["type"]
        if token_type == "EndTag":
            token["data"] = f"</{token['name']}>"

        elif token["data"]:
            assert token_type in ("StartTag", "EmptyTag")
            attrs = []
            for (ns, name), v in token["data"].items():
                # If we end up with a namespace, but no name, switch them so we
                # have a valid name to use.
                if ns and not name:
                    ns, name = name, ns

                # Figure out namespaced name if the namespace is appropriate
                # and exists; if the ns isn't in prefixes, then drop it.
                if ns is None or ns not in html5lib_shim.prefixes:
                    namespaced_name = name
                else:
                    namespaced_name = f"{html5lib_shim.prefixes[ns]}:{name}"

                # NOTE(willkg): HTMLSerializer escapes attribute values
                # already, so if we do it here (like HTMLSerializer does),
                # then we end up double-escaping.
                attrs.append(f' {namespaced_name}="{v}"')
            token["data"] = f"<{token['name']}{''.join(attrs)}>"

        else:
            token["data"] = f"<{token['name']}>"

        if token.get("selfClosing"):
            token["data"] = f"{token['data'][:-1]}/>"

        token["type"] = "Characters"

        del token["name"]
        return token



# Private keys stamped onto tokens by the fidelity layer; never part of the
# security semantics and always removed before a token reaches the stock
# serializer.
_ELEMENT_KEY = "__bleach_element__"
_SNAPSHOT_KEY = "__bleach_snapshot__"


class _ElementAnnotatingFilter(html5lib_shim.Filter):
    """Stamps walker tag tokens with the etree element they came from.

    The html5lib etree walker yields plain dictionaries, so downstream code
    cannot ask "which element did this StartTag come from?".  Fidelity
    rendering needs that identity to look up the element's source record.
    This filter walks in lockstep with the walker's depth-first order and
    stamps each StartTag/EmptyTag/EndTag with a private element marker.

    It only annotates--token data and order are untouched, so the security
    filter sees exactly the same stream it normally would.
    """

    def __init__(self, source, fragment):
        super().__init__(source)
        # Real elements in document order; the document fragment root and
        # comment/processing nodes are skipped because the walker never emits
        # StartTag tokens for them.
        def _is_real_element(node):
            tag = getattr(node, "tag", None)
            return isinstance(tag, str) and tag not in (
                "DOCUMENT_ROOT",
                "DOCUMENT_FRAGMENT",
            )

        self._elements = [node for node in fragment.iter() if _is_real_element(node)]
        self._index = 0
        self._stack = []

    def __iter__(self):
        for token in html5lib_shim.Filter.__iter__(self):
            token_type = token["type"]
            if token_type in ("StartTag", "EmptyTag"):
                element = self._elements[self._index]
                self._index += 1
                token[_ELEMENT_KEY] = element
                if token_type == "StartTag":
                    self._stack.append(element)
            elif token_type == "EndTag" and self._stack:
                token[_ELEMENT_KEY] = self._stack.pop()
            yield token


class _TagSnapshotFilter(html5lib_shim.Filter):
    """Remembers each tag token's attributes immediately after sanitizing.

    Downstream user filters (for example LinkifyFilter) are allowed to
    rewrite tokens.  The snapshot is a frozen copy of the attribute map; the
    fidelity renderer compares the final token against it and disables
    source reuse for any tag whose attributes were changed or whose token
    shape no longer matches, so a filter's modification is always visible in
    the output instead of being silently overwritten by a source slice.
    """

    def __iter__(self):
        for token in html5lib_shim.Filter.__iter__(self):
            if token["type"] in ("StartTag", "EmptyTag"):
                token[_SNAPSHOT_KEY] = tuple(
                    (key, value) for key, value in token.get("data", {}).items()
                )
            yield token


class FidelityRenderer:
    """Renders a sanitized token stream reusing source slices where safe.

    The security result is computed entirely by the regular
    :class:`BleachSanitizerFilter`; this class only chooses the *spelling* of
    each emitted tag:

    * **full reuse** -- an untouched source tag is emitted verbatim
      (preserving casing, whitespace, quoting and the tag-level form);
    * **splice reuse** -- forbidden attributes are cut out of the source tag
      by exact character spans, so the remaining attributes keep their source
      spelling and order;
    * **fallback** -- the regular html5lib serializer renders the token, so
      reparsed structure, text and attributes are identical to a normal
      (non-fidelity) clean.

    Tokens are grouped into maximal *runs* of fallback tokens between raw
    pieces.  Each run goes through one serializer instance so the
    serializer's stateful ``in_cdata`` tracking (relevant inside
    ``style``/``script``-like elements) stays contiguous.  A single dangerous
    attribute only ever invalidates its own tag; safe sibling tags before and
    after it are still reused.
    """

    def __init__(self, serializer, source_map):
        self.serializer = serializer
        self.source_map = source_map

    def render(self, token_stream):
        tokens = list(token_stream)
        pieces = []
        fallback_run = []

        def flush():
            if fallback_run:
                pieces.append(
                    self.serializer.render(iter(fallback_run))
                )
                fallback_run.clear()

        for token in tokens:
            raw = self._raw_piece(token)
            if raw is None:
                fallback_run.append(self._public_token(token))
            else:
                flush()
                pieces.append(raw)
        flush()
        return "".join(pieces)

    # -- per-token decisions ------------------------------------------------

    def _raw_piece(self, token):
        """Returns the exact source text for a token, or None for fallback."""
        token_type = token["type"]

        if token_type in ("StartTag", "EmptyTag"):
            return self._raw_open_piece(token)

        if token_type == "EndTag":
            if not self.source_map.end_tags_usable:
                return None
            # Keep rawtext/cdata end tags in the same serializer run as
            # their start tag and content.
            if token["name"].lower() in _RAWTEXT_ELEMENT_NAMES:
                return None
            element = token.get(_ELEMENT_KEY)
            if element is None:
                return None
            record = self.source_map.take_end_tag(token["name"].lower())
            if record is None:
                return None
            return record.raw

        return None

    def _raw_open_piece(self, token):
        element = token.get(_ELEMENT_KEY)
        if element is None:
            return None
        record = self.source_map.source_for(element)
        if record is None or not record.raw:
            return None

        # RCData/RawText/CDATA elements (style, script, title, textarea, ...)
        # change the serializer's in_cdata state so their raw text content is
        # emitted without escaping. Reusing the start tag while letting the
        # serializer render only the content would desynchronize that state,
        # so these tags always go through the serializer as a contiguous run.
        if token["name"].lower() in _RAWTEXT_ELEMENT_NAMES:
            return None

        decisions = token.get(ATTR_DECISIONS_KEY) or {}
        kept_attrs = token.get("data", {})

        # A downstream user filter may have rewritten the token after the
        # security decision. Compare against the post-sanitizer snapshot and
        # refuse source reuse when any attribute or value differs.
        snapshot = token.get(_SNAPSHOT_KEY)
        if snapshot is not None:
            current = tuple((key, value) for key, value in kept_attrs.items())
            if current != snapshot:
                return None

        # A value-changing decision (url_policy rewrite, CSS sanitization,
        # SVG IRI fixup) means the source spelling no longer describes the
        # output value. The whole tag is reserialized so the processed value
        # is what gets emitted--fidelity can never resurrect an old value.
        if any(decision == ATTR_CHANGED for decision in decisions.values()):
            return None

        # A trailing solidus on a non-void element is re-interpreted by the
        # parser; emitting it would add a token the tree does not have.
        if record.self_closing and token["name"].lower() not in voidElements:
            return None

        dropped = [
            name
            for (_ns, name), decision in decisions.items()
            if decision == ATTR_DROPPED
        ]

        if not dropped:
            # No attribute changed and none was dropped: reuse verbatim, but
            # only when the token's attribute set really matches the source
            # tag (defense in depth against downstream filters) and the
            # source slice re-parses to exactly the sanitizer's decoded
            # attribute map (so no entity or quoting trick rides along).
            if not self._attrs_match_source(token, record):
                return None
            if not tag_reparses_equivalently(record.raw, kept_attrs):
                return None
            return record.raw

        # Some attributes were removed: splice them out of the source tag by
        # span, preserving every other attribute's exact spelling.
        kept_lower = {name.lower() for (_ns, name) in kept_attrs.keys()}
        new_text, ok = rebuild_tag_with_attrs(record.raw, kept_lower)
        if not ok:
            return None
        # Re-verify the spliced result carries exactly the surviving
        # attributes and re-parses to the same decoded values; otherwise fall
        # back rather than emit an uncertain tag.
        if not self._splice_is_sound(new_text, kept_attrs):
            return None
        if not tag_reparses_equivalently(new_text, kept_attrs):
            return None
        return new_text

    # -- helpers ------------------------------------------------------------

    def _attrs_match_source(self, token, record):
        from bleach.fidelity import parse_tag_spans

        try:
            _header, source_attrs, _closing = parse_tag_spans(record.raw)
        except Exception:
            return False
        source_names = [name for (name, _s, _e, _q) in source_attrs]
        token_names = [
            name.lower() for (_ns, name) in token.get("data", {}).keys()
        ]
        return source_names == token_names

    def _splice_is_sound(self, new_text, kept_attrs):
        """Checks the spliced tag re-parses to precisely the kept attributes.

        A fresh, entity-consuming parser (browser semantics) is used so a
        span mistake could never silently introduce or drop an attribute.
        """
        from bleach.fidelity import parse_tag_spans

        try:
            _header, source_attrs, _closing = parse_tag_spans(new_text)
        except Exception:
            return False
        spliced = sorted(name for (name, _s, _e, _q) in source_attrs)
        expected = sorted(name.lower() for (_ns, name) in kept_attrs.keys())
        return spliced == expected

    def _public_token(self, token):
        """Strips private fidelity markers before stock serialization."""
        private = (_ELEMENT_KEY, _SNAPSHOT_KEY, ATTR_DECISIONS_KEY)
        if not any(key in token for key in private):
            return token
        return {
            key: value for key, value in token.items() if key not in private
        }
