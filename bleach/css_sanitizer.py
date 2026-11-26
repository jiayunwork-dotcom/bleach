import tinycss2

from bleach import url_policy as url_policy_module


ALLOWED_CSS_PROPERTIES = frozenset(
    (
        "azimuth",
        "background-color",
        "border-bottom-color",
        "border-collapse",
        "border-color",
        "border-left-color",
        "border-right-color",
        "border-top-color",
        "clear",
        "color",
        "cursor",
        "direction",
        "display",
        "elevation",
        "float",
        "font",
        "font-family",
        "font-size",
        "font-style",
        "font-variant",
        "font-weight",
        "height",
        "letter-spacing",
        "line-height",
        "overflow",
        "pause",
        "pause-after",
        "pause-before",
        "pitch",
        "pitch-range",
        "richness",
        "speak",
        "speak-header",
        "speak-numeral",
        "speak-punctuation",
        "speech-rate",
        "stress",
        "text-align",
        "text-decoration",
        "text-indent",
        "unicode-bidi",
        "vertical-align",
        "voice-family",
        "volume",
        "white-space",
        "width",
    )
)


ALLOWED_SVG_PROPERTIES = frozenset(
    (
        "fill",
        "fill-opacity",
        "fill-rule",
        "stroke",
        "stroke-width",
        "stroke-linecap",
        "stroke-linejoin",
        "stroke-opacity",
    )
)


class CSSSanitizer:
    def __init__(
        self,
        allowed_css_properties=ALLOWED_CSS_PROPERTIES,
        allowed_svg_properties=ALLOWED_SVG_PROPERTIES,
        url_policy=None,
    ):
        """Creates a CSSSanitizer

        :arg allowed_css_properties: set of allowed CSS properties

        :arg allowed_svg_properties: set of allowed SVG properties

        :arg url_policy: optional callable with the ``(url, kind)``
            signature invoked for every URL inside a ``url()`` in an
            otherwise allowed declaration.  ``kind`` is always
            :data:`bleach.url_policy.CSS_URL` here and the URL is handed
            over already decoded (quotes and CSS backslash escapes
            resolved).  Returning a string rewrites the URL, returning
            ``None`` drops the whole declaration while the other
            declarations of the same style attribute are kept.  When
            ``None`` (the default), CSS is sanitized exactly as before.

        """
        self.allowed_css_properties = allowed_css_properties
        self.allowed_svg_properties = allowed_svg_properties
        self.url_policy = url_policy

    def sanitize_css(self, style, url_policy=None):
        """Sanitizes css in style tags

        :arg str style: the CSS text to sanitize

        :arg url_policy: optional per-call policy overriding the one given
            to the constructor.  This is what :class:`~bleach.sanitizer.Cleaner`
            uses so that two cleaners sharing one CSSSanitizer instance
            never see each other's policy.  ``None`` means "use the
            constructor policy" (which may itself be ``None``).

        :returns: sanitized CSS text

        """
        if url_policy is None:
            url_policy = self.url_policy

        parsed = tinycss2.parse_declaration_list(style)

        if not parsed:
            return ""

        new_tokens = []
        for token in parsed:
            if token.type == "declaration":
                if (
                    token.lower_name in self.allowed_css_properties
                    or token.lower_name in self.allowed_svg_properties
                ):
                    if url_policy is not None:
                        token = self._apply_url_policy(token, url_policy)
                        if token is None:
                            # The policy rejected a url() in this
                            # declaration, so drop the whole declaration
                            # together with whitespace/comment tokens that
                            # were only attached to it; the remaining
                            # declarations of the style attribute survive.
                            self._drop_trailing_separators(new_tokens)
                            continue
                    new_tokens.append(token)
            elif token.type in ("comment", "whitespace"):
                if new_tokens and new_tokens[-1].type != token.type:
                    new_tokens.append(token)

            # NOTE(willkg): We currently don't handle AtRule or ParseError and
            # so both get silently thrown out

        if not new_tokens:
            return ""

        return tinycss2.serialize(new_tokens).strip()

    def _apply_url_policy(self, declaration, policy):
        """Runs the policy over every url() in one declaration.

        :returns: a (possibly rewritten) declaration token, or ``None`` if
            the policy rejected a URL, a rewrite failed the CSS round-trip
            check, or the declaration contains a ``url()`` that cannot be
            statically resolved (for example a nested function such as
            ``url(var(--x))``).
        """
        urls, unresolvable = url_policy_module.find_css_urls(declaration.value)
        if unresolvable:
            return None

        if not urls:
            # No url() at all--nothing for the policy to decide.
            return declaration

        # Decide once per distinct URL, but keep the order of decisions
        # aligned with the traversal order.
        decisions = {}
        for url in urls:
            if url in decisions:
                continue
            decision = url_policy_module.apply_url_policy(
                policy, url, url_policy_module.CSS_URL
            )
            if decision is None:
                return None
            if decision != url:
                if not url_policy_module.verify_css_url_roundtrip(decision):
                    # The rewrite would not survive a CSS re-parse as the
                    # same single URL--reject the declaration.
                    return None
            decisions[url] = decision

        if all(decision == url for url, decision in decisions.items()):
            return declaration

        declaration.value = self._rewrite_tokens(declaration.value, decisions)
        return declaration

    def _rewrite_tokens(self, tokens, decisions):
        """Returns a new token tree with policy-selected urls replaced.

        Replacements are built as quoted ``url("...")`` component values
        via tinycss2, so the replacement can never break out of the
        function or inject another declaration.  Nested function
        arguments and block contents are rebuilt recursively.
        """
        new_tokens = []
        for token in tokens:
            if token.type == "url":
                decision = decisions[token.value]
                if decision == token.value:
                    new_tokens.append(token)
                else:
                    new_tokens.append(url_policy_module.build_css_url_token(decision))
            elif token.type == "function" and token.lower_name == "url":
                strings = [arg.value for arg in token.arguments if arg.type == "string"]
                decision = decisions[strings[0]]
                if decision == strings[0]:
                    new_tokens.append(token)
                else:
                    new_tokens.append(url_policy_module.build_css_url_token(decision))
            elif token.type == "function":
                token.arguments = self._rewrite_tokens(token.arguments, decisions)
                new_tokens.append(token)
            elif hasattr(token, "content"):
                token.content = self._rewrite_tokens(token.content, decisions)
                new_tokens.append(token)
            else:
                new_tokens.append(token)
        return new_tokens

    def _drop_trailing_separators(self, tokens):
        """Removes trailing whitespace/comment tokens after a dropped rule."""
        while tokens and tokens[-1].type in ("whitespace", "comment"):
            tokens.pop()
