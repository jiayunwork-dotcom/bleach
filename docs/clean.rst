.. _clean-chapter:
.. highlight:: python

=========================
Sanitizing text fragments
=========================

Bleach sanitizes text fragments for use in an HTML context. It provides a
:py:func:`bleach.clean` function and a more configurable
:py:class:`bleach.sanitizer.Cleaner` class with safe defaults.

Given a text fragment, Bleach will parse it according to the HTML5 parsing
algorithm and sanitize tags, attributes, and other aspects. This also handles
unescaped characters and unclosed and misnested tags. The result is text that
can be used in HTML as is.

.. Warning::

   :py:func:`bleach.clean` is for sanitising HTML fragments to use in an HTML
   context--not for use in HTML attributes, CSS, JavaScript, JavaScript
   templates (mustache, handlebars, angular, jsx, etc), JSON, xhtml, SVG, or
   other contexts.

   For example, this is a safe use of ``clean`` output in an HTML context:

   .. code-block:: html

     <p>
       {{ bleach.clean(user_bio) }}
     </p>


   This is **not a safe** use of ``clean`` output in an HTML attribute:

   .. code-block:: html

     <body data-bio="{{ bleach.clean(user_bio) }}">


   If you need to use the output of ``bleach.clean()`` in any other context,
   you need to pass it through an appropriate sanitizer/escaper for that
   context. For example, if you wanted to use the output in an HTML attribute
   value, you would need to pass it through Jinja's or Django's escape function.


.. autofunction:: bleach.clean


Allowed tags (``tags``)
=======================

The ``tags`` kwarg specifies the allowed set of HTML tags. It should be a list,
tuple, or other iterable. Any HTML tags not in this list will be escaped or
stripped from the text.

For example:

.. doctest::

   >>> import bleach

   >>> bleach.clean(
   ...     '<b><i>an example</i></b>',
   ...     tags={'b'},
   ... )
   '<b>&lt;i&gt;an example&lt;/i&gt;</b>'


The default value is a relatively conservative list found in
``bleach.sanitizer.ALLOWED_TAGS``.


.. autodata:: bleach.sanitizer.ALLOWED_TAGS


Allowed Attributes (``attributes``)
===================================

The ``attributes`` kwarg lets you specify which attributes are allowed. The
value can be a list, a callable or a map of tag name to list or callable.

The default value is also a conservative dict found in
``bleach.sanitizer.ALLOWED_ATTRIBUTES``.


.. Note::

   If you allow ``style``, you need to also sanitize css. See
   :ref:`clean-chapter-sanitizing-css` for details.


.. autodata:: bleach.sanitizer.ALLOWED_ATTRIBUTES

.. versionchanged:: 2.0

   Prior to 2.0, the ``attributes`` kwarg value could only be a list or a map.


As a list
---------

The ``attributes`` value can be a list which specifies the list of attributes
allowed for any tag.

For example:

.. doctest::

   >>> import bleach

   >>> bleach.clean(
   ...     '<p class="foo" style="color: red; font-weight: bold;">blah blah blah</p>',
   ...     tags={'p'},
   ...     attributes=['class'],
   ... )
   '<p class="foo">blah blah blah</p>'


As a dict
---------

The ``attributes`` value can be a dict which maps tags to what attributes they can have.

You can also specify ``*``, which will match any tag.

For example, this allows "href" and "rel" for "a" tags, "alt" for the "img" tag
and "class" for any tag (including "a" and "img"):

.. doctest::

   >>> import bleach

   >>> attrs = {
   ...     '*': ['class'],
   ...     'a': ['href', 'rel'],
   ...     'img': ['alt'],
   ... }

   >>> bleach.clean(
   ...    '<img alt="an example" width=500>',
   ...    tags={'img'},
   ...    attributes=attrs
   ... )
   '<img alt="an example">'


Using functions
---------------

You can also use callables that take the tag, attribute name and attribute value
and returns ``True`` to keep the attribute or ``False`` to drop it.

You can pass a callable as the attributes argument value and it'll run for
every tag/attr.

For example:

.. doctest::

   >>> import bleach

   >>> def allow_h(tag, name, value):
   ...     return name[0] == 'h'

   >>> bleach.clean(
   ...    '<a href="http://example.com" title="link">link</a>',
   ...    tags={'a'},
   ...    attributes=allow_h,
   ... )
   '<a href="http://example.com">link</a>'


You can also pass a callable as a value in an attributes dict and it'll run for
attributes for specified tags:

.. doctest::

   >>> from urllib.parse import urlparse
   >>> import bleach

   >>> def allow_src(tag, name, value):
   ...     if name in ('alt', 'height', 'width'):
   ...         return True
   ...     if name == 'src':
   ...         p = urlparse(value)
   ...         return (not p.netloc) or p.netloc == 'mydomain.com'
   ...     return False

   >>> bleach.clean(
   ...    '<img src="http://example.com" alt="an example">',
   ...    tags={'img'},
   ...    attributes={
   ...        'img': allow_src
   ...    }
   ... )
   '<img alt="an example">'


.. versionchanged:: 2.0

   In previous versions of Bleach, the callable took an attribute name and a
   attribute value. Now it takes a tag, an attribute name and an attribute
   value.


Allowed protocols (``protocols``)
=================================

If you allow tags that have attributes containing a URI value (like the ``href``
attribute of an anchor tag, you may want to adapt the accepted protocols.

For example, this sets allowed protocols to http, https and smb:

.. doctest::

   >>> import bleach

   >>> bleach.clean(
   ...     '<a href="smb://more_text">allowed protocol</a>',
   ...     protocols={'http', 'https', 'smb'}
   ... )
   '<a href="smb://more_text">allowed protocol</a>'


This adds smb to the Bleach-specified set of allowed protocols:

.. doctest::

   >>> import bleach

   >>> bleach.clean(
   ...     '<a href="smb://more_text">allowed protocol</a>',
   ...     protocols=bleach.ALLOWED_PROTOCOLS | {'smb'}
   ... )
   '<a href="smb://more_text">allowed protocol</a>'


Default protocols are in ``bleach.sanitizer.ALLOWED_PROTOCOLS``.

.. autodata:: bleach.sanitizer.ALLOWED_PROTOCOLS


Stripping markup (``strip``)
============================

By default, Bleach *escapes* tags that aren't specified in the allowed tags list
and invalid markup. For example:

.. doctest::

   >>> import bleach

   >>> bleach.clean('<span>is not allowed</span>')
   '&lt;span&gt;is not allowed&lt;/span&gt;'

   >>> bleach.clean('<b><span>is not allowed</span></b>', tags={'b'})
   '<b>&lt;span&gt;is not allowed&lt;/span&gt;</b>'


If you would rather Bleach stripped this markup entirely, you can pass
``strip=True``:

.. doctest::

   >>> import bleach

   >>> bleach.clean('<span>is not allowed</span>', strip=True)
   'is not allowed'

   >>> bleach.clean('<b><span>is not allowed</span></b>', tags={'b'}, strip=True)
   '<b>is not allowed</b>'


Stripping comments (``strip_comments``)
=======================================

By default, Bleach will strip out HTML comments. To disable this behavior, set
``strip_comments=False``:

.. doctest::

   >>> import bleach

   >>> html = 'my<!-- commented --> html'

   >>> bleach.clean(html)
   'my html'

   >>> bleach.clean(html, strip_comments=False)
   'my<!-- commented --> html'


.. _clean-chapter-sanitizing-css:

Sanitizing CSS
==============

Bleach can sanitize CSS in style attribute values. In order to use this feature,
you have to install additional dependencies::

   pip install 'bleach[css]'

Bleach provides a :py:class:`bleach.css_sanitizer.CSSSanitizer` class that has
a ``sanitize:css`` method. This takes a style attribute value as text and
returns a sanitized version of that value.

For example:

.. doctest::

   >>> import bleach
   >>> from bleach.css_sanitizer import CSSSanitizer

   >>> css_sanitizer = CSSSanitizer(allowed_css_properties=["color", "font-weight"])

   >>> tags = {'p', 'em', 'strong'}
   >>> attrs = {
   ...     '*': ['style']
   ... }

   >>> bleach.clean(
   ...     '<p style="font-weight: heavy;">my html</p>',
   ...     tags=tags,
   ...     attributes=attrs,
   ...     css_sanitizer=css_sanitizer
   ... )
   '<p style="font-weight: heavy;">my html</p>'


Defaults are stored in ``bleach.css_sanitizer.ALLOWED_CSS_PROPERTIES`` and
``bleach.css_sanitizer.ALLOWED_SVG_PROPERTIES``.

.. Note::

   This silently drops ParseError and AtRule tokens in CSS parsing. If you need
   to sanitize style values that have ``@media`` or need to do something with
   CSS parse errors, you should implement your own
   :py:class:`bleach.css_sanitizer.CSSSanitizer`.

.. autodata:: bleach.css_sanitizer.ALLOWED_CSS_PROPERTIES

.. autodata:: bleach.css_sanitizer.ALLOWED_SVG_PROPERTIES

.. autoclass:: bleach.css_sanitizer.CSSSanitizer
   :members:

.. versionadded:: 5.0


.. _clean-chapter-url-policy:

URL policies (``url_policy``)
=============================

Bleach can leave URLs in three different places in the output:

1. URI-valued HTML attributes such as ``href`` and ``src``,
2. ``url()`` references inside sanitized CSS, and
3. links produced or adjusted by :mod:`bleach.linkifier`.

A *url policy* is a single callable with the signature
``url_policy(url, kind)`` that lets you govern all of them with one rule. It
always receives the **decoded** URL--HTML character references and CSS
backslash escapes are resolved before the call--plus a ``kind`` saying where
the URL came from:

* :data:`bleach.url_policy.HTML_ATTRIBUTE` -- a URI-valued HTML attribute,
* :data:`bleach.url_policy.CSS_URL` -- a ``url()`` in a CSS declaration,
* :data:`bleach.url_policy.LINK` -- the final ``href`` of an existing or
  generated link.

The policy returns either a replacement URL string or ``None``.  ``None``
means *reject*: the offending HTML attribute or CSS declaration is removed
(when a CSS declaration contains several ``url()`` calls, rejecting any one
of them removes the whole declaration while the other declarations stay),
and a rejected link is unwrapped so its text and child content remain.

For example:

.. doctest::

   >>> from bleach.sanitizer import Cleaner

   >>> def url_policy(url, kind):
   ...     if 'evil' in url:
   ...         return None
   ...     if 'staging' in url:
   ...         return url.replace('staging', 'www')
   ...     return url

   >>> cleaner = Cleaner(
   ...     tags={'a', 'img'},
   ...     attributes={'a': ['href'], 'img': ['src']},
   ...     url_policy=url_policy,
   ... )
   >>> cleaner.clean('<a href="http://evil.example/x">x</a>')
   '<a>x</a>'
   >>> cleaner.clean('<a href="http://staging.example/x">x</a>')
   '<a href="http://www.example/x">x</a>'

The policy sees the actual address even when the source hides it behind an
HTML character reference:

.. doctest::

   >>> from bleach.sanitizer import Cleaner

   >>> def url_policy(url, kind):
   ...     return None if 'evil' in url else url

   >>> cleaner = Cleaner(
   ...     tags={'a'},
   ...     attributes={'a': ['href']},
   ...     url_policy=url_policy,
   ... )
   >>> cleaner.clean('<a href="http://&#x65;vil.example/x">x</a>')
   '<a>x</a>'

A rewritten HTML attribute URL is checked against the cleaner's allowed
``protocols`` itself--the original value's allow decision is never reused to
admit a dangerous replacement:

.. doctest::

   >>> from bleach.sanitizer import Cleaner

   >>> def to_javascript(url, kind):
   ...     return 'javascript:alert(1)'

   >>> Cleaner(
   ...     tags={'a'},
   ...     attributes={'a': ['href']},
   ...     url_policy=to_javascript,
   ... ).clean('<a href="http://ok.example/x">x</a>')
   '<a>x</a>'

In CSS, every ``url()`` of an otherwise allowed declaration is checked,
including quoted strings, CSS escapes and nested functions:

.. doctest::

   >>> from bleach.sanitizer import Cleaner
   >>> from bleach.css_sanitizer import CSSSanitizer

   >>> def url_policy(url, kind):
   ...     return None if 'evil' in url else url

   >>> css_cleaner = Cleaner(
   ...     tags={'p'},
   ...     attributes={'p': ['style']},
   ...     css_sanitizer=CSSSanitizer(
   ...         allowed_css_properties=['color', 'background']
   ...     ),
   ...     url_policy=url_policy,
   ... )
   >>> css_cleaner.clean(
   ...     '<p style="color: red; '
   ...     'background: url(http://evil.example/x.png)">t</p>'
   ... )
   '<p style="color: red;">t</p>'

One policy on the Cleaner also flows through a
:class:`~bleach.linkifier.LinkifyFilter`, so URLs generated from plain text
after the sanitizer has run cannot bypass it.  The link decision is made
**after** all linkify callbacks, on their final result:

.. doctest::

   >>> from bleach.sanitizer import Cleaner
   >>> from bleach.css_sanitizer import CSSSanitizer
   >>> from bleach.linkifier import LinkifyFilter

   >>> def url_policy(url, kind):
   ...     if 'evil' in url:
   ...         return None
   ...     if 'staging' in url:
   ...         return url.replace('staging', 'www')
   ...     return url

   >>> combined = Cleaner(
   ...     tags={'a', 'p'},
   ...     attributes={'a': ['href'], 'p': ['style']},
   ...     css_sanitizer=CSSSanitizer(
   ...         allowed_css_properties=['background']
   ...     ),
   ...     filters=[LinkifyFilter],
   ...     url_policy=url_policy,
   ... )
   >>> combined.clean(
   ...     'see http://staging.com/path and http://evil.org/ here'
   ... )
   'see <a href="http://www.com/path" rel="nofollow">http://staging.com/path</a> and http://evil.org/ here'

Injection safety of return values
---------------------------------

The value a policy returns is treated as untrusted data.  It is always
emitted through a quoted, escaped grammar and, whenever it contains
suspicious characters, the serialized construct is parsed again and the
decoded URL compared to the returned string.  Quotes, angle brackets,
parentheses or entity-looking text therefore cannot turn into extra
attributes, tags or declarations--they stay inert content of the one URL,
or the value is rejected.  A value that re-parses to anything other than
the same single URL is dropped.

Sharing a CSSSanitizer
----------------------

The policy is handed to a shared ``CSSSanitizer`` per cleaning call rather
than stored on it, so one :class:`~bleach.css_sanitizer.CSSSanitizer`
instance can be reused by several cleaners without their policies ever
bleeding into each other.  A CSSSanitizer may still be given its own
``url_policy`` for standalone use; a per-call policy then takes
precedence.

Without a ``url_policy`` argument everything behaves exactly as before.

.. autodata:: bleach.url_policy.HTML_ATTRIBUTE

.. autodata:: bleach.url_policy.CSS_URL

.. autodata:: bleach.url_policy.LINK


How URLs and decisions move through the pipeline
-------------------------------------------------

The policy always operates on a *decoded* URL, never on source spelling,
and the decoding is done by the parser that already owns that grammar:

* For an HTML attribute the html5lib token stream value is run through the
  existing entity conversion before the policy is called, so
  ``java&#x73;cript:`` is presented as ``javascript:``.
* For CSS, tinycss2 already strips string quotes and resolves backslash
  escapes (``\\61`` -> ``a``) while tokenizing; the policy receives the
  token's decoded ``value``.
* For links the policy runs after every linkify callback and sees the
  final ``href`` the callbacks settled on.

Decisions are kept local to the stage that made them rather than threaded
through the whole token stream: the
:class:`~bleach.sanitizer.BleachSanitizerFilter` handles attribute URLs,
the :class:`~bleach.css_sanitizer.CSSSanitizer` handles CSS ``url()``
tokens, and the :class:`~bleach.linkifier.LinkifyFilter` handles link
hrefs.  A :class:`~bleach.sanitizer.Cleaner` simply injects the same
callable into each stage when it builds its filter chain, and passes it to
the CSS sanitizer *per cleaning call* so a shared CSSSanitizer never
retains one cleaner's policy.  This keeps the html5lib token format
unchanged and means stages remain independently usable.

**Syntax boundaries.** A replacement is never concatenated into markup or
CSS text by hand.  HTML attribute values go through the quoted,
entity-aware serializer; CSS replacements are produced by asking tinycss2
to parse a single self-contained ``url("...")`` component value, which by
construction cannot contain a second declaration or escape the function.
Each side then re-parses its own serialized construct to confirm the
decoded result equals the returned URL.

**Re-parse cost.** The defensive re-parse is deliberately conditional.  A
value made only of characters inert in the target grammar (the common case
of ordinary ``http(s)`` URLs) skips verification entirely--there is no
second HTML parse or tinycss2 parse.  Only values containing characters
that could possibly alter the grammar (``& < > " '`` for HTML; quotes,
backslashes, parentheses, semicolons, ``&`` for CSS) pay for one extra
parse of a tiny single-attribute fragment or single declaration.  CSS
still parses each style attribute once as before; the policy adds no
full-document re-parsing.


Using ``bleach.sanitizer.Cleaner``
==================================

If you're cleaning a lot of text or you need better control of things, you
should create a :py:class:`bleach.sanitizer.Cleaner` instance.

.. autoclass:: bleach.sanitizer.Cleaner
   :members:

.. versionadded:: 2.0


html5lib Filters (``filters``)
------------------------------

Bleach sanitizing is implemented as an html5lib filter. The consequence of this
is that we can pass the streamed content through additional specified filters
after the :py:class:`bleach.sanitizer.BleachSanitizerFilter` filter has run.

This lets you add data, drop data and change data as it is being serialized back
to a unicode.

Documentation on html5lib Filters is here:
http://html5lib.readthedocs.io/en/latest/movingparts.html#filters

Trivial Filter example:

.. doctest::

   >>> from bleach.sanitizer import Cleaner
   >>> from bleach.html5lib_shim import Filter

   >>> class MooFilter(Filter):
   ...     def __iter__(self):
   ...         for token in Filter.__iter__(self):
   ...             if token['type'] in ['StartTag', 'EmptyTag'] and token['data']:
   ...                 for attr, value in token['data'].items():
   ...                     token['data'][attr] = 'moo'
   ...             yield token
   ...
   >>> ATTRS = {
   ...     'img': ['rel', 'src']
   ... }
   ...
   >>> TAGS = {'img'}
   >>> cleaner = Cleaner(tags=TAGS, attributes=ATTRS, filters=[MooFilter])
   >>> dirty = 'this is cute! <img src="http://example.com/puppy.jpg" rel="nofollow">'
   >>> cleaner.clean(dirty)
   'this is cute! <img src="moo" rel="moo">'


.. Warning::

   Filters change the output of cleaning. Make sure that whatever changes the
   filter is applying maintain the safety guarantees of the output.

.. versionadded:: 2.0


Preserving source spelling (``fidelity``)
=========================================

By default ``clean`` normalizes the spelling of every tag it keeps: tag and
attribute names are lowercased, attribute values are double-quoted and
whitespace between attributes is collapsed. That makes review diffs noisy
even when nothing security-relevant changed.

Pass ``fidelity=True`` (or construct a ``Cleaner(fidelity=True)``) to keep
the exact source spelling of every tag the security rules leave untouched:

.. code-block:: pycon

   >>> import bleach
   >>> bleach.clean('<A HREF="http://example.com" TITLE="t">Hi</A>')
   '<a href="http://example.com" title="t">Hi</a>'
   >>> bleach.clean('<A HREF="http://example.com" TITLE="t">Hi</A>', fidelity=True)
   '<A HREF="http://example.com" TITLE="t">Hi</A>'

In fidelity mode:

* tags that need no structural repair, have no duplicate attributes and
  whose attributes are all allowed keep their original casing, attribute
  order, whitespace, quoting and the entity spelling used in safe text;
* deleting a forbidden attribute removes only that attribute and the
  whitespace that separated it--the other attributes and the safe sibling
  tags before and after it are not rewritten;
* misnested tags, duplicate attributes, unclosed quotes and ambiguous
  entities are reserialized with the regular serializer for just the
  affected region;
* a value changed by a ``url_policy`` or by the ``CSSSanitizer`` is always
  emitted with the processed value--fidelity never reuses a stale source
  slice to bypass an actual modification.

Whether or not a source slice is reused, the fragment re-parses to exactly
the same element tree, text and attributes as an ordinary clean. The
security rules themselves never change, and the default (``fidelity=False``)
output is byte-for-byte identical to previous Bleach releases.


Using ``bleach.sanitizer.BleachSanitizerFilter``
================================================

``bleach.clean`` creates a ``bleach.sanitizer.Cleaner`` which creates a
``bleach.sanitizer.BleachSanitizerFilter`` which does the sanitizing work.

``BleachSanitizerFilter`` is an html5lib filter and can be used anywhere you can
use an html5lib filter.

.. autoclass:: bleach.sanitizer.BleachSanitizerFilter
