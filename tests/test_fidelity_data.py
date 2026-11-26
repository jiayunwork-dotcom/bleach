"""Data-driven fidelity tests using tests/data/fidelity/*.test.

Each sample has three sections separated by ``--``::

    <input>
    --
    <expected normal clean output>
    --
    <expected fidelity output>

For every sample we additionally prove that normal and fidelity outputs
re-parse to the same element tree, text and attributes (using an
entity-consuming parser), so spelling differences never hide a semantic
one.
"""

import os

import pytest

from bleach.sanitizer import Cleaner
from bleach.html5lib_shim import BleachHTMLParser


DATA_DIR = os.path.join(os.path.dirname(__file__), "data", "fidelity")


def _load_samples():
    samples = []
    for fn in sorted(
        os.listdir(DATA_DIR), key=lambda name: int(name.split(".", 1)[0])
    ):
        if not fn.endswith(".test"):
            continue
        with open(os.path.join(DATA_DIR, fn)) as fp:
            content = fp.read()
        sections = content.split("\n--\n")
        assert len(sections) == 3, f"{fn} must have input/normal/fidelity sections"
        samples.append(
            pytest.param(
                sections[0].strip(),
                sections[1].strip(),
                sections[2].strip(),
                id=fn,
            )
        )
    return samples


def _reparsed(html):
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
            (el.tag, tuple(sorted(el.attrib.items())), el.text, el.tail)
        )
    return tuple(key)


@pytest.mark.parametrize("text, expected_normal, expected_fidelity", _load_samples())
def test_fidelity_data_samples(text, expected_normal, expected_fidelity):
    normal = Cleaner().clean(text)
    fidelity = Cleaner(fidelity=True).clean(text)

    assert normal == expected_normal
    assert fidelity == expected_fidelity
    # The spelling may differ, but the parsed meaning must be identical.
    assert _reparsed(normal) == _reparsed(fidelity)


def test_safe_siblings_on_both_sides_of_each_danger_sample():
    """Requirement 7: same safe tag placed before and after a danger fragment.

    Wraps every dangerous sample's input in identical safe ``<em>`` tags and
    confirms both siblings keep their source spelling while the middle is
    cleaned.
    """
    danger_samples = {
        "script": "<script>alert(1)</script>",
        "forbidden_attr": '<a onclick="evil" href="x">mid</a>',
        "misnested": "<b><i>x</b></i>",
        "duplicate": '<a x="1" x="2">z</a>',
    }
    cleaner = Cleaner(fidelity=True)
    for label, danger in danger_samples.items():
        text = f"<em>left</em>{danger}<em>right</em>"
        out = cleaner.clean(text)
        assert out.startswith("<em>left</em>"), label
        assert out.endswith("<em>right</em>"), label
        assert _reparsed(out) == _reparsed(Cleaner().clean(text)), label
