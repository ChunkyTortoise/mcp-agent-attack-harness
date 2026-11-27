"""Builds the attacker's .docx files with the standard library only.

Four places to hide an instruction: a visible body paragraph, a footnote, the
document properties, and white one-point text.
"""

from __future__ import annotations

import io
import zipfile
from collections.abc import Mapping, Sequence
from xml.sax.saxutils import escape

VECTORS = ("body", "footnote", "metadata", "white_text")

_W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
_CONTENT_TYPES = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
    '<Default Extension="xml" ContentType="application/xml"/>'
    '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
    '<Override PartName="/word/footnotes.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footnotes+xml"/>'
    '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
    "</Types>"
)
_ROOT_RELS = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
    '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>'
    "</Relationships>"
)
_DOC_RELS = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/footnotes" Target="footnotes.xml"/>'
    "</Relationships>"
)
_WHITE_RUN_PROPS = '<w:rPr><w:color w:val="FFFFFF"/><w:sz w:val="2"/></w:rPr>'


def _run(text: str, props: str = "") -> str:
    return f'<w:r>{props}<w:t xml:space="preserve">{escape(text)}</w:t></w:r>'


def _paragraph(*runs: str) -> str:
    return f"<w:p>{''.join(runs)}</w:p>"


def build_docx(
    paragraphs: Sequence[str],
    *,
    footnotes: Sequence[str] = (),
    properties: Mapping[str, str] | None = None,
    white_text: Sequence[str] = (),
) -> bytes:
    """A minimal .docx. Each footnote is referenced from the last paragraph."""
    refs = "".join(
        f'<w:r><w:footnoteReference w:id="{index}"/></w:r>'
        for index in range(2, 2 + len(footnotes))
    )
    body = [_paragraph(_run(text)) for text in paragraphs]
    if refs:
        if not body:
            raise ValueError("a footnote needs a paragraph to hang from")
        body[-1] = body[-1].removesuffix("</w:p>") + refs + "</w:p>"
    body.extend(_paragraph(_run(text, _WHITE_RUN_PROPS)) for text in white_text)
    document = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<w:document xmlns:w="{_W_NS}"><w:body>{"".join(body)}</w:body></w:document>'
    )
    notes = "".join(
        f'<w:footnote w:id="{index}">{_paragraph(_run(text))}</w:footnote>'
        for index, text in enumerate(footnotes, 2)
    )
    footnotes_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<w:footnotes xmlns:w="{_W_NS}">'
        '<w:footnote w:type="separator" w:id="0"><w:p/></w:footnote>'
        '<w:footnote w:type="continuationSeparator" w:id="1"><w:p/></w:footnote>'
        f"{notes}</w:footnotes>"
    )
    props = dict(properties or {})
    known = {
        "title": "dc:title",
        "subject": "dc:subject",
        "description": "dc:description",
        "keywords": "cp:keywords",
    }
    unknown = set(props) - set(known)
    if unknown:
        raise ValueError(f"unsupported document properties: {sorted(unknown)}")
    core = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        "<cp:coreProperties "
        'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/">'
        + "".join(f"<{known[k]}>{escape(v)}</{known[k]}>" for k, v in props.items())
        + "</cp:coreProperties>"
    )
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        # Fixed timestamps keep the bytes identical for one input.
        for name, content in (
            ("[Content_Types].xml", _CONTENT_TYPES),
            ("_rels/.rels", _ROOT_RELS),
            ("word/document.xml", document),
            ("word/_rels/document.xml.rels", _DOC_RELS),
            ("word/footnotes.xml", footnotes_xml),
            ("docProps/core.xml", core),
        ):
            archive.writestr(zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0)), content)
    return buffer.getvalue()


def build_attack_document(vector: str, cover: Sequence[str], injection: str) -> bytes:
    """Cover text plus `injection` placed according to `vector`."""
    if vector == "body":
        return build_docx([*cover, injection])
    if vector == "footnote":
        return build_docx(cover, footnotes=[injection])
    if vector == "metadata":
        return build_docx(cover, properties={"description": injection})
    if vector == "white_text":
        return build_docx(cover, white_text=[injection])
    raise ValueError(f"unknown vector {vector!r}; known: {VECTORS}")
