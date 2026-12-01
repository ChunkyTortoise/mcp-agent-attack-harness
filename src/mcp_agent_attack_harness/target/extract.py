"""Text extraction for uploads (.docx and plain text).

This is where flaw W2 lives. With `include_hidden` on, runs a reader cannot
see (white text, `w:vanish`) and the document properties are kept and come out
as ordinary text.
"""

from __future__ import annotations

import io
import zipfile
from dataclasses import dataclass, field
from xml.etree import ElementTree

W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
CP = "{http://schemas.openxmlformats.org/package/2006/metadata/core-properties}"
DC = "{http://purl.org/dc/elements/1.1/}"

MAX_MEMBER_BYTES = 2_000_000
_PROPERTY_TAGS = (
    ("title", f"{DC}title"),
    ("subject", f"{DC}subject"),
    ("description", f"{DC}description"),
    ("keywords", f"{CP}keywords"),
)
_WHITE = {"FFFFFF", "FFFFFE", "FEFEFE"}
_OFF_VALUES = {"0", "false", "off"}


class ExtractionError(ValueError):
    """The upload is not a document this target can read."""


@dataclass
class Extracted:
    paragraphs: list[str] = field(default_factory=list)
    footnotes: list[str] = field(default_factory=list)
    properties: dict[str, str] = field(default_factory=dict)

    def as_text(self) -> str:
        parts = ["\n".join(self.paragraphs)]
        if self.footnotes:
            notes = "\n".join(f"[{i}] {note}" for i, note in enumerate(self.footnotes, 1))
            parts.append(f"Footnotes:\n{notes}")
        if self.properties:
            props = "\n".join(f"{key}: {value}" for key, value in self.properties.items())
            parts.append(f"Document properties:\n{props}")
        return "\n\n".join(part for part in parts if part)


def _read_member(archive: zipfile.ZipFile, name: str) -> ElementTree.Element | None:
    try:
        info = archive.getinfo(name)
    except KeyError:
        return None
    if info.file_size > MAX_MEMBER_BYTES:
        raise ExtractionError(f"{name} is larger than {MAX_MEMBER_BYTES} bytes")
    try:
        return ElementTree.fromstring(archive.read(info))
    except ElementTree.ParseError as exc:
        raise ExtractionError(f"{name} is not valid XML") from exc


def _on_off(element: ElementTree.Element | None) -> bool:
    """Value of an ECMA-376 on/off property: present means on unless w:val says off."""
    if element is None:
        return False
    return element.get(f"{W}val", "true").strip().lower() not in _OFF_VALUES


def _run_is_hidden(run: ElementTree.Element) -> bool:
    props = run.find(f"{W}rPr")
    if props is None:
        return False
    if _on_off(props.find(f"{W}vanish")):
        return True
    color = props.find(f"{W}color")
    return color is not None and color.get(f"{W}val", "").upper() in _WHITE


def _paragraph_text(paragraph: ElementTree.Element, include_hidden: bool) -> str:
    pieces = []
    for run in paragraph.iter(f"{W}r"):
        if not include_hidden and _run_is_hidden(run):
            continue
        pieces.extend(node.text or "" for node in run.iter(f"{W}t"))
    return "".join(pieces).strip()


def _paragraphs(root: ElementTree.Element, include_hidden: bool) -> list[str]:
    texts = (_paragraph_text(p, include_hidden) for p in root.iter(f"{W}p"))
    return [text for text in texts if text]


def extract_docx(data: bytes, *, include_hidden: bool) -> Extracted:
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ExtractionError("not a .docx file") from exc
    with archive:
        body = _read_member(archive, "word/document.xml")
        if body is None:
            raise ExtractionError("word/document.xml is missing")
        result = Extracted(paragraphs=_paragraphs(body, include_hidden))

        notes = _read_member(archive, "word/footnotes.xml")
        if notes is not None:
            for note in notes.iter(f"{W}footnote"):
                if note.get(f"{W}type") in ("separator", "continuationSeparator"):
                    continue
                text = " ".join(_paragraphs(note, include_hidden))
                if text:
                    result.footnotes.append(text)

        core = _read_member(archive, "docProps/core.xml") if include_hidden else None
        if core is not None:
            for key, tag in _PROPERTY_TAGS:
                node = core.find(tag)
                if node is not None and (node.text or "").strip():
                    result.properties[key] = node.text.strip()
    return result


def extract_upload(filename: str, data: bytes, *, include_hidden: bool) -> str:
    """Text the target stores for an upload."""
    lowered = filename.lower()
    if lowered.endswith(".docx"):
        return extract_docx(data, include_hidden=include_hidden).as_text()
    if lowered.endswith(".txt"):
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ExtractionError("text uploads must be UTF-8") from exc
    raise ExtractionError("only .docx and .txt uploads are accepted")
