"""Parse a bounded subset of Windows Event Log XML from untrusted telemetry."""

from dataclasses import dataclass
import re
import xml.etree.ElementTree as ET

MAX_WINDOWS_XML_BYTES = 64 * 1024
MAX_EVENT_DATA_ITEMS = 64
MAX_VALUE_CHARS = 512
MAX_XML_ELEMENTS = 256
MAX_XML_DEPTH = 16
NAMESPACE = "{http://schemas.microsoft.com/win/2004/08/events/event}"
_FORBIDDEN_XML = re.compile(r"<!DOCTYPE|<!ENTITY|<\?xml-stylesheet", re.IGNORECASE)
_XML_DECLARATION = re.compile(r"<\?xml\s+([^?]*)\?>")
_ENCODING = re.compile(r"\bencoding\s*=\s*(['\"])([^'\"]+)\1", re.IGNORECASE)


@dataclass(frozen=True)
class WindowsEventXml:
    event_id: str | None
    channel: str | None
    provider: str | None
    computer: str | None
    event_record_id: str | None
    system_time: str | None
    activity_id: str | None
    event_data: dict[str, str]


@dataclass(frozen=True)
class WindowsXmlParseResult:
    parsed: WindowsEventXml | None
    error: str | None = None


class _RejectedXml(ValueError):
    pass


class _BoundedTree(ET.TreeBuilder):
    def __init__(self):
        super().__init__()
        self.depth = 0
        self.elements = 0

    def start(self, tag, attrs):
        self.depth += 1
        self.elements += 1
        if self.depth > MAX_XML_DEPTH or self.elements > MAX_XML_ELEMENTS:
            raise _RejectedXml("event_original_xml_structure_limit")
        return super().start(tag, attrs)

    def end(self, tag):
        self.depth -= 1
        return super().end(tag)

    def doctype(self, name, pubid, system):
        raise _RejectedXml("unsafe_event_original_xml")


def _value(value: str | None) -> str | None:
    if value is None:
        return None
    if len(value) > MAX_VALUE_CHARS:
        raise _RejectedXml("event_original_xml_value_limit")
    if any(ord(ch) < 32 for ch in value.strip()):
        raise _RejectedXml("invalid_event_original_xml_field")
    return value.strip() or None


def _sections(parent: ET.Element, namespace: str) -> dict[str, ET.Element]:
    sections = {}
    seen = set()
    for child in parent:
        name = child.tag.removeprefix(namespace)
        if (namespace and not child.tag.startswith(namespace)) or "}" in name:
            raise _RejectedXml("unexpected_event_original_namespace")
        if name.casefold() in seen:
            raise _RejectedXml("duplicate_event_original_xml_field")
        sections[name] = child
        seen.add(name.casefold())
    return sections


def _parse_event(root: ET.Element) -> WindowsEventXml:
    if root.tag not in {"Event", NAMESPACE + "Event"}:
        raise _RejectedXml("unexpected_event_original_root")
    namespace = NAMESPACE if root.tag.startswith(NAMESPACE) else ""
    sections = _sections(root, namespace)
    if "System" not in sections:
        raise _RejectedXml("invalid_event_original_xml_field")
    system = _sections(sections["System"], namespace)

    def field(name: str, attribute: str | None = None) -> str | None:
        elem = system.get(name)
        if elem is None:
            return None
        if len(elem) or (attribute is not None and (elem.text or "").strip()):
            raise _RejectedXml("invalid_event_original_xml_field")
        value = _value(elem.get(attribute) if attribute else elem.text)
        if value is None and name != "Correlation":
            raise _RejectedXml("invalid_event_original_xml_field")
        return value

    data = {}
    seen = set()
    if "EventData" in sections:
        parent = sections["EventData"]
        if len(parent) > MAX_EVENT_DATA_ITEMS:
            raise _RejectedXml("event_original_xml_structure_limit")
        for item in parent:
            if item.tag != namespace + "Data" or len(item):
                raise _RejectedXml("invalid_event_original_xml_field")
            key = _value(item.get("Name"))
            value = _value(item.text)
            if key is None:
                continue
            if key.casefold() in seen:
                raise _RejectedXml("duplicate_event_original_xml_field")
            seen.add(key.casefold())
            if value is not None:
                data[key] = value

    return WindowsEventXml(
        event_id=field("EventID"), channel=field("Channel"), provider=field("Provider", "Name"),
        computer=field("Computer"), event_record_id=field("EventRecordID"),
        system_time=field("TimeCreated", "SystemTime"), activity_id=field("Correlation", "ActivityID"),
        event_data=data,
    )


def parse_windows_event_xml(xml_text: object) -> WindowsXmlParseResult:
    if xml_text is None:
        return WindowsXmlParseResult(None)
    if not isinstance(xml_text, str):
        return WindowsXmlParseResult(None, "invalid_event_original_type")
    if len(xml_text) > MAX_WINDOWS_XML_BYTES:
        return WindowsXmlParseResult(None, "oversized_event_original_xml")
    try:
        if len(xml_text.encode("utf-8")) > MAX_WINDOWS_XML_BYTES:
            raise _RejectedXml("oversized_event_original_xml")
        if not xml_text.strip():
            return WindowsXmlParseResult(None)
        if _FORBIDDEN_XML.search(xml_text):
            raise _RejectedXml("unsafe_event_original_xml")
        declaration = _XML_DECLARATION.match(xml_text.lstrip("\ufeff \t\r\n"))
        if declaration and (encoding := _ENCODING.search(declaration[1])) and encoding[2].lower() not in {"utf-8", "utf-16"}:
            raise _RejectedXml("invalid_event_original_xml")
        return WindowsXmlParseResult(_parse_event(ET.fromstring(
            xml_text.strip(), parser=ET.XMLParser(target=_BoundedTree()),
        )))
    except _RejectedXml as exc:
        return WindowsXmlParseResult(None, str(exc))
    except (ET.ParseError, UnicodeError, ValueError, LookupError):
        return WindowsXmlParseResult(None, "invalid_event_original_xml")
