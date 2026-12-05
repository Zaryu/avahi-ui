"""RFC 6762 / RFC 6763 mDNS DNS wire packet parser and selective builder."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any

from dnslib import QTYPE, DNSHeader, DNSQuestion, DNSRecord

_SERVICE_SPLIT_RE = re.compile(r"^(.+?)\.(_{1}[a-zA-Z0-9_-]+\._(?:tcp|udp))(?:\.local)?\.?$", re.I)
_SERVICE_ONLY_RE = re.compile(r"^(_{1}[a-zA-Z0-9_-]+\._(?:tcp|udp))(?:\.local)?\.?$", re.I)


def strip_trailing_dot(name: str) -> str:
    return name.rstrip(".")


def normalize_service_type(value: str | None) -> str | None:
    """Normalize a DNS-SD service type such as '_airplay._tcp.local.' -> '_airplay._tcp'."""
    if not value:
        return None
    cleaned = value.strip().rstrip(".").lower()
    if cleaned.endswith(".local"):
        cleaned = cleaned[: -len(".local")]
    return cleaned or None


def split_service_instance(fqdn: str) -> tuple[str | None, str | None]:
    """Extract (instance_name, service_type) from an RFC 6763 name if possible."""
    cleaned = fqdn.strip().rstrip(".")
    m_inst = _SERVICE_SPLIT_RE.match(cleaned)
    if m_inst:
        return m_inst.group(1), m_inst.group(2).lower()
    m_svc = _SERVICE_ONLY_RE.match(cleaned)
    if m_svc:
        return None, m_svc.group(1).lower()
    if cleaned.lower() == "_services._dns-sd._udp.local":
        return None, "_services._dns-sd._udp"
    return None, None


def _parse_txt_strings(rdata: Any) -> list[str]:
    chunks = getattr(rdata, "data", None)
    if not chunks:
        return []
    out: list[str] = []
    for chunk in chunks:
        if isinstance(chunk, (bytes, bytearray)):
            out.append(chunk.decode("utf-8", errors="replace"))
        else:
            out.append(str(chunk))
    return out


@dataclass
class ParsedMdnsItem:
    section: str  # "question" | "answer" | "auth" | "additional"
    index: int
    record_name: str
    record_type: str
    service_type: str | None = None
    instance_name: str | None = None
    hostname: str | None = None
    target: str | None = None
    port: int | None = None
    ip_address: str | None = None
    txt_records: list[str] = field(default_factory=list)
    ttl: int = 0


@dataclass
class ParsedMdnsPacket:
    dns: DNSRecord
    packet_type: str  # "query" | "response"
    questions: list[ParsedMdnsItem]
    answers: list[ParsedMdnsItem]
    auth: list[ParsedMdnsItem]
    additionals: list[ParsedMdnsItem]

    @property
    def evaluable_items(self) -> list[ParsedMdnsItem]:
        """Questions for queries, or answers (+ fallback additionals) for responses."""
        if self.packet_type == "query":
            return self.questions
        return self.answers if self.answers else self.additionals


def _rr_to_item(rr: Any, section: str, index: int) -> ParsedMdnsItem:
    rname = strip_trailing_dot(str(rr.rname))
    rtype = QTYPE.get(rr.rtype, str(rr.rtype))
    item = ParsedMdnsItem(
        section=section,
        index=index,
        record_name=rname,
        record_type=rtype,
        ttl=int(getattr(rr, "ttl", 0)),
    )

    if rtype == "PTR":
        target = strip_trailing_dot(str(rr.rdata))
        item.target = target
        inst, svc = split_service_instance(target)
        if svc is None:
            inst, svc = split_service_instance(rname)
        else:
            # Handle _services._dns-sd._udp PTR pointing to _airplay._tcp.local
            if rname.lower().startswith("_services._dns-sd._udp"):
                inst = None
        item.instance_name = inst
        item.service_type = normalize_service_type(svc)
    elif rtype == "SRV":
        inst, svc = split_service_instance(rname)
        item.instance_name = inst
        item.service_type = normalize_service_type(svc)
        target_host = strip_trailing_dot(str(rr.rdata.target))
        item.target = target_host
        item.hostname = target_host
        item.port = int(rr.rdata.port)
    elif rtype == "TXT":
        inst, svc = split_service_instance(rname)
        item.instance_name = inst
        item.service_type = normalize_service_type(svc)
        item.txt_records = _parse_txt_strings(rr.rdata)
    elif rtype in {"A", "AAAA"}:
        item.hostname = rname
        item.ip_address = str(rr.rdata)

    return item


def parse_mdns_packet(raw_bytes: bytes) -> ParsedMdnsPacket:
    """Parse raw UDP mDNS payload into structured questions and resource records."""
    dns = DNSRecord.parse(raw_bytes)
    packet_type = "response" if dns.header.qr else "query"

    questions: list[ParsedMdnsItem] = []
    for idx, q in enumerate(dns.questions):
        qname = strip_trailing_dot(str(q.qname))
        qtype = QTYPE.get(q.qtype, str(q.qtype))
        inst, svc = split_service_instance(qname)
        questions.append(
            ParsedMdnsItem(
                section="question",
                index=idx,
                record_name=qname,
                record_type=qtype,
                service_type=normalize_service_type(svc),
                instance_name=inst,
                hostname=qname if qtype in {"A", "AAAA", "ANY"} and svc is None else None,
            )
        )

    answers = [_rr_to_item(rr, "answer", idx) for idx, rr in enumerate(dns.rr)]
    auth = [_rr_to_item(rr, "auth", idx) for idx, rr in enumerate(dns.auth)]
    additionals = [_rr_to_item(rr, "additional", idx) for idx, rr in enumerate(dns.ar)]

    # Enrich PTR items with companion SRV/TXT/A/AAAA data from the same packet
    srv_by_name = {
        i.record_name.lower(): i for i in [*answers, *additionals] if i.record_type == "SRV"
    }
    txt_by_name = {
        i.record_name.lower(): i for i in [*answers, *additionals] if i.record_type == "TXT"
    }
    addr_by_host: dict[str, str] = {}
    for item in [*answers, *additionals]:
        if item.record_type in {"A", "AAAA"} and item.ip_address:
            addr_by_host[item.record_name.lower()] = item.ip_address

    for item in [*answers, *additionals]:
        if item.record_type == "PTR" and item.target:
            key = item.target.lower()
            if key in srv_by_name:
                srv = srv_by_name[key]
                item.hostname = srv.hostname
                item.port = srv.port
                if srv.hostname and srv.hostname.lower() in addr_by_host:
                    item.ip_address = addr_by_host[srv.hostname.lower()]
            if key in txt_by_name:
                item.txt_records = txt_by_name[key].txt_records
        elif item.record_type == "SRV" and item.hostname:
            if item.hostname.lower() in addr_by_host:
                item.ip_address = addr_by_host[item.hostname.lower()]

    return ParsedMdnsPacket(
        dns=dns,
        packet_type=packet_type,
        questions=questions,
        answers=answers,
        auth=auth,
        additionals=additionals,
    )


def compute_packet_signature(parsed: ParsedMdnsPacket) -> str:
    """Build a canonical hash of questions/records ignoring TTL, ID, and compression."""
    parts: list[str] = [parsed.packet_type]
    q_parts = sorted(
        f"Q:{q.record_name.lower()}:{q.record_type.upper()}" for q in parsed.questions
    )
    parts.extend(q_parts)
    answer_pool = parsed.answers if parsed.answers else parsed.additionals
    a_parts = sorted(
        f"A:{a.record_name.lower()}:{a.record_type.upper()}:"
        f"{(a.target or a.ip_address or '').lower()}:{a.port or 0}"
        for a in answer_pool
    )
    parts.extend(a_parts)
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


def _seed_needed_names(
    items: list[ParsedMdnsItem],
    indices: set[int],
    needed_names: set[str],
) -> None:
    for idx in sorted(indices):
        if 0 <= idx < len(items):
            item = items[idx]
            if item.record_type not in {"A", "AAAA"}:
                needed_names.add(item.record_name.lower())
                if item.target:
                    needed_names.add(item.target.lower())
                if item.hostname:
                    needed_names.add(item.hostname.lower())


def build_filtered_packet(
    parsed: ParsedMdnsPacket,
    *,
    allowed_question_indices: set[int],
    allowed_answer_indices: set[int],
    allowed_additional_indices: set[int] | None = None,
    blocked_names_or_targets: set[str] | None = None,
    raw_bytes: bytes | None = None,
) -> bytes | None:
    """Rebuild an mDNS packet with allowed records; clear QU on queries."""
    blocked_lower = {name.lower() for name in (blocked_names_or_targets or set())}
    extra_ar_indices = allowed_additional_indices or set()

    if parsed.packet_type == "query":
        # Clear RFC 6762 section 5.4 QU bit (0x8000) on reflected queries so
        # target-subnet devices answer via multicast rather than unicast to LXC.
        kept_questions = [
            DNSQuestion(q.qname, q.qtype, q.qclass & 0x7FFF)
            for i in sorted(allowed_question_indices)
            if 0 <= i < len(parsed.dns.questions)
            for q in (parsed.dns.questions[i],)
        ]
        if not kept_questions:
            return None
        header = DNSHeader(
            id=parsed.dns.header.id,
            qr=0,
            opcode=parsed.dns.header.opcode,
            aa=0,
            tc=0,
            rd=parsed.dns.header.rd,
            ra=0,
            rcode=0,
        )
        return DNSRecord(header=header, questions=kept_questions).pack()

    all_answers_allowed = len(parsed.answers) > 0 and len(allowed_answer_indices) == len(
        parsed.answers
    )
    all_additionals_allowed = (
        len(parsed.answers) == 0
        and len(parsed.additionals) > 0
        and len(extra_ar_indices) == len(parsed.additionals)
    )
    if (
        raw_bytes is not None
        and not blocked_lower
        and (all_answers_allowed or all_additionals_allowed)
    ):
        # Preserve raw UTF-8 labels, companion RRs (SRV/TXT/A/AAAA/NSEC/OPT),
        # and compression pointers intact when nothing in the response is blocked.
        return raw_bytes

    kept_questions = [
        DNSQuestion(q.qname, q.qtype, q.qclass & 0x7FFF)
        for i in sorted(allowed_question_indices)
        if 0 <= i < len(parsed.dns.questions)
        for q in (parsed.dns.questions[i],)
    ]

    needed_names: set[str] = set()
    _seed_needed_names(parsed.answers, allowed_answer_indices, needed_names)
    _seed_needed_names(parsed.additionals, extra_ar_indices, needed_names)

    # Transitively resolve companion chains (PTR -> SRV -> A/AAAA) regardless of RR order
    changed = True
    while changed:
        changed = False
        for idx, ar_item in enumerate(parsed.additionals):
            rname_l = ar_item.record_name.lower()
            target_l = ar_item.target.lower() if ar_item.target else None
            if rname_l in blocked_lower or (target_l and target_l in blocked_lower):
                continue
            selected = (
                idx in extra_ar_indices
                or rname_l in needed_names
                or (target_l is not None and target_l in needed_names)
            )
            if not selected:
                continue
            host_l = ar_item.hostname.lower() if ar_item.hostname else None
            for candidate in (rname_l, target_l, host_l):
                if candidate and candidate not in blocked_lower and candidate not in needed_names:
                    needed_names.add(candidate)
                    changed = True

    kept_answers = []
    for idx in sorted(allowed_answer_indices):
        if 0 <= idx < len(parsed.answers):
            ans = parsed.answers[idx]
            if (
                ans.record_type in {"A", "AAAA"}
                and ans.record_name.lower() in blocked_lower
                and ans.record_name.lower() not in needed_names
            ):
                continue
            kept_answers.append(parsed.dns.rr[idx])

    kept_additionals = []
    for idx, ar_item in enumerate(parsed.additionals):
        rname_l = ar_item.record_name.lower()
        target_l = ar_item.target.lower() if ar_item.target else None
        if rname_l in blocked_lower or (target_l and target_l in blocked_lower):
            continue
        if (
            idx in extra_ar_indices
            or rname_l in needed_names
            or (target_l is not None and target_l in needed_names)
        ):
            kept_additionals.append(parsed.dns.ar[idx])

    if not kept_questions and not kept_answers and not kept_additionals:
        return None

    header = DNSHeader(
        id=parsed.dns.header.id,
        qr=parsed.dns.header.qr,
        opcode=parsed.dns.header.opcode,
        aa=parsed.dns.header.aa,
        tc=parsed.dns.header.tc,
        rd=parsed.dns.header.rd,
        ra=parsed.dns.header.ra,
        rcode=parsed.dns.header.rcode,
    )
    out = DNSRecord(
        header=header,
        questions=kept_questions,
        rr=kept_answers,
        auth=parsed.dns.auth if (kept_answers or kept_additionals) else [],
        ar=kept_additionals,
    )
    return out.pack()
