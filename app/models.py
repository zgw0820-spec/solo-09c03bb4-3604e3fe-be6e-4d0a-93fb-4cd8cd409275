"""Pydantic request/response schemas (also drives the OpenAPI page)."""

from __future__ import annotations

import ipaddress
from typing import Annotated, Optional

from pydantic import (
    BaseModel,
    BeforeValidator,
    Field,
    AfterValidator,
    model_validator,
)


def _normalize_asn(value: object) -> int:
    if isinstance(value, str):
        text = value.strip().lower()
        if text.startswith("as"):
            text = text[2:]
        value = text
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid ASN: {value!r}") from exc


Asn = Annotated[
    int,
    BeforeValidator(_normalize_asn),
    Field(ge=0, le=4_294_967_295, description="32-bit ASN; 'AS65001' accepted"),
]


def _canonical_ipv4_prefix(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("prefix must be a string")
    try:
        network = ipaddress.ip_network(value.strip(), strict=True)
    except ValueError as exc:
        raise ValueError(str(exc)) from exc
    if network.version != 4:
        raise ValueError("only IPv4 prefixes are supported")
    return str(network)


Ipv4Prefix = Annotated[
    str,
    AfterValidator(_canonical_ipv4_prefix),
    Field(description="Canonical strict IPv4 prefix, e.g. 192.0.2.0/24"),
]


class RoaRecordIn(BaseModel):
    prefix: Ipv4Prefix
    max_length: int = Field(..., ge=0, le=32, examples=[24])
    origin_asn: Asn = Field(..., examples=[65001])

    def model_post_init(self, __context: object) -> None:
        network = ipaddress.ip_network(self.prefix)
        if self.max_length < network.prefixlen:
            raise ValueError(
                f"max_length {self.max_length} must be >= prefix length "
                f"{network.prefixlen} for {self.prefix}"
            )


class CandidateTableIn(BaseModel):
    """A whole candidate authorization table."""

    version: Optional[str] = Field(
        default=None,
        max_length=128,
        description="Authorization version label from the validator export. "
        "If omitted, a content-derived label is assigned.",
        examples=["2026-11-26-v2"],
    )
    description: Optional[str] = Field(default=None, max_length=512)
    records: list[RoaRecordIn] = Field(..., description="Full replacement table")
    candidate_id: Optional[str] = Field(
        default=None,
        pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$",
        description="Optional client-chosen candidate id (POST only)",
    )


class PutCandidateIn(BaseModel):
    version: Optional[str] = Field(default=None, max_length=128)
    description: Optional[str] = Field(default=None, max_length=512)
    records: list[RoaRecordIn]


class AnnouncementIn(BaseModel):
    prefix: Ipv4Prefix
    origin_asn: Asn
    collector: Optional[str] = Field(default=None, max_length=128)
    peer: Optional[str] = Field(default=None, max_length=128)


class WithdrawalIn(BaseModel):
    prefix: Ipv4Prefix
    origin_asn: Optional[Asn] = Field(
        default=None,
        description="Withdraw one exact (prefix, ASN) route. If omitted, all "
        "currently announced origin ASNs for this prefix are withdrawn.",
    )
    collector: Optional[str] = Field(default=None, max_length=128)


def _identifier(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("identifier must be a string")
    text = value.strip()
    if not text:
        raise ValueError("identifier must not be empty")
    return text


CollectorId = Annotated[
    str,
    BeforeValidator(_identifier),
    Field(min_length=1, max_length=128, description="采集器标识（必填）"),
]

PeerId = Annotated[
    str,
    BeforeValidator(_identifier),
    Field(min_length=1, max_length=128, description="邻居（BGP peer）标识（必填）"),
]


class BgpUpdateIn(BaseModel):
    """一个已解码的 IPv4 BGP UPDATE 报文（不支持 Add-Path）。

    报文内所有网络层可达信息（NLRI）共享同一个起源 ASN；撤回与通告可以
    同时出现，同一前缀既撤回又通告时按通告处理。整包要么全部生效，要么
    因校验失败被整体拒收（422），在线表不发生任何变化。
    """

    collector: CollectorId = Field(
        ..., examples=["collector-a"], description="采集器标识"
    )
    peer: PeerId = Field(..., examples=["198.51.100.1"], description="邻居标识")
    origin_asn: Asn = Field(
        ...,
        examples=[65001],
        description="本包通告前缀共用的起源 ASN（撤回列表不携带 ASN，"
        "撤回按该采集器/邻居已记录的最新起源处理）",
    )
    withdrawn_prefixes: list[Ipv4Prefix] = Field(
        default_factory=list,
        description="本包撤回的 IPv4 前缀（严格规范前缀）",
    )
    announced_prefixes: list[Ipv4Prefix] = Field(
        default_factory=list,
        description="本包通告的 IPv4 前缀（严格规范前缀）",
    )

    @model_validator(mode="after")
    def _reject_empty_packet(self) -> "BgpUpdateIn":
        if not self.withdrawn_prefixes and not self.announced_prefixes:
            raise ValueError(
                "update packet must carry at least one withdrawn or announced prefix"
            )
        return self


class EnableIn(BaseModel):
    trial_id: Optional[str] = Field(
        default=None,
        description="Trial token returned at submission/retrial. When given, "
        "the server verifies the authorization version has not changed.",
    )
    authorization_version: Optional[str] = Field(
        default=None,
        description="Optional assertion of the authorization version that was "
        "trialed; mismatches are rejected with RETRIAL_REQUIRED.",
    )
