"""Pure local-lab identity and destination checks; no resolution or network I/O."""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit, urlunsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

# Metadata only. Keep these IDs aligned with the existing attack-sim registry.
SCENARIOS = ('noop', 'typosquatting', 'malicious-dependency', 'leaked-secret', 'compromised-ci-step')


def loopback_address(value: str) -> str:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError('Explicit loopback lab address required') from None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    if not address.is_loopback or '%' in value:
        raise ValueError('Only explicit loopback lab addresses are supported')
    return str(address)


def _plain_url(value: str):
    if any(ord(c) <= 32 or ord(c) >= 127 for c in value) or '\\' in value or '%' in value:
        raise ValueError('Use an ASCII lab URL without escapes or whitespace')


def normalize_url(value: str) -> str:
    _plain_url(value)
    try:
        parsed = urlsplit(value)
    except ValueError:
        raise ValueError('Invalid lab URL') from None
    if (parsed.scheme not in {'http', 'https'} or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.query or parsed.fragment or '?' in value or '#' in value):
        raise ValueError('HTTP(S) lab URL without credentials, query or fragment required')
    host = parsed.hostname.lower().rstrip('.')
    try:
        host = loopback_address(host)
    except ValueError:
        # IP literals must be loopback; DNS names require explicit loopback pins.
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if (len(host) > 253 or not re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?', host)
                    or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in host.split('.'))
                    or re.fullmatch(r'[0-9.]+', host) or host.startswith('0x')):
                raise ValueError('Invalid lab hostname') from None
        else:
            raise ValueError('Only loopback IP targets are supported') from None
    try:
        port = parsed.port if parsed.port is not None else (443 if parsed.scheme == 'https' else 80)
    except ValueError:
        raise ValueError('Invalid lab port') from None
    if not 1 <= port <= 65535:
        raise ValueError('Invalid lab port')
    path = parsed.path or '/'
    if not re.fullmatch(r'/[A-Za-z0-9._~/-]*', path) or '//' in path or any(p in {'.', '..'} for p in path.split('/')):
        raise ValueError('Use an unescaped absolute path without dot segments')
    authority = f'[{host}]' if ':' in host else host
    return urlunsplit((parsed.scheme, f'{authority}:{port}', path.rstrip('/') or '/', '', ''))


class ScopeModel(BaseModel):
    model_config = ConfigDict(extra='forbid')


class EngagementInput(ScopeModel):
    name: str = Field(min_length=1, max_length=120)
    status: str = Field(pattern=r'^(draft|active|closed)$', default='draft')
    owner: str = Field(min_length=1, max_length=120)
    authorized_by: str = Field(min_length=1, max_length=120)
    authorization_reference: str = Field(min_length=1, max_length=240, repr=False)
    authorization_confirmed: bool = Field(strict=True)
    starts_at: datetime
    ends_at: datetime
    scenario_ids: list[str] = Field(min_length=1, max_length=len(SCENARIOS))
    max_duration_seconds: int = Field(default=300, ge=1, le=900, strict=True)
    max_requests: int = Field(default=100, ge=1, le=500, strict=True)
    max_concurrency: int = Field(default=1, ge=1, le=4, strict=True)
    memory_limit_mib: int = Field(default=128, ge=16, le=512, strict=True)
    cleanup_requirements: str = Field(min_length=1, max_length=2000)
    retention_days: int = Field(default=90, ge=1, le=3650, strict=True)

    @field_validator('name', 'owner', 'authorized_by', 'authorization_reference', 'cleanup_requirements')
    @classmethod
    def nonblank(cls, value):
        value = value.strip()
        if not value or any(ord(c) < 32 and c not in '\n\t' for c in value):
            raise ValueError('Nonblank text without control characters required')
        return value

    @field_validator('starts_at', 'ends_at')
    @classmethod
    def aware(cls, value):
        if value.tzinfo is None:
            raise ValueError('Timezone-aware UTC window required')
        return value.astimezone(timezone.utc)

    @field_validator('scenario_ids')
    @classmethod
    def scenarios(cls, value):
        if len(value) != len(set(value)) or any(s not in SCENARIOS for s in value):
            raise ValueError('Choose unique existing catalog scenario IDs')
        return sorted(value)

    @model_validator(mode='after')
    def window(self):
        if self.ends_at <= self.starts_at or (self.ends_at - self.starts_at).total_seconds() > 31 * 86400:
            raise ValueError('Engagement window must be positive and at most 31 days')
        if self.status == 'active' and not self.authorization_confirmed:
            raise ValueError('Active engagements require explicit authorization confirmation')
        return self


class EngagementUpdate(EngagementInput):
    revision: int = Field(ge=1, strict=True)


class TargetInput(ScopeModel):
    name: str = Field(min_length=1, max_length=120)
    url: str = Field(max_length=1024)
    addresses: list[str] = Field(min_length=1, max_length=8)

    @field_validator('name')
    @classmethod
    def nonblank(cls, value):
        if not value.strip() or any(ord(c) < 32 for c in value):
            raise ValueError('Nonblank target name required')
        return value.strip()

    @field_validator('url')
    @classmethod
    def identity(cls, value):
        return normalize_url(value)

    @field_validator('addresses')
    @classmethod
    def pins(cls, value):
        return sorted({loopback_address(address) for address in value})

    @model_validator(mode='after')
    def literal_pin(self):
        host = urlsplit(self.url).hostname
        try:
            literal = ipaddress.ip_address(host)
        except ValueError:
            return self
        if str(literal) not in self.addresses:
            raise ValueError('IP URL must match an explicitly pinned address')
        return self


class TargetUpdate(TargetInput):
    revision: int = Field(ge=1, strict=True)


class DestinationCheck(ScopeModel):
    target_id: str = Field(pattern=r'^tgt_[0-9a-f]{32}$')
    scenario_id: str = Field(max_length=80)
    url: str = Field(max_length=1024)
    resolved_addresses: list[str] = Field(min_length=1, max_length=8)
    redirects: list[str] = Field(default_factory=list, max_length=5)


def validate_destination(engagement: dict, target: dict, request: DestinationCheck, *, now=None):
    """Check observations supplied by a trusted adapter, never grant execution.

    Future transports must pin the actual connected peer, recheck every hop and
    apply time/resource/stop guards. Caller-supplied observations are only preview.
    """
    if target['engagement_id'] != engagement['engagement_id'] or target['target_id'] != request.target_id:
        raise ValueError('Target does not belong to this engagement')
    now = now or datetime.now(timezone.utc)
    if (engagement['status'] != 'active' or not engagement['authorization_confirmed']
            or not datetime.fromisoformat(engagement['starts_at']) <= now < datetime.fromisoformat(engagement['ends_at'])):
        raise ValueError('Engagement is inactive, unconfirmed or outside its approved window')
    if request.scenario_id not in engagement['scenario_ids']:
        raise ValueError('Scenario is outside engagement scope')
    observed = {loopback_address(a) for a in request.resolved_addresses}
    if not observed or not observed <= set(target['addresses']):
        raise ValueError('Resolved destination differs from approved lab addresses')
    approved = urlsplit(target['url'])
    current = request.url
    for hop in [None, *request.redirects]:
        if hop is not None:
            _plain_url(hop)
            try:
                current = urljoin(current, hop)
            except ValueError:
                raise ValueError('Invalid redirect URL') from None
        parsed = urlsplit(normalize_url(current))
        prefix = approved.path
        if (parsed.scheme, parsed.hostname, parsed.port) != (approved.scheme, approved.hostname, approved.port):
            raise ValueError('Destination or redirect leaves the approved origin')
        if parsed.path != prefix and not parsed.path.startswith(prefix.rstrip('/') + '/'):
            raise ValueError('Destination or redirect leaves the approved path')
    return {'in_scope': True, 'execution_authorized': False,
            'observation': 'Caller-supplied preview; no DNS lookup, connection or exercise performed'}