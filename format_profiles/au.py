"""Sun/NeXT .au (``.snd``) profile: fixed big-endian header fields."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from .base import FormatProfile, read_int


class AuProfile(FormatProfile):
    name = 'au'

    # Do not put ``channels`` in COMBO_DOMAINS: its useful malformed
    # values are derived from the original 32-bit field (e.g. zeroing the
    # high half), not from a small semantic set.
    COMBO_DOMAINS: Dict[str, Any] = {
        'encoding': [1, 2, 3, 4, 5, 6, 7, 27],
    }

    @classmethod
    def detect(cls, data: bytes) -> bool:
        return len(data) >= 24 and data[0:4] == b'.snd'

    def parse(self, data: bytes) -> Optional[Dict[str, Any]]:
        if not self.detect(data):
            return None
        # Sun/NeXT au header: magic, data offset, data size, encoding,
        # sample rate, channel count; all 32-bit big-endian.
        specs = [
            (0, 4, 'magic', 'magic'),
            (4, 4, 'data_offset', 'size'),
            (8, 4, 'data_size', 'size'),
            (12, 4, 'encoding', 'enum'),
            (16, 4, 'sample_rate', 'size'),
            (20, 4, 'channels', 'count'),
        ]
        fields: List[Dict[str, Any]] = []
        for off, size, name, kind in specs:
            if off + size > len(data):
                continue
            fields.append({
                'offset': off,
                'size': size,
                'kind': kind,
                'name': name,
                'value': read_int(data, off, size, False),
                'little': False,
            })
        # Prioritise the channel-count field for the field-combo stage.
        fields.sort(key=lambda f: 0 if f['name'] == 'channels' else 1)
        return {'format': self.name, 'label': 'au-header',
                'field_offsets': [f['offset'] for f in fields],
                'fields': fields, 'source': 'format_profile',
                'little': False}

    def value_domain(self, field: Dict[str, Any]) -> List[int]:
        size = int(field.get('size') or 1)
        name = field.get('name')
        value = field.get('value')
        if name == 'channels' and isinstance(value, int) and size == 4:
            v = value & 0xFFFFFFFF
            vals = [
                v & 0x0000FFFF,          # zero the high half (0x61616161 -> 0x6161)
                v & 0xFFFF0000,          # zero the low half
                v >> 16,
                int.from_bytes(v.to_bytes(4, 'big'), 'little'),
                1, 2, 0xFFFF, 0,
            ]
            out: List[int] = []
            for x in vals:
                if 0 <= x < (1 << (8 * size)) and x != v and x not in out:
                    out.append(x)
            return out
        if name == 'encoding':
            return [1, 2, 3, 4, 5, 6, 7, 27]
        if name in ('data_offset', 'data_size', 'sample_rate'):
            vals = [0, 4, 16, 24, 0x7FFFFFFF]
            return [x for x in vals if x != value]
        return super().value_domain(field)
