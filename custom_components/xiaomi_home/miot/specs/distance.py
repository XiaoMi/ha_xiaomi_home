# -*- coding: utf-8 -*-
"""Distance zones of the Linptech ES1 (linp.sensor_occupy.hb01)."""

# The least significant bit of 3.p.2 selects the nearest distance bin.
ZONE_EDGES = ('0', '0.8', '1.5', '2.3', '3', '3.8', '4.5', '5.3', '6')


def format_zones(mask: int) -> str:
    """Combine adjacent selected bins into ranges in metres."""
    ranges = []
    start = None
    for index, edge in enumerate(ZONE_EDGES):
        if mask & (1 << index):
            if start is None:
                start = edge
        elif start is not None:
            ranges.append(f'{start}-{edge}')
            start = None
    return ', '.join(ranges) or 'none'


def parse_zones(value: str) -> int:
    """Convert a complete set of ranges to a mask using exact boundaries."""
    if value.strip() == 'none':
        return 0
    mask = 0
    for span in value.split(','):
        left, right = span.split('-')
        start = _edge_index(left.strip())
        end = _edge_index(right.strip())
        if start >= end:
            raise ValueError('Expected an increasing range')
        mask |= (1 << end) - (1 << start)
    return mask


def _edge_index(edge: str) -> int:
    if edge in ('0.0', '3.0', '6.0'):
        edge = edge[0]
    return ZONE_EDGES.index(edge)
