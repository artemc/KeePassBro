"""Byte-level masking for secret values in output streams."""

import base64
from bisect import bisect_left, bisect_right
import json
import re
from array import array


MIN_SECRET_LENGTH = 4
_MIN_TRANSFORM_LENGTH = 8
_BASE64_SEPARATOR_RE = re.compile(
    rb"(?<=[A-Za-z0-9+/=_-])[ \r\n]{1,3}(?=[A-Za-z0-9+/=_-])"
)
_HEX_SEPARATOR_RE = re.compile(rb"(?<=[0-9a-fA-F])[ \r\n]{1,3}(?=[0-9a-fA-F])")
_PERCENT_ESCAPE_RE = re.compile(rb"%([0-9a-fA-F]{2})")
_FORM_ESCAPE_RE = re.compile(rb"%([0-9a-fA-F]{2})|\+")


def _base64_fragments(value: bytes) -> list[bytes]:
    """Return base64 spans whose bits are wholly inside the secret."""
    fragments = []
    for shift in range(3):
        encoded = base64.b64encode(bytes(shift) + value + b"\0\0")
        secret_start = shift * 8
        secret_end = (shift + len(value)) * 8
        first_character = (secret_start + 5) // 6
        stop_character = secret_end // 6
        fragment = encoded[first_character:stop_character]
        if fragment:
            fragments.append(fragment)
    return fragments


def _json_variants(secret: str) -> set[bytes]:
    variants = set()
    for ensure_ascii in (False, True):
        value = json.dumps(secret, ensure_ascii=ensure_ascii)[1:-1].encode(
            "ascii" if ensure_ascii else "utf-8"
        )
        variants.add(value)
        slash_escaped = value.replace(b"/", b"\\/")
        variants.add(slash_escaped)
        if b"\x7f" in value:
            del_escaped = value.replace(b"\x7f", b"\\u007f")
            variants.add(del_escaped)
            variants.add(del_escaped.replace(b"/", b"\\/"))
    return variants


def _pattern_sets(secrets: list[str]) -> dict[str, dict[bytes, tuple[int, tuple[int, ...]]]]:
    """Build source needles for each normalized source view.

    A needle maps to its largest source span and the indexes of the secrets
    that it belongs to, in the order of ``secrets``.
    """
    patterns: dict[str, dict[bytes, tuple[int, tuple[int, ...]]]] = {
        "raw": {},
        "base64": {},
        "hex": {},
        "url": {},
    }

    def add(kind: str, value: bytes, max_span: int) -> None:
        if value:
            known_span, owners = patterns[kind].get(value, (0, ()))
            if index not in owners:
                owners += (index,)
            patterns[kind][value] = (max(known_span, max_span), owners)

    for index, secret in enumerate(secrets):
        if len(secret) < MIN_SECRET_LENGTH:
            continue

        raw = secret.encode("utf-8")
        add("raw", raw, len(raw))
        if len(secret) < _MIN_TRANSFORM_LENGTH:
            continue

        for variant in _json_variants(secret):
            add("raw", variant, len(variant))

        base64_values = {
            base64.b64encode(raw),
            base64.urlsafe_b64encode(raw),
        }
        for fragment in _base64_fragments(raw):
            base64_values.add(fragment)
            base64_values.add(fragment.translate(bytes.maketrans(b"+/", b"-_")))
        for value in base64_values:
            add("base64", value, len(value) + 3 * max(0, len(value) - 1))

        hex_value = raw.hex().encode("ascii")
        add("hex", hex_value, len(hex_value) + 3 * max(0, len(hex_value) - 1))
        add("url", raw, 3 * len(raw))

    return patterns


class _GapOffsets:
    """Map normalized byte ranges across removed separator runs."""

    __slots__ = ("positions", "removed")

    def __init__(self, positions: array, removed: array) -> None:
        self.positions = positions
        self.removed = removed

    def interval(self, start: int, end: int) -> tuple[int, int]:
        source_start = start + self.removed[bisect_right(self.positions, start)]
        source_end = end + self.removed[bisect_left(self.positions, end)]
        return source_start, source_end


class _UrlOffsets:
    """Map decoded percent escapes back to their original three-byte spans."""

    __slots__ = ("positions", "starts", "ends", "removed")

    def __init__(
        self, positions: array, starts: array, ends: array, removed: array
    ) -> None:
        self.positions = positions
        self.starts = starts
        self.ends = ends
        self.removed = removed

    def interval(self, start: int, end: int) -> tuple[int, int]:
        start_index = bisect_left(self.positions, start)
        if start_index < len(self.positions) and self.positions[start_index] == start:
            source_start = self.starts[start_index]
        else:
            source_start = start + self.removed[start_index]

        end_index = bisect_left(self.positions, end)
        previous_index = end_index - 1
        if previous_index >= 0 and self.positions[previous_index] == end - 1:
            source_end = self.ends[previous_index]
        else:
            source_end = end + self.removed[end_index]
        return source_start, source_end


def _separated_view(
    data: bytes, *, lowercase_hex: bool = False
) -> tuple[bytes, _GapOffsets | None]:
    """Remove allowed separators between alphabet bytes and retain sparse offsets."""
    separator_re = _HEX_SEPARATOR_RE if lowercase_hex else _BASE64_SEPARATOR_RE
    parts = []
    positions = array("Q")
    removed = array("Q", [0])
    cursor = 0
    removed_total = 0

    for match in separator_re.finditer(data):
        start, end = match.span()
        parts.append(data[cursor:start])
        positions.append(start - removed_total)
        removed_total += end - start
        removed.append(removed_total)
        cursor = end

    if not positions:
        return (data.lower() if lowercase_hex else data), None

    parts.append(data[cursor:])
    view = b"".join(parts)
    return (view.lower() if lowercase_hex else view), _GapOffsets(positions, removed)


def _url_view(data: bytes, *, plus_as_space: bool = False) -> tuple[bytes, _UrlOffsets | None]:
    """Decode percent escapes and optionally form-style plus signs."""
    escape_re = _FORM_ESCAPE_RE if plus_as_space else _PERCENT_ESCAPE_RE
    parts = []
    positions = array("Q")
    starts = array("Q")
    ends = array("Q")
    removed = array("Q", [0])
    cursor = 0
    removed_total = 0

    for match in escape_re.finditer(data):
        start, end = match.span()
        parts.append(data[cursor:start])
        if data[start] == ord("+"):
            parts.append(b" ")
        else:
            parts.append(bytes((int(match.group(1), 16),)))
            positions.append(start - removed_total)
            starts.append(start)
            ends.append(end)
            removed_total += end - start - 1
            removed.append(removed_total)
        cursor = end

    if cursor == 0:
        return data, None

    parts.append(data[cursor:])
    offsets = _UrlOffsets(positions, starts, ends, removed) if positions else None
    return b"".join(parts), offsets


def _mapped_interval(
    start: int,
    end: int,
    offsets: _GapOffsets | _UrlOffsets | None,
) -> tuple[int, int]:
    if offsets is None:
        return start, end
    return offsets.interval(start, end)


def _find_intervals(
    data: bytes,
    patterns: dict[bytes, tuple[int, tuple[int, ...]]],
    offsets: _GapOffsets | _UrlOffsets | None = None,
) -> list[tuple[int, int, tuple[int, ...]]]:
    """Find each needle's occurrences, coalescing overlaps before returning.

    An interval is ``(start, end, indexes of the secrets)``.
    """
    intervals = []
    uniform_run_ends: dict[tuple[int, int], int] = {}
    size = len(data)

    for needle, (_, owners) in patterns.items():
        needle_size = len(needle)
        if needle_size > size:
            continue
        start = data.find(needle)
        if start < 0:
            continue

        if needle.count(needle[:1]) == needle_size:
            byte = needle[0]
            while start >= 0:
                cache_key = (byte, start)
                run_end = uniform_run_ends.get(cache_key)
                if run_end is None:
                    run_end = start + needle_size
                    while run_end < size and data[run_end] == byte:
                        run_end += 1
                    uniform_run_ends[cache_key] = run_end
                intervals.append((*_mapped_interval(start, run_end, offsets), owners))
                start = data.find(needle, run_end)
            continue

        group_start = start
        group_end = start + needle_size
        previous = start
        while True:
            found = data.rfind(needle, previous + 1, previous + 2 * needle_size - 1)
            if found < 0:
                found = data.find(needle, previous + needle_size)
            if found < 0:
                intervals.append(
                    (*_mapped_interval(group_start, group_end, offsets), owners)
                )
                break
            found_end = found + needle_size
            if found < group_end:
                group_end = max(group_end, found_end)
            else:
                intervals.append(
                    (*_mapped_interval(group_start, group_end, offsets), owners)
                )
                group_start = found
                group_end = found_end
            previous = found

    return intervals


def longest_match(secrets: list[str]) -> int:
    """Return the largest possible single-match span in original bytes."""
    patterns = _pattern_sets(secrets)
    return max(
        (
            max((span for span, _ in values.values()), default=0)
            for values in patterns.values()
        ),
        default=0,
    )


def mask(
    data: bytes,
    secrets: list[str],
    cut: int | None = None,
    names: list[str] | None = None,
) -> bytes:
    """Replace exact and common encoded forms of secret values.

    The replacement is ``[hidden]``, or ``[hidden:NAME]`` with ``names``, which
    has one name for each secret. Where several secrets overlap, the name is
    that of the longest match.

    Values shorter than MIN_SECRET_LENGTH Unicode code points are ignored.
    Encoded forms are considered only for values of at least eight code points.
    Matching is byte-based, and all overlapping source intervals are merged.

    Source bytes from the offset ``cut`` on are searched but not returned: for
    output that was cut off, where the end may be a part of a secret that
    cannot be recognized. A secret across ``cut`` is replaced as a whole.
    """
    return mask_found(data, secrets, cut, names)[0]


def mask_found(
    data: bytes,
    secrets: list[str],
    cut: int | None = None,
    names: list[str] | None = None,
) -> tuple[bytes, set[int]]:
    """Like ``mask``; also return the indexes of all the secrets it found."""
    if cut is None:
        cut = len(data)
    patterns = _pattern_sets(secrets)
    if not any(patterns.values()):
        return data[:cut], set()

    intervals = _find_intervals(data, patterns["raw"])

    if patterns["base64"]:
        base64_probe = data.translate(None, b" \r\n")
        if any(needle in base64_probe for needle in patterns["base64"]):
            base64_data, base64_offsets = _separated_view(data)
            intervals.extend(_find_intervals(base64_data, patterns["base64"], base64_offsets))

    if patterns["hex"]:
        hex_probe = data.translate(None, b" \r\n").lower()
        if any(needle in hex_probe for needle in patterns["hex"]):
            hex_data, hex_offsets = _separated_view(data, lowercase_hex=True)
            intervals.extend(_find_intervals(hex_data, patterns["hex"], hex_offsets))

    if patterns["url"]:
        if b"%" in data:
            url_probe = _PERCENT_ESCAPE_RE.sub(
                lambda match: bytes((int(match.group(1), 16),)), data
            )
            if any(needle in url_probe for needle in patterns["url"]):
                url_data, url_offsets = _url_view(data)
                intervals.extend(_find_intervals(url_data, patterns["url"], url_offsets))

        if b"+" in data:
            form_source = data.replace(b"+", b" ")
            if b"%" in form_source:
                form_probe = _PERCENT_ESCAPE_RE.sub(
                    lambda match: bytes((int(match.group(1), 16),)), form_source
                )
            else:
                form_probe = form_source
            if any(needle in form_probe for needle in patterns["url"]):
                form_data, form_offsets = _url_view(data, plus_as_space=True)
                intervals.extend(_find_intervals(form_data, patterns["url"], form_offsets))

    if not intervals:
        return data[:cut], set()

    intervals.sort()
    merged = []
    longest = 0
    found = set()
    for start, end, owners in intervals:
        if start < cut:
            found.update(owners)
        owner = owners[0]
        if merged and start < merged[-1][1]:
            previous_start, previous_end, previous_owner = merged[-1]
            if end - start > longest:
                longest = end - start
                previous_owner = owner
            merged[-1] = (previous_start, max(previous_end, end), previous_owner)
        else:
            longest = end - start
            merged.append((start, end, owner))

    parts = []
    cursor = 0
    for start, end, owner in merged:
        if start >= cut:
            break
        label = b"[hidden]" if names is None else f"[hidden:{names[owner]}]".encode()
        parts.extend((data[cursor:start], label))
        cursor = end
    parts.append(data[cursor:cut])
    return b"".join(parts), found
