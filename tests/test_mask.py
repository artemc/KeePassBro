import base64
from functools import lru_cache
import json
import random
import re
import shutil
import subprocess
import time
import unittest
from urllib.parse import quote, quote_plus

from keepassbro.mask import MIN_SECRET_LENGTH, longest_match, mask, mask_found


_MARKER = b"[hidden]"


def _json_forms(secret):
    forms = set()
    for ensure_ascii in (False, True):
        body = json.dumps(secret, ensure_ascii=ensure_ascii)[1:-1].encode(
            "ascii" if ensure_ascii else "utf-8"
        )
        forms.add(body)
        slash = body.replace(b"/", b"\\/")
        forms.add(slash)
        if b"\x7f" in body:
            escaped_del = body.replace(b"\x7f", b"\\u007f")
            forms.add(escaped_del)
            forms.add(escaped_del.replace(b"/", b"\\/"))
    return forms


def _base64_forms(raw):
    forms = {base64.b64encode(raw), base64.urlsafe_b64encode(raw)}
    for shift in range(3):
        encoded = base64.b64encode(bytes(shift) + raw + b"\0\0")
        start = (shift * 8 + 5) // 6
        end = (shift + len(raw)) * 8 // 6
        fragment = encoded[start:end]
        if fragment:
            forms.add(fragment)
            forms.add(fragment.translate(bytes.maketrans(b"+/", b"-_")))
    return forms


def _reference_patterns(secrets):
    result = {"raw": set(), "base64": set(), "hex": set(), "url": set()}
    for secret in secrets:
        for kind, values in _reference_patterns_for_secret(secret).items():
            result[kind].update(values)
    return result


@lru_cache(maxsize=1024)
def _reference_patterns_for_secret(secret):
    result = {"raw": set(), "base64": set(), "hex": set(), "url": set()}
    if len(secret) < MIN_SECRET_LENGTH:
        return result
    raw = secret.encode("utf-8")
    result["raw"].add(raw)
    if len(secret) >= 8:
        result["raw"].update(_json_forms(secret))
        result["base64"].update(_base64_forms(raw))
        result["hex"].add(raw.hex().encode("ascii"))
        result["url"].add(raw)
    return result


@lru_cache(maxsize=8192)
def _reference_separated_regex(needle, flags):
    separator = rb"[ \r\n]{0,3}"
    pieces = [re.escape(bytes((byte,))) for byte in needle]
    return re.compile(rb"(?=(" + separator.join(pieces) + rb"))", flags)


def _reference_url(data, plus_as_space=False):
    output = bytearray()
    starts = []
    ends = []
    index = 0
    while index < len(data):
        if (
            data[index : index + 1] == b"%"
            and index + 2 < len(data)
            and data[index + 1] in b"0123456789abcdefABCDEF"
            and data[index + 2] in b"0123456789abcdefABCDEF"
        ):
            output.append(int(data[index + 1 : index + 3], 16))
            starts.append(index)
            ends.append(index + 3)
            index += 3
        else:
            output.append(32 if plus_as_space and data[index] == ord("+") else data[index])
            starts.append(index)
            ends.append(index + 1)
            index += 1
    return bytes(output), starts, ends


def _reference_mask(data, secrets):
    patterns = _reference_patterns(secrets)
    views = [(data, None, None, patterns["raw"])]
    if patterns["url"]:
        for plus in (False, True):
            view, starts, ends = _reference_url(data, plus_as_space=plus)
            views.append((view, starts, ends, patterns["url"]))

    intervals = []
    for view, starts, ends, needles in views:
        for needle in needles:
            for position in range(len(view) - len(needle) + 1):
                if not view.startswith(needle, position):
                    continue
                if starts is None:
                    intervals.append((position, position + len(needle)))
                else:
                    source_start = starts[position]
                    source_end = ends[position + len(needle) - 1] if ends else starts[position + len(needle) - 1] + 1
                    intervals.append((source_start, source_end))

    for needles, flags in ((patterns["base64"], 0), (patterns["hex"], re.IGNORECASE)):
        for needle in needles:
            expression = _reference_separated_regex(needle, flags)
            intervals.extend(
                match.span(1) for match in expression.finditer(data)
            )

    if not intervals:
        return data
    intervals.sort()
    merged = []
    for start, end in intervals:
        if merged and start < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    result = []
    cursor = 0
    for start, end in merged:
        result.extend((data[cursor:start], _MARKER))
        cursor = end
    result.append(data[cursor:])
    return b"".join(result)


class MaskTests(unittest.TestCase):
    def test_masks_multiple_occurrences(self):
        data = b"token=long-secret; retry with long-secret"

        self.assertEqual(
            mask(data, ["long-secret"]),
            "token=[hidden]; retry with [hidden]".encode("utf-8"),
        )

    def test_masks_nested_value(self):
        data = b"prefix-abcd-efgh-suffix and abcd"

        self.assertEqual(
            mask(data, ["abcd", "abcd-efgh"]),
            b"prefix-"
            + "[hidden]".encode("utf-8")
            + b"-suffix and "
            + "[hidden]".encode("utf-8"),
        )

    def test_masks_overlapping_secrets_with_one_marker(self):
        self.assertEqual(
            mask(b"xabcdef", ["abcdef", "xabc"]),
            "[hidden]".encode("utf-8"),
        )

    def test_masks_partially_overlapping_secrets_with_one_marker(self):
        self.assertEqual(
            mask(b"abcdefgh", ["abcdef", "defgh"]),
            "[hidden]".encode("utf-8"),
        )

    def test_masks_overlapping_occurrences_of_one_secret(self):
        self.assertEqual(
            mask(b"ababab", ["abab"]),
            "[hidden]".encode("utf-8"),
        )

    def test_does_not_rescan_mask_marker(self):
        data = "long-secret and hidden".encode("utf-8")

        self.assertEqual(
            mask(data, ["long-secret", "hidden"]),
            "[hidden] and [hidden]".encode("utf-8"),
        )

    def test_masks_cyrillic_secret_by_utf8_bytes(self):
        data = "ответ: пароль открыт".encode("utf-8")

        self.assertEqual(
            mask(data, ["пароль"]),
            "ответ: [hidden] открыт".encode("utf-8"),
        )

    def test_ignores_secrets_shorter_than_four_characters(self):
        data = b"abc remains visible"

        self.assertEqual(mask(data, ["abc"]), data)

    def test_secret_length_threshold_is_public(self):
        self.assertEqual(MIN_SECRET_LENGTH, 4)

    def test_cyrillic_secret_threshold_counts_characters_not_bytes(self):
        secret = "ёж"
        data = f"значение: {secret}".encode("utf-8")

        self.assertEqual(len(secret.encode("utf-8")), 4)
        self.assertEqual(mask(data, [secret]), data)

    def test_empty_secret_list_leaves_data_unchanged(self):
        data = b"some output"

        self.assertEqual(mask(data, []), data)

    def test_masks_base64_unwrapped_inside_larger_output(self):
        secret = "long-secret-value"
        encoded = base64.b64encode(secret.encode("utf-8"))

        self.assertEqual(
            mask(b"before=" + encoded + b"&after=1", [secret]),
            b"before=" + _MARKER + b"&after=1",
        )

    def test_masks_base64_wrapped_with_crlf(self):
        secret = "a long secret value for a wrapped base64 output " * 3
        encoded = base64.encodebytes(secret.encode("utf-8")).replace(b"\n", b"\r\n")

        self.assertEqual(
            mask(b"before=" + encoded + b"after=1", [secret]),
            b"before=" + _MARKER + b"\r\nafter=1",
        )

    def test_masks_base64_with_three_byte_separators(self):
        secret = "base64-separator-secret"
        encoded = base64.b64encode(secret.encode("ascii"))
        separated = b" \r\n".join(bytes((byte,)) for byte in encoded)

        self.assertEqual(mask(separated, [secret]), _MARKER)

    def test_masks_base64_characters_fully_defined_by_each_alignment(self):
        secret = "secret-value-42"
        raw = secret.encode("utf-8")

        for shift in range(3):
            for encode in (base64.b64encode, base64.urlsafe_b64encode):
                source = bytes(range(shift)) + raw + b"tail"
                encoded = encode(source)
                start = (shift * 8 + 5) // 6
                end = (shift + len(raw)) * 8 // 6
                data = b"prefix=" + encoded + b"&suffix"

                with self.subTest(shift=shift, encoder=encode.__name__):
                    self.assertEqual(
                        mask(data, [secret]),
                        b"prefix=" + encoded[:start] + _MARKER + encoded[end:] + b"&suffix",
                    )

    def test_masks_hex_from_xxd_and_od_output(self):
        secret = "hex-output-secret"
        raw_hex = secret.encode("utf-8").hex().encode("ascii")
        wrapped_xxd = raw_hex[:12] + b"\n" + raw_hex[12:]
        spaced_od = b" ".join(
            f"{byte:02X}".encode("ascii") for byte in secret.encode("utf-8")
        )

        self.assertEqual(mask(b"xxd=" + wrapped_xxd, [secret]), b"xxd=" + _MARKER)
        self.assertEqual(mask(b"od=" + spaced_od, [secret]), b"od=" + _MARKER)

    def test_masks_od_rows_with_long_secret_and_secret_crossing_row_boundary(self):
        long_secret = "long-od-secret-value-42"
        short_secret = "cross"
        raw = b"X" * 14 + short_secret.encode("ascii") + b"Y" * 3 + long_secret.encode("ascii")

        def od_like_output(value):
            rows = []
            for start in range(0, len(value), 16):
                row = value[start : start + 16]
                rows.append(b"  " + b" ".join(f"{byte:02x}".encode("ascii") for byte in row))
            return b"\n".join(rows) + b"\n"

        samples = [("synthetic", od_like_output(raw))]
        od_path = shutil.which("od")
        if od_path:
            completed = subprocess.run(
                [od_path, "-An", "-tx1"], input=raw, stdout=subprocess.PIPE, check=True
            )
            samples.append(("real od", completed.stdout))

        for label, output in samples:
            with self.subTest(format=label):
                masked = mask(output, [long_secret, short_secret])
                self.assertIn(_MARKER, masked)
                self.assertNotIn(long_secret.encode("ascii").hex().encode("ascii"), masked.lower())
                self.assertNotIn(short_secret.encode("ascii").hex().encode("ascii"), masked.lower())

    def test_masks_url_and_form_url_encoded_values(self):
        secret = "secret/value with spaces?"
        url_encoded = quote(secret).encode("ascii")
        form_encoded = quote_plus(secret, safe="").encode("ascii")

        self.assertEqual(mask(b"url=" + url_encoded, [secret]), b"url=" + _MARKER)
        self.assertEqual(mask(b"form=" + form_encoded, [secret]), b"form=" + _MARKER)

    def test_form_plus_decoding_keeps_percent_encoded_plus(self):
        secret = "plus+inside value"
        form_encoded = quote_plus(secret, safe="").encode("ascii")

        self.assertIn(b"%2B", form_encoded)
        self.assertEqual(mask(b"form=" + form_encoded, [secret]), b"form=" + _MARKER)

    def test_masks_lowercase_percent_escapes_and_does_not_confuse_hex_digits(self):
        secret = "slash/value"
        different_percent_byte = "path/segment"

        self.assertEqual(mask(b"url=slash%2fvalue", [secret]), b"url=" + _MARKER)
        self.assertEqual(
            mask(b"url=path%2Asegment", [different_percent_byte]),
            b"url=path%2Asegment",
        )

    def test_masks_json_escaped_values(self):
        secret = 'пароль "quoted"\\line\n'
        compact = json.dumps(secret, ensure_ascii=False)[1:-1].encode("utf-8")
        ascii_only = json.dumps(secret, ensure_ascii=True)[1:-1].encode("ascii")

        self.assertEqual(mask(b'jq="' + compact + b'"', [secret]), b'jq="' + _MARKER + b'"')
        self.assertEqual(
            mask(b'json="' + ascii_only + b'"', [secret]),
            b'json="' + _MARKER + b'"',
        )

    def test_masks_json_escaped_slash_and_del(self):
        slash_secret = "long/path/value"
        del_secret = "prefix\x7fsuffix"

        self.assertEqual(
            mask(b'jq="long\\/path\\/value"', [slash_secret]),
            b'jq="' + _MARKER + b'"',
        )
        self.assertEqual(
            mask(b'jq="prefix\\u007fsuffix"', [del_secret]),
            b'jq="' + _MARKER + b'"',
        )

    def test_encoded_forms_are_ignored_for_secrets_of_four_to_seven_characters(self):
        secret = "1234567"
        output = base64.b64encode(secret.encode("ascii"))

        self.assertEqual(mask(output, [secret]), output)

    def test_masks_non_ascii_secret_in_base64(self):
        secret = "парольки"
        output = base64.b64encode(secret.encode("utf-8"))

        self.assertEqual(mask(output, [secret]), _MARKER)

    def test_variant_overlaps_are_merged_and_marker_like_data_is_not_rescanned(self):
        secret = "prefix[hidden]suffix"
        encoded = base64.b64encode(secret.encode("utf-8"))
        data = b"raw=" + secret.encode("utf-8") + b" b64=" + encoded

        self.assertEqual(mask(data, [secret, "hidden"]), b"raw=" + _MARKER + b" b64=" + _MARKER)

    def test_all_patterns_at_one_position_are_merged_for_base64_and_hex(self):
        first = "FAKEfake1"
        second_base64 = base64.b64encode(first.encode("ascii")).decode("ascii") + "TAILsecret"
        second_hex = first.encode("ascii").hex() + "TAILsecret"

        self.assertEqual(mask(second_base64.encode("ascii"), [first, second_base64]), _MARKER)
        self.assertEqual(mask(second_hex.encode("ascii"), [first, second_hex]), _MARKER)

    def test_longest_match_includes_spaced_hex_bytes(self):
        secret = "abcdefgh"
        hex_value = secret.encode("ascii").hex().encode("ascii")
        spaced_hex = b"\r\n".join(bytes((byte,)) for byte in hex_value)

        self.assertEqual(longest_match([secret]), len(hex_value) + 3 * (len(hex_value) - 1))
        self.assertEqual(mask(spaced_hex, [secret]), _MARKER)

    def test_longest_match_covers_every_constructed_single_match(self):
        secret = "slash/with-é-and-\x7f"
        raw = secret.encode("utf-8")
        limit = longest_match([secret])
        forms = {raw, *_json_forms(secret)}
        for form in _base64_forms(raw):
            forms.add(b" \r\n".join(bytes((byte,)) for byte in form))
        hex_form = raw.hex().encode("ascii")
        forms.add(b" \r\n".join(bytes((byte,)) for byte in hex_form))
        forms.add(b"".join(b"%" + f"{byte:02X}".encode("ascii") for byte in raw))

        for form in forms:
            with self.subTest(form_length=len(form)):
                self.assertLessEqual(len(form), limit)
                self.assertEqual(mask(form, [secret]), _MARKER)

    def test_longest_match_ignores_short_secrets_and_empty_input(self):
        self.assertEqual(longest_match([]), 0)
        self.assertEqual(longest_match(["abc"]), 0)
        self.assertEqual(longest_match(["abcd"]), 4)

    def test_random_short_cases_match_independent_regex_oracle(self):
        rng = random.Random(11717)
        alphabet = "abAB019 /"
        data_alphabet = b"abAB019 /%+\\\r\n"

        def separated(value):
            result = bytearray(value[:1])
            for byte in value[1:]:
                count = rng.randint(0, 3)
                result.extend(rng.choice(b" \r\n") for _ in range(count))
                result.append(byte)
            return bytes(result)

        secret_pool = [
            "".join(rng.choice(alphabet) for _ in range(rng.randint(3, 10)))
            for _ in range(96)
        ]
        for example in range(15823):
            secrets = [rng.choice(secret_pool) for _ in range(rng.randint(1, 3))]
            data = bytes(rng.choice(data_alphabet) for _ in range(rng.randint(0, 35)))
            eligible = [secret for secret in secrets if len(secret) >= MIN_SECRET_LENGTH]
            if eligible and rng.random() < 0.65:
                secret = rng.choice(eligible)
                raw = secret.encode("utf-8")
                forms = [raw, *_json_forms(secret)]
                if len(secret) >= 8:
                    forms.extend(_base64_forms(raw))
                    forms.extend(separated(form) for form in _base64_forms(raw))
                    hex_form = raw.hex().encode("ascii")
                    forms.extend((hex_form, hex_form.upper(), separated(hex_form)))
                    forms.extend((quote(secret).encode("ascii"), quote_plus(secret).encode("ascii")))
                form = rng.choice(forms)
                data = data[: len(data) // 2] + form + data[len(data) // 2 :]

            with self.subTest(example=example):
                self.assertEqual(mask(data, secrets), _reference_mask(data, secrets))

    def test_masking_adversarial_one_mib_inputs_takes_under_one_second(self):
        mib = 1024 * 1024
        randomizer = random.Random(1171701)
        distinct_secrets = [f"distinct-secret-value-{index:02d}" for index in range(8)]
        repeated_secrets = ["a" * length for length in range(24, 32)]

        text_line = b"log=%20alpha+beta%20gamma+delta and data\n"
        text_line = text_line[:39].ljust(39, b"x") + b"\n"
        text_data = (text_line * (mib // len(text_line) + 1))[:mib]

        random_data = randomizer.randbytes(mib)
        wrapped_base64 = base64.encodebytes(random_data)[:mib]

        od_source = randomizer.randbytes(270_000)
        od_data = b"".join(
            b" " + b" ".join(f"{byte:02x}".encode("ascii") for byte in od_source[start : start + 16]) + b"\n"
            for start in range(0, len(od_source), 16)
        )[:mib]

        repeated_hex = b"61" * (mib // 2)
        wrapped_hex = b"\n".join(
            repeated_hex[start : start + 76] for start in range(0, len(repeated_hex), 76)
        )[:mib]
        repeated_base64 = base64.b64encode(b"a" * (mib * 3 // 4))
        wrapped_repeated_base64 = b"\n".join(
            repeated_base64[start : start + 76]
            for start in range(0, len(repeated_base64), 76)
        )[:mib]
        encoded_secret = quote(distinct_secrets[0], safe="").encode("ascii")
        repeated_url = (encoded_secret * (mib // len(encoded_secret) + 1))[:mib]

        cases = [
            ("text with percent escapes and plus signs", text_data, distinct_secrets, False),
            ("base64 -w76 random data", wrapped_base64, distinct_secrets, False),
            ("od -An -tx1 random data", od_data, distinct_secrets, False),
            ("hex from repeated a data", repeated_hex, repeated_secrets, True),
            ("wrapped hex from repeated a data", wrapped_hex, repeated_secrets, True),
            ("base64 from repeated a data", repeated_base64, repeated_secrets, True),
            ("wrapped base64 from repeated a data", wrapped_repeated_base64, repeated_secrets, True),
            ("percent encoded repeated secret", repeated_url, distinct_secrets, True),
        ]

        for label, data, secrets, should_mask in cases:
            with self.subTest(case=label):
                durations = []
                results = []
                for _ in range(3):
                    # CPU time, not wall time: the suite runs modules in
                    # parallel and a busy machine must not fail this test.
                    started = time.process_time()
                    results.append(mask(data, secrets))
                    durations.append(time.process_time() - started)
                self.assertEqual(results[0], results[1])
                self.assertEqual(results[1], results[2])
                self.assertLess(min(durations), 1.0, f"{label} took {durations!r}s")
                if should_mask:
                    self.assertNotEqual(results[0], data)
                    self.assertIn(_MARKER, results[0])
                else:
                    self.assertEqual(results[0], data)

    def test_cut_hides_a_secret_across_it_and_drops_the_rest(self):
        data = b"abc secret-value def secret-value"
        for cut, expected in (
            (None, b"abc [hidden] def [hidden]"),
            (len(data), b"abc [hidden] def [hidden]"),
            (22, b"abc [hidden] def [hidden]"),
            (21, b"abc [hidden] def "),
            (18, b"abc [hidden] d"[:14]),
            (10, b"abc [hidden]"),
            (4, b"abc "),
            (2, b"ab"),
            (0, b""),
        ):
            with self.subTest(cut=cut):
                self.assertEqual(mask(data, ["secret-value"], cut), expected)
        self.assertEqual(mask(data, [], 5), data[:5])
        self.assertEqual(mask(data, ["not-there"], 5), data[:5])


class NameTests(unittest.TestCase):
    def _mask(self, data, **secrets):
        return mask_found(data, list(secrets.values()), names=list(secrets))

    def test_every_form_names_its_secret(self):
        first, second = "FAKE-first+value", "FAKE-second/value"
        for value, name in ((first, "A"), (second, "B")):
            raw = value.encode()
            for form in (raw, base64.b64encode(raw), raw.hex().encode(), quote(value, safe="").encode()):
                with self.subTest(name=name, form=form):
                    result = self._mask(b"<" + form + b">", A=first, B=second)
                    label = f"<[hidden:{name}]>".encode()
                    self.assertEqual(result, (label, {"AB".index(name)}))

    def test_overlap_has_the_name_of_the_longest_match(self):
        for order in (("SHORT", "LONG"), ("LONG", "SHORT")):
            values = {"SHORT": "abcd", "LONG": "abcdefgh"}
            secrets = {name: values[name] for name in order}
            self.assertEqual(self._mask(b"abcdefgh", **secrets)[0], b"[hidden:LONG]")
            self.assertEqual(self._mask(b"abcdx", **secrets)[0], b"[hidden:SHORT]x")
        result = self._mask(b"xabcdefghij", A="abcdef", B="cdefghij")
        self.assertEqual(result[0], b"x[hidden:B]")

    def test_equal_values_have_the_first_name(self):
        self.assertEqual(self._mask(b"same-value", A="same-value", B="same-value")[0], b"[hidden:A]")

    def test_every_found_secret_is_reported(self):
        for data, secrets, expected in (
            (b"db://user:FAKE-pass@host", ("FAKE-pass", "db://user:FAKE-pass@host"), {0, 1}),
            (b"FAKE-same", ("FAKE-same", "FAKE-same", "FAKE-other"), {0, 1}),
        ):
            self.assertEqual(mask_found(data, list(secrets))[1], expected)

    def test_nothing_found_reports_no_secret(self):
        self.assertEqual(self._mask(b"text", A="FAKE-value"), (b"text", set()))
        self.assertEqual(self._mask(b"text", A="abc"), (b"text", set()))


if __name__ == "__main__":
    unittest.main()
