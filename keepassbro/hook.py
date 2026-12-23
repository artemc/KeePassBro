"""Hide issued secrets in tool results: a hook for Claude Code.

``PostToolUse`` can replace the result of a tool. ``PostToolUseFailure`` cannot:
there the owner is only told that the agent has read a secret.
"""

import json
import re

from keepassbro import client


# Shorter texts cannot hold a value that the broker looks for.
_MIN_TEXT_BYTES = 12
_BASE64_RE = re.compile(rb"[A-Za-z0-9+/_-]+={0,2}\Z")


class _Texts:
    """The strings of a JSON value, in the order in which they are visited."""

    def __init__(self):
        self.texts = []
        self.oversized = False

    def collect(self, value):
        if isinstance(value, str):
            text = value.encode("utf-8", errors="surrogatepass")
            if len(text) > client.MAX_SCRUB_BYTES:
                # Images come as one base64 string and hold no readable text.
                self.oversized |= _BASE64_RE.match(text) is None
            elif len(text) >= _MIN_TEXT_BYTES:
                self.texts.append(text)
        elif isinstance(value, list):
            for item in value:
                self.collect(item)
        elif isinstance(value, dict):
            for name, item in value.items():
                self.collect(name)
                self.collect(item)

    def batches(self):
        """Split the distinct texts into requests that the broker accepts."""
        batch = []
        size = 0
        for text in dict.fromkeys(self.texts):
            if batch and (
                size + len(text) > client.MAX_SCRUB_BYTES
                or len(batch) >= client.MAX_SCRUB_TEXTS
            ):
                yield batch
                batch = []
                size = 0
            batch.append(text)
            size += len(text)
        if batch:
            yield batch


def _replace(value, replacements):
    if isinstance(value, str):
        masked = replacements.get(value.encode("utf-8", errors="surrogatepass"))
        if masked is None:
            return value
        return masked.decode("utf-8", errors="replace")
    if isinstance(value, list):
        return [_replace(item, replacements) for item in value]
    if isinstance(value, dict):
        return {
            _replace(name, replacements): _replace(item, replacements)
            for name, item in value.items()
        }
    return value


def answer(data):
    """Return the hook's answer to the event ``data``, or None for no change.

    Raises ValueError if ``data`` is not an event that this hook can handle.
    A missing agent, or one without ``--scrub``, changes nothing silently:
    otherwise every tool call would show a warning. Other failures are shown.
    """
    try:
        event = json.loads(data)
    except (ValueError, RecursionError):
        raise ValueError("the hook input is not JSON") from None
    name = event.get("hook_event_name") if isinstance(event, dict) else None
    if name not in ("PostToolUse", "PostToolUseFailure"):
        raise ValueError("use this hook for PostToolUse and PostToolUseFailure")
    result = event.get("tool_response" if name == "PostToolUse" else "error")

    texts = _Texts()
    texts.collect(result)
    replacements = {}
    hidden = set()
    problem = "a tool result was too large to check" if texts.oversized else None
    for number, batch in enumerate(texts.batches()):
        try:
            response = client.scrub(batch, exposed=name != "PostToolUse")
        except client.AgentUnavailable:
            # Later than the first batch, there may be something to hide already.
            if number == 0:
                break
            problem = "a tool result could not be checked"
            break
        except client.ClientError:
            problem = "a tool result could not be checked"
            break
        if not response["ok"]:
            if response.get("error") in ("scrub_off", "stopping") and number == 0:
                break
            problem = "a tool result could not be checked"
            break
        hidden.update(response["hidden"])
        for text, masked in zip(batch, response["texts"]):
            if masked is not None:
                replacements[text] = masked

    reply = {}
    names = ", ".join(sorted(hidden))
    if replacements and name == "PostToolUse":
        reply["hookSpecificOutput"] = {
            "hookEventName": name,
            "updatedToolOutput": _replace(result, replacements),
            "additionalContext": (
                f"keepassbro put [hidden:NAME] in this result in place of {names}. "
                "The source still has the real value: do not write the "
                "placeholder back over it."
            ),
        }
    elif replacements:
        problem = (
            f"the output of a failed command had {names}, not "
            "hidden from the agent; change every one of them"
        )
        reply["hookSpecificOutput"] = {
            "hookEventName": name,
            "additionalContext": (
                f"The error output contains the value of {names}. Do not repeat "
                "or use it. Tell the owner that every one of them has to be changed."
            ),
        }
    if problem is not None:
        reply["systemMessage"] = f"keepassbro scrub: {problem}"
    return reply or None
