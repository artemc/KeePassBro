"""Connect a phone or a computer: the owner's side, in the terminal."""

from keepassbro import term
from keepassbro.prompt import attempts_left

_ATTEMPTS = 3


def confirm_device(phone, candidate, verify_password, read_password, say, color):
    """Ask the owner about a new device; return its name, or None if refused.

    ``read_password(prompt)`` returns a line typed without echo or None.
    An agent can register a device too, so the owner compares the code and
    proves with the master password that it is them who answers.
    """
    code, article, noun = candidate
    say(
        f"\n  {article} asks to connect. Code: {term.paint(code, term.BOLD, color)}\n"
        f"  Same code on your {noun}? Type the master password to connect,"
    )
    for attempt in range(1, _ATTEMPTS + 1):
        password = read_password("  Enter to refuse: ")
        if not password:
            break
        correct = verify_password(password)
        password = None
        if correct:
            name = phone.accept()
            say(term.status_line("\u2713", f"{name} connected", term.GREEN, color))
            return name
        left = _ATTEMPTS - attempt
        say(
            term.status_line(
                "\u2717", f"Wrong master password ({attempts_left(left)})", term.RED, color
            )
        )
    phone.refuse()
    say(term.status_line("\u2717", f"{article} refused", term.RED, color))
    return None
