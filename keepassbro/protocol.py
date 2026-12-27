"""keepassbro broker protocol.

Each AF_UNIX stream connection carries one UTF-8 JSON object terminated by a
newline. The server returns one UTF-8 JSON object and closes the connection.

An ``ls`` request is ``{"op": "ls"}``. A ``run`` request contains ``why``,
``env`` (environment variable to KeePass reference), ``argv``, ``cwd``,
``pass_env`` (explicit environment variable names and values), and an optional
``timeout`` in seconds. ``client_env`` is ignored. An omitted or null ``cwd``
uses the broker process's working directory. A relative ``cwd`` is invalid;
the accepted working directory is normalized with ``realpath`` and is shared
by executable lookup, the owner's decision, grants, audit, and command execution. Omitted
``pass_env`` is an empty mapping. ``timeout`` defaults to 600 seconds and must
be between 0 and 600 seconds, inclusive. Each request line, including its
newline, is limited to 1 MiB. Secret values from KeePass are never part of a
request.

The broker builds the command environment with a fixed ``PATH`` of
``/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin``. By default,
``HOME`` is ``/nonexistent``; the broker refuses to start a command if that
path exists. A client may pass ``HOME`` explicitly with ``pass_env``; the value
is shown to the owner, and the agent can change it. For each allowed run, the
broker creates a 0700 temporary directory for ``TMPDIR`` and removes it when
the run finishes. Since the requester has the same uid, it can observe the
temporary path and race writes there before exec. ``KEEPASSBRO_RUN_ID`` is a random
value for each run; a request cannot set it. When the command ends, or the
broker stops, processes that still have this value in their environment get
SIGTERM, and SIGKILL after a second. A process that only holds the output of an
ended command is stopped a second later. ``USER``, ``LOGNAME``,
``LANG``, ``LC_*``, and ``TZ`` otherwise come from the broker environment.
Variables in ``pass_env`` are shown to the owner and included with their values
in the exact grant key; only their names are written to the audit log. Secret
variable names and ``pass_env`` names must match
``[A-Za-z_][A-Za-z0-9_]*``. Both mappings reject ``LD_*``, ``BASH_*``,
``BASH_ENV``, ``ENV``, ``IFS``, ``PATH``, ``SHELLOPTS``, ``BASHOPTS``,
``PYTHON*``, ``PERL*``, ``RUBY*``, ``GEM_HOME``, ``GEM_PATH``,
``NODE_COMPILE_CACHE``, ``NODE_OPTIONS``, ``NODE_PATH``,
``NODE_TLS_REJECT_UNAUTHORIZED``, ``GIT_*``, ``*_PROXY`` (case-insensitive),
``CURL_HOME``, ``GCONV_PATH``, ``JAVA_TOOL_OPTIONS``, ``PS4``,
``PROMPT_COMMAND``, ``SSL_CERT_FILE``, ``SSL_CERT_DIR``, ``SSLKEYLOGFILE``,
``CURL_CA_BUNDLE``, ``REQUESTS_CA_BUNDLE``, ``NODE_EXTRA_CA_CERTS``,
``XDG_CONFIG_HOME``, ``OPENSSL_*``, ``WGETRC``, ``LOCPATH``, ``NLSPATH``,
``GLIBC_TUNABLES``, ``SUDO_ASKPASS``, ``GNUPGHOME``, ``LESSOPEN``, ``PAGER``,
``EDITOR``, ``VISUAL``, ``LANG``, ``LC_*``, ``TZ``, and ``TMPDIR``. The same
name may not appear in both mappings. Names in either mapping are limited to
64 characters. A longer name receives a safe ``bad_request`` that states this
limit without echoing the name, before the broker resolves any KeePass field.

Until T2.1, an agent can influence imported modules from the request working
directory for ``python3 -c`` and ``python3 -m``, or from a script's directory
when running a Python script. These locations may be writable by the agent.

With ``"root": true`` (default false) the command runs as root through ``sudo -n``
and ``systemd-run --scope``; ``env`` may be empty then. No 15-minute grant is offered or
used. ``HOME`` defaults to ``/root``, ``USER`` and ``LOGNAME`` are ``root``, and
``TMPDIR`` is not set. Secrets are passed through standard input to a short starter
inside the scope, because sudo logs the values of variables that it is told to
keep. All processes in the scope are stopped when the command ends. The starter compares
the program and the script with the allowed ones again. If sudo or systemd-run
fails, the reply is ``internal_error``, not the exit status of a command. The
audit record has ``root``.

A ``scrub`` request has ``texts``, a list of at most 1000 base64 strings, and an
optional boolean ``exposed``. The reply has ``texts``, a list of the same length
with the masked text in base64 or null for an unchanged text, and ``hidden``, the
names of the secrets found. It works only if the owner started the agent with
``--scrub``, and covers the values that this agent has given to started commands,
except ``username`` and ``url`` fields and values under 12 characters. Each
request that finds a secret is written to the audit log, and the owner sees the
first one for each secret; ``exposed`` says that the requester could not hide it.

Successful ``ls`` replies contain entry paths and field names only. Each ``ls``
is written to the audit log with the number of entries. Successful
``run`` replies contain a decision (``once`` for this request, ``grant`` for a
15-minute grant, including a repeated request served by that grant, or ``auto`` for
automatically allowed), command exit status, base64 stdout and stderr, and a
truncation flag; ``agent_stopping`` is true if the agent was being stopped when
the command ended. This broker currently returns ``once`` or ``grant``. Each
output stream is limited to 1 MiB after secret masking. A timed-out command
returns a ``timeout`` error without stdout or stderr. Errors contain one of
``denied``, ``no_answer`` (the owner did not answer in time), ``busy`` (too many
requests), ``locked`` and ``no_device`` (only from the service, see below), ``grant_ended`` (a 15-minute grant expired or was revoked before the start), ``stopping`` (the agent is being stopped), ``timeout`` (of the
command), ``no_such_field``, ``executable_not_found``, ``executable_changed``,
``bad_request``, ``scrub_off``, or ``internal_error``, with a safe message that does not echo request values. ``executable_not_found`` is returned
before a question when ``argv[0]`` cannot be resolved to an executable using
the fixed ``PATH`` above or the request working directory. If ``argv[0]`` has
no slash, it is searched on the fixed ``PATH``. If it has a slash, a relative
path is resolved from ``cwd``. ``executable_changed`` is returned without
starting the command if the resolved executable's device, inode, size,
modification time, or change time differs from the snapshot taken before the
owner was asked, or if the path or SHA-256 of the script file differs.

A script file is an executable with a shebang line or the file argument of
``sh``, ``bash``, ``dash``, ``python3``, ``perl``, ``node`` or ``ruby`` after
options from a short list of harmless ones. The question and the ``v`` view use
one snapshot of its content, and a 15-minute grant is bound to its path and
SHA-256. A 15-minute grant is not offered if
an entry of the request has the KeePass tag ``keepassbro-once``, or if an interpreter may run other code: with
``sh -c`` or ``python3 -m``, a script over 1 MiB, a script path through ``/proc``
or ``/dev``, an interpreter given by a path outside the fixed ``PATH`` (a Python
virtual environment, for example), a shebang line with other than a known
interpreter and harmless options, a Perl or Ruby script with a further ``#!`` in
its text, or, for interpreters other than a shell, a variable or secret with a
name like ``HOME``, ``XDG_*``, ``GEM_*`` or ``NODE_*`` (``HOME`` is accepted for
Python with ``-I`` or ``-s``). Not covered are files that the script, or the
interpreter from the script's directory, loads itself, and files read by a program
that is not a known interpreter. The audit record has the path in ``script`` and
the hash in ``script_sha256``.

At most 20 requests may wait for the owner; a further one gets ``busy``.

Before showing a run request, the broker rejects a displayed command over 1000
characters or 15 lines, a displayed reason over 200 characters, more than 8
secret references, a displayed secret reference over 200 characters, more than
8 ``pass_env`` variables, or displayed ``pass_env`` values over 500 characters
in total. These rejections use ``bad_request`` with a safe explanation. The
owner sees the request context, reason, secrets, environment, and warning before
the command; the command is last, followed by its displayed character and line
counts and the decision choices. Character limits count Unicode characters after
the same terminal escaping used for display. Command text is ``shlex.join(argv)``
after escaping; actual line feeds are preserved and counted as line breaks.
Embedded newlines in commands are rendered on continuation lines prefixed by
``| ``.

The service (``keepassbro daemon``) also takes commands of the owner. Any process
of the same user can send them, so those that open the database or change the
devices carry ``password``, the master password; a wrong one is answered with
``wrong_password``. ``status`` returns ``locked``, ``reason``, ``database``,
``entries``, ``devices``, ``grants`` and ``problem``. ``unlock`` takes an
absolute ``path`` and ``password``. ``lock`` ends the process that holds the
database. ``device_begin`` (``password``; ``url`` and ``port`` for the first
device) waits for a device for 180 seconds, ``device_candidate`` returns its
``code`` or null, ``device_accept`` takes ``password`` and that ``code``,
``device_cancel`` stops waiting, ``device_disconnect`` takes ``password`` and
``id``. While the database is locked, ``run`` and ``ls`` wait up to 120 seconds
for ``unlock`` and then return ``locked``; ``run`` returns ``no_device`` if there
is no device to ask on.
"""

GRANT_MINUTES = 15
MAX_COMMAND_CHARS = 1000
MAX_COMMAND_LINES = 15
MAX_REASON_CHARS = 200
MAX_SECRET_COUNT = 8
MAX_SECRET_REFERENCE_CHARS = 200
MAX_PASS_ENV_COUNT = 8
MAX_PASS_ENV_VALUE_CHARS = 500
MAX_ENV_NAME_CHARS = 64
