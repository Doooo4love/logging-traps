# logging-traps

The outage review kept coming back to the same sentence: "there
is nothing in the logs." Not because the code did not log -- it
logged plenty. `logging.basicConfig` was called after the first
`logging.info`, so it quietly did nothing and the format and
level everyone thought they had configured never applied. The
exception handler used `logger.error("sync failed")` without
`exc_info`, so the one line that survived had no traceback
attached. And the debug line that would have explained
everything was an f-string, built on every call and thrown away
because the level was off -- while the one line that did get
through contained an API token, because somebody logged it
alongside the batch id.

The quieter versions are worse, because nothing raises where you
can see it. `getLogger(__file__)` names the logger after a
filesystem path, so the per-module level you set in config never
matches it. `addHandler` inside a function stacks another
handler on every call, and by Friday every line prints nine
times. `dictConfig` without `disable_existing_loggers` defaults
to True and silences every logger created before it ran --
usually the library loggers you most wanted. A typo like
`%(mesage)s` in a format string raises inside the handler, and
logging swallows handler errors, so the record just vanishes.
`logger.info("order %s", order_id, "extra")` has one argument
too many, and logging prints its own complaint instead of your
message. A `RotatingFileHandler` with `maxBytes=0` never
rotates, so the file grows until the disk fills, and one
without `encoding=` dies on the first customer name that is not
ASCII.

logging-traps parses Python source with the standard library
`ast` module and flags the shapes that produce those bugs,
explaining in plain English what actually happens to the log
record and what to do instead -- usually `getLogger(__name__)`,
lazy `%s` arguments instead of f-strings, `logger.exception`
inside the `except` block, `encoding="utf-8"` on file handlers,
and secrets kept out of log calls entirely. Point it at files, a
directory, or stdin. Standard-library Python 3.9+, no
dependencies, and it never imports or executes the code it
scans.

It is a focused trap-finder, not a type checker or a linter. It
does not know your types or where your values came from; it
knows names and literal shapes. A receiver called `logger` (or
assigned from `getLogger(...)`, or `self.logger`) gets logging
rules, a receiver called `x` mostly does not, and
`logger.info("user %s", name)`, `basicConfig(force=True)` and
`if not logger.handlers: logger.addHandler(...)` are left alone
because all three are fine.

It's not on PyPI. Install it from GitHub:

```bash
pip install git+https://github.com/Doooo4love/logging-traps
logging-traps order_sync.py
```

Or clone it and run from the checkout:

```bash
git clone https://github.com/Doooo4love/logging-traps
cd logging-traps
python3 -m logging_traps order_sync.py
```

## What it looks like

There's a deliberately trap-laden order sync script in
`examples/`. Checking it (output trimmed) gives:

```console
$ logging-traps examples/order_sync.py
...
examples/order_sync.py:24: warning basicconfig-after-first-log: basicConfig() called after the first log record (line 18): that first logging call already installed a default handler on the root logger, and basicConfig does nothing when handlers exist -- so this format and level never apply and nobody is told. Move basicConfig to the very start of the program, before anything logs, or pass force=True
...
examples/order_sync.py:43: warning fstring-log-message: f-string log message is built on every call, even when this level is disabled and the record is thrown away -- and if an interpolated value's __format__ raises, the log call itself crashes the code it was only observing. Pass lazy arguments instead: logger.info('user %s', name); logging only formats them if the record is actually emitted
...
examples/order_sync.py:52: error log-args-mismatch: log arguments do not match the message: the message has 1 placeholder(s) but no arguments follow it, so the literal %s is printed and the value you meant to log never appears. Count the %s placeholders against the arguments after the message
...
examples/order_sync.py:70: warning filehandler-no-encoding: TimedRotatingFileHandler without encoding=: the file is opened with the locale encoding, which on many servers is ASCII or cp1252, so the first log record containing a non-ASCII name or exception message raises UnicodeEncodeError inside the handler and that record is lost. Pass encoding='utf-8'
...
examples/order_sync.py:92: warning exception-outside-except: exc_info=True outside an except block: there is no active exception, so the record gets 'NoneType: None' instead of a traceback. Move the call into the except block, or drop exc_info=True
logging-traps: 1 file(s), 13 error(s), 25 warning(s), 2 info
```

## Usage

```bash
logging-traps order_sync.py              # one file
logging-traps a.py b.py                  # several
logging-traps src/                       # a directory: *.py, recursively
logging-traps - < order_sync.py          # stdin
logging-traps --format json order_sync.py  # machine-readable findings
```

Findings print as `file:line: severity rule-id: explanation`,
followed by a one-line summary. Exit codes: 0 if everything is
clean (info findings don't count), 1 if any warning or error
trap was found, 2 for usage problems and unreadable files. That
makes it easy to drop into CI or a pre-commit hook. A file that
does not parse is reported as a `syntax-error` finding rather
than silently skipped. Directory scans skip `.git`,
`__pycache__`, `venv`/`.venv` and friends.

## What it checks

| Rule | Severity | What it catches |
| --- | --- | --- |
| `syntax-error` | error | The file does not parse, so nothing in it was scanned; reported instead of skipped |
| `basicconfig-after-first-log` | warning | `basicConfig()` after the first log record in the file: that record already installed a default handler on the root logger, and basicConfig does nothing when handlers exist, so the format and level never apply. `force=True` is fine |
| `basicconfig-repeated` | warning | A second `basicConfig()` without `force=True`: silently ignored, the first call's configuration stays in force |
| `print-instead-of-logging` | info | `print()` in a module that imports logging (outside the `__main__` guard): no level, no timestamp, cannot be silenced or redirected by configuration |
| `fstring-log-message` | warning | `logger.info(f"user {name}")`: built on every call even when the level is disabled, and a raising `__format__` crashes the observed code. Lazy `%s` arguments are formatted only for emitted records |
| `eager-format-log-message` | warning | `logger.info("user %s" % name)`, `"...".format(...)`, or `"user " + name` as the message: same eager cost, and formatting errors raise at the call site instead of being contained by logging |
| `log-args-mismatch` | error | Placeholder count vs argument count on a literal message, mapping `%(name)s` placeholders given positional values (or a dict missing the key), or mixed styles: formatting fails inside the handler and logging prints its own error instead of the record -- or, with no arguments at all, prints the literal `%s` |
| `exception-outside-except` | warning | `logger.exception(...)` or `exc_info=True` outside an `except` block: no active exception, so the record gets `NoneType: None` instead of a traceback |
| `error-in-except-without-exc-info` | warning | `logger.error`/`critical` inside an `except` block with no `exc_info`: the line survives, the traceback does not. `logger.exception` is the fix |
| `exception-exc-info-false` | warning | `logger.exception(..., exc_info=False)`: switches off the one thing `exception()` exists to do |
| `exc-info-as-positional-arg` | error | `logger.error("failed", exc)` or `sys.exc_info()` passed positionally: logging treats it as a `%s` formatting value, so no traceback is attached and formatting usually breaks |
| `getlogger-file` | warning | `getLogger(__file__)`: the logger is named after a path, so per-module level config never matches and the name changes with the deployment directory. `__name__` is the fix |
| `root-logger-use` | warning | `logging.info(...)` and friends, or `getLogger()` with no name: everything shares the root logger, so this module cannot be raised or silenced on its own |
| `hardcoded-logger-name` | info | `getLogger("orders")`: rename or move the module and the name, plus any config keyed to it, silently stops matching. `__name__` tracks the module |
| `handler-added-in-function` | warning | `logger.addHandler(...)` inside a function (other than `setup*`/`configure*`, or guarded by `if not logger.handlers`): every call stacks another handler and each record prints once per call so far |
| `filehandler-no-encoding` | warning | `FileHandler`/`RotatingFileHandler`/`TimedRotatingFileHandler`/`WatchedFileHandler` without `encoding=`: the locale encoding (often ASCII or cp1252 on servers) loses the first record with a non-ASCII name. `encoding="utf-8"` |
| `rotating-handler-zero` | warning | `RotatingFileHandler(maxBytes=0)` never rotates and the file grows until the disk fills; `backupCount=0` truncates at rollover instead of keeping backups |
| `invalid-rotation-when` | error | `TimedRotatingFileHandler(when="daily")`: valid values are `S`, `M`, `H`, `D`, `midnight`, `W0`..`W6`; anything else raises `ValueError` at construction |
| `invalid-level-name` | error | `setLevel("DEBG")`, lowercase `"debug"`, a typo'd level in `basicConfig`/`dictConfig`, or `logger.log("INFO", ...)`: unknown level names raise `ValueError`, and `log()` wants the numeric constant |
| `deprecated-warn` | warning | `logger.warn()` or `logging.WARN`: Python 2 aliases marked for removal for years; `warning`/`WARNING` are the real names |
| `sensitive-data-in-log` | error | A `password`/`token`/`secret`/`api_key`-shaped name (variable, attribute, dict key, `extra=` value, f-string interpolation) passed to a log call: logs are shipped, aggregated and retained, so a secret in one should be treated as published. `token_count`, `len(password)` and `masked_password` are left alone |
| `disable-existing-loggers` | warning | `dictConfig` with no `disable_existing_loggers` key (or True), or `fileConfig` without `disable_existing_loggers=False`: both default to True and disable every pre-existing logger the config does not name |
| `missing-nullhandler` | info | A module-level `getLogger(__name__)` in a file that never adds a `NullHandler` and never configures logging: library records fall through to the last-resort handler. Applications can ignore it |
| `propagate-false` | warning | `logger.propagate = False` or `'propagate': False` in a dictConfig: records stop reaching the root logger's handlers, so a logger with no handlers of its own logs into the void |
| `formatter-unknown-key` | error | `%(mesage)s`, a missing conversion letter (`%(asctime)`), or the `{...}`/`$...` equivalents in `Formatter`, `basicConfig(format=...)` or a dictConfig: formatting raises inside the handler and every record through it is lost |
| `extra-reserved-key` | error | `extra={"message": ...}` or another LogRecord attribute name: `Logger.makeRecord` raises `KeyError`, but only when the level is enabled, so it can pass tests and crash in production |
| `log-call-missing-message` | error | `logger.info()` with no message: `TypeError` the moment the line runs, replacing the original failure if it sits in an error path |
| `logging-disabled` | warning | `logging.disable(logging.CRITICAL)` (or no argument), or `logger.disabled = True`: silences records process-wide or for a whole logger subtree, usually leftover debugging. `disable(logging.DEBUG)` is left alone |

## What it is not

It is not a log-management platform, a structured-logging
framework, or a substitute for reading the `logging` docs. It
will not tell you whether your levels are well chosen, whether
your format string carries the fields your aggregator wants, or
whether the token in last month's log file was already rotated.
It finds the places where the code loses the record, crashes
while logging, or writes a secret into a file that gets shipped
everywhere, and explains what each one costs.

## Limitations

Honest ones, so you know where the edges are:

- Detection is name- and shape-based only. It never imports or
  executes scanned code, has no types and no dataflow, and
  follows no imports into other files. Receivers named
  `logger`/`log` (including `self.logger`), variables assigned
  from `getLogger(...)` in the same file, and the `logging`
  module itself (including `import logging as log` and
  from-imports) get logging rules; a logger hiding behind a name
  like `x` or a wrapper three modules away is invisible, and a
  non-logger object that happens to be called `logger` can draw
  a finding you have to dismiss by eye.
- Whole-file, order-by-line reasoning, no scopes or branch
  analysis. `basicconfig-after-first-log` compares line numbers
  in one file, so configuration split across modules -- the
  normal case in a real application -- is only seen if the
  first log and the `basicConfig` share a file. One
  `NullHandler` anywhere silences `missing-nullhandler` for the
  file, and a `basicConfig` inside a function that runs before
  anything logs can still be flagged if a log call sits on an
  earlier line.
- Only literal shapes are second-guessed. A level, format
  string, handler option or config dict that arrives through a
  variable, a constant, or `**kwargs` is accepted as deliberate
  (`setLevel(LEVEL)`, `dictConfig(CONFIG)`,
  `FileHandler(path, **opts)`), even if the value is wrong in
  another file. `dictConfig` is only inspected when the dict is
  written out in the call.
- `formatter-unknown-key` only knows the standard LogRecord
  attributes. A custom key supplied via `extra=` on every call
  is legitimate and will still be flagged; that is the price of
  catching `%(mesage)s`. The same applies in reverse to
  `extra-reserved-key`, which cannot see extras built elsewhere.
- Secret detection is a name check, not a dataflow analysis: it
  fires on credential-shaped names in log calls and ignores
  `token_count`, `masked_password` and `len(password)`, but a
  secret in a variable called `payload` slips past, and a
  harmless variable called `token` in a parser still draws a
  finding. Treat findings as prompts to show the value is safe
  to log, not as verdicts.
- Some traps are not reliably detectable by shape and are not
  attempted: a handler whose level is higher than its logger's
  (often deliberate), `logging.shutdown()` never being called,
  two handlers writing the same file, or a queue handler with
  no listener. `handler-added-in-function` is a heuristic:
  a function that is only ever called once is fine, and the
  rule cannot know that.
- structlog, loguru and other logging libraries are not
  covered; the rules are built around the standard library
  `logging` module.
- Only `*.py` files are picked up when scanning a directory.
  Notebooks and templates have to be extracted first -- or piped
  in through stdin.

## Contributing

Issues and pull requests are welcome. A new rule needs a
positive and a negative test, a stable rule id, and a message
that explains the actual logging behavior -- what happens to
the record, and when -- plus the fix. Rules that would fire on
ordinary code that merely mentions a logger will be asked to
narrow themselves by name or shape first; keeping false
positives low is the whole point.

## Development

```bash
python3 -m unittest discover -s tests -v
# or, if you have pytest:
python3 -m pytest tests/
```

MIT licensed.
