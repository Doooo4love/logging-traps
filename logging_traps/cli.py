"""Scan Python for logging mistakes that lose logs or leak secrets.

The outage review kept coming back to the same sentence: "there
is nothing in the logs." Not because the code did not log -- it
logged plenty. ``logging.basicConfig`` was called after the
first ``logging.info``, so it quietly did nothing and the format
and level everyone thought they had configured never applied.
The exception handler used ``logger.error("sync failed")``
without ``exc_info``, so the one line that survived had no
traceback attached. And the debug line that would have explained
everything was an f-string, evaluated on every call and then
thrown away because the level was off -- while the one line
that did get through contained a customer's password, because
somebody logged the whole request dict.

That is the family this tool hunts. ``getLogger(__file__)``
names the logger after a path, so per-module level config never
matches it. ``addHandler`` inside a function stacks another
handler on every call, and by Friday every line prints nine
times. ``dictConfig`` without ``disable_existing_loggers``
defaults to True and silences every logger created before it
ran. ``"%(mesage)s"`` in a format string raises inside the
handler, and logging swallows handler errors, so the record
just vanishes. ``logger.info("user %s", name, extra)`` has one
argument too many, and logging prints its own complaint instead
of your message.

logging-traps parses Python source with the standard library
``ast`` module and flags the shapes that produce those bugs,
explaining in plain English what actually happens to the log
record and what to do instead -- usually ``getLogger(__name__)``,
lazy ``%s`` arguments instead of f-strings, ``logger.exception``
inside the ``except`` block, ``encoding="utf-8"`` on file
handlers, and secrets kept out of log calls entirely. It never
imports or executes the code it scans, and it only knows what
names and literal shapes tell it: a receiver called ``logger``
gets logging rules, a receiver called ``x`` mostly does not.
Standard library only, Python 3.9+.
"""

import argparse
import ast
import json
import os
import re
import sys
from typing import Dict, List, NamedTuple, Optional, Set

__version__ = "0.1.0"

SEVERITY_RANK = {"error": 0, "warning": 1, "info": 2}


class Finding(NamedTuple):
    file: str
    line: int
    severity: str  # "error", "warning" or "info"
    code: str
    message: str

    def __str__(self):
        return "%s:%d: %s %s: %s" % (self.file, self.line,
                                     self.severity, self.code,
                                     self.message)

    def as_dict(self):
        return {"file": self.file, "line": self.line,
                "severity": self.severity, "code": self.code,
                "message": self.message}


# ------------------------------------------------------------------
# Name classification. Detection is name- and shape-based only:
# the tool has no types and follows no imports into other files,
# so it leans on the names logging code conventionally uses.
# ------------------------------------------------------------------

LOG_METHODS = {"debug", "info", "warning", "error", "critical",
               "exception", "warn", "log"}
LOGGER_NAMES = {"logger", "log", "logging", "_logger", "LOGGER",
                "LOG", "logger_", "log_"}
LEVEL_NAMES = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL",
               "NOTSET", "WARN", "FATAL"}
LEVEL_VALUES = {"NOTSET": 0, "DEBUG": 10, "INFO": 20,
                "WARNING": 30, "WARN": 30, "ERROR": 40,
                "CRITICAL": 50, "FATAL": 50}
FILE_HANDLERS = {"FileHandler", "WatchedFileHandler",
                 "RotatingFileHandler",
                 "TimedRotatingFileHandler"}
ROTATING_HANDLERS = {"RotatingFileHandler",
                     "TimedRotatingFileHandler"}
VALID_WHEN = {"S", "M", "H", "D", "MIDNIGHT",
              "W0", "W1", "W2", "W3", "W4", "W5", "W6"}
# Attributes a LogRecord actually has; anything else in a
# %(...)s format string is a typo (or comes from extra=, which
# this tool cannot see -- see the README limitations).
RECORD_KEYS = {"name", "msg", "args", "levelname", "levelno",
               "pathname", "filename", "module", "exc_info",
               "exc_text", "stack_info", "lineno", "funcName",
               "created", "msecs", "relativeCreated", "thread",
               "threadName", "processName", "process",
               "message", "asctime", "taskName"}
# extra= keys that raise KeyError in Logger.makeRecord.
RESERVED_EXTRA_KEYS = RECORD_KEYS - {"taskName"}
SECRET_TOKENS = {"password", "passwd", "secret", "token",
                 "apikey", "credential", "credentials",
                 "authorization", "cookie", "sessionid"}
SECRET_SAFE_TOKENS = {"count", "length", "len", "size", "type",
                      "name", "status", "masked", "redacted",
                      "hashed", "hash", "exists", "present",
                      "id", "age", "expiry", "expired"}
SKIP_DIRS = {".git", "__pycache__", "venv", ".venv", ".tox",
             "node_modules", ".mypy_cache", ".pytest_cache"}

# A %-conversion: %% | %(name)flags...conv | %flags...conv
_PERCENT_RE = re.compile(
    r"%(?:\((?P<key>[^)]*)\))?[#0\- +]*"
    r"(?:\*|\d+)?(?:\.(?:\*|\d+))?[hlL]?"
    r"(?P<conv>[diouxXeEfFgGcrsa%])")
_FORMAT_KEY_RE = re.compile(r"%\(([^)]*)\)")
_BRACE_KEY_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _tokens(name):
    parts = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name or "")
    out = []
    for tok in re.split(r"[^A-Za-z]+", parts):
        tok = tok.lower()
        if not tok:
            continue
        if tok.endswith("ies") and len(tok) > 3:
            tok = tok[:-3] + "y"
        elif tok.endswith("s") and len(tok) > 3:
            tok = tok[:-1]
        out.append(tok)
    return out


def _str_literal(node):
    if isinstance(node, ast.Constant) and \
            isinstance(node.value, str):
        return node.value
    return None


def _num_literal(node):
    if isinstance(node, ast.Constant) and \
            isinstance(node.value, (int, float)) and \
            not isinstance(node.value, bool):
        return node.value
    return None


def _call_name(node):
    """Dotted name of a call's function, e.g. 'logging.info'."""
    parts = []
    cur = node.func if isinstance(node, ast.Call) else node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return None


def _short_name(node):
    name = _call_name(node)
    if name:
        return name.rsplit(".", 1)[-1]
    func = node.func if isinstance(node, ast.Call) else node
    if isinstance(func, ast.Attribute):
        return func.attr
    if isinstance(func, ast.Name):
        return func.id
    return None


def _receiver(node):
    """The object a method call is made on, or None."""
    if isinstance(node, ast.Call) and \
            isinstance(node.func, ast.Attribute):
        return node.func.value
    return None


def _expr_name(node):
    """Best-effort name for an expression: 'logger', 'self.log'."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _expr_name(node.value)
        return (base + "." + node.attr) if base else node.attr
    return None


def _keyword(node, name):
    for kw in node.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _has_star_kwargs(node):
    return any(kw.arg is None for kw in node.keywords)


def _is_true(node):
    return isinstance(node, ast.Constant) and node.value is True


def _is_false(node):
    return isinstance(node, ast.Constant) and node.value is False


def _is_none(node):
    return isinstance(node, ast.Constant) and node.value is None


def _placeholders(fmt):
    """(positional_count, mapping_keys) for a %-format string."""
    positional = 0
    keys = []
    for match in _PERCENT_RE.finditer(fmt):
        if match.group("conv") == "%":
            continue
        if match.group("key") is not None:
            keys.append(match.group("key"))
        else:
            positional += 1
    return positional, keys


class _Scanner(ast.NodeVisitor):
    def __init__(self, text, filename):
        self.text = text
        self.filename = filename
        self.findings = []
        # Import aliases: local name -> what it really is.
        self.logging_modules = {"logging"}   # import logging [as x]
        self.from_logging = {}   # getLogger -> "getLogger" etc.
        self.imports_logging = False
        # Names known to hold a logger (assigned getLogger(...)).
        self.logger_vars = set()
        # Whole-file facts gathered in the prescan.
        self.first_log_line = None
        self.basicconfig_lines = []
        self.has_null_handler = False
        self.has_config_call = False
        self.module_getlogger_name_line = None
        # Visitor context.
        self.function_depth = 0
        self.function_names = []
        self.except_depth = 0
        self.except_names = []
        self.main_guard_depth = 0
        self.handlers_guard_depth = 0

    def add(self, node, severity, code, message):
        line = getattr(node, "lineno", 1) or 1
        self.findings.append(Finding(self.filename, line,
                                     severity, code, message))

    def run(self):
        try:
            tree = ast.parse(self.text)
        except SyntaxError as exc:
            self.findings.append(Finding(
                self.filename, exc.lineno or 1, "error",
                "syntax-error",
                "file does not parse (%s), so nothing in it "
                "was scanned; fix the syntax error and run "
                "logging-traps again" % (exc.msg or exc)))
            return self.findings
        self._prescan(tree)
        self.visit(tree)
        self._whole_file_checks()
        self.findings.sort(key=lambda f: (
            f.line, SEVERITY_RANK[f.severity], f.code))
        return self.findings

    # ----------------------------------------------------------
    # Prescan: imports, logger variables, whole-file facts.
    # ----------------------------------------------------------

    def _prescan(self, tree):
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "logging" or \
                            alias.name.startswith("logging."):
                        self.imports_logging = True
                        if alias.name == "logging":
                            self.logging_modules.add(
                                alias.asname or "logging")
            elif isinstance(node, ast.ImportFrom):
                if node.module and (
                        node.module == "logging" or
                        node.module.startswith("logging.")):
                    self.imports_logging = True
                    for alias in node.names:
                        self.from_logging[alias.asname
                                          or alias.name] = \
                            alias.name
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                value = node.value
                if isinstance(value, ast.Call) and \
                        self._is_getlogger_call(value):
                    targets = node.targets if isinstance(
                        node, ast.Assign) else [node.target]
                    for target in targets:
                        name = _expr_name(target)
                        if name:
                            self.logger_vars.add(name)
                            self.logger_vars.add(
                                name.rsplit(".", 1)[-1])
        # Second pass now that aliases and logger vars are known.
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            kind = self._call_kind(node)
            if kind == "basicConfig":
                self.basicconfig_lines.append(node.lineno)
                self.has_config_call = True
            elif kind in ("dictConfig", "fileConfig"):
                self.has_config_call = True
            elif kind == "NullHandler":
                self.has_null_handler = True
            if self._log_method(node) is not None:
                if self.first_log_line is None or \
                        node.lineno < self.first_log_line:
                    self.first_log_line = node.lineno
        for stmt in tree.body:
            value = None
            if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                value = stmt.value
            elif isinstance(stmt, ast.Expr):
                value = stmt.value
            if isinstance(value, ast.Call) and \
                    self._is_getlogger_call(value) and \
                    value.args and isinstance(value.args[0],
                                              ast.Name) and \
                    value.args[0].id == "__name__":
                self.module_getlogger_name_line = value.lineno

    def _whole_file_checks(self):
        if self.module_getlogger_name_line is not None and \
                not self.has_null_handler and \
                not self.has_config_call:
            self.findings.append(Finding(
                self.filename,
                self.module_getlogger_name_line, "info",
                "missing-nullhandler",
                "module logger created with getLogger(__name__) "
                "but this file never adds a NullHandler and "
                "never configures logging: if this is library "
                "code, records propagate to the root logger and "
                "Python's last-resort handler prints WARNING and "
                "above to stderr whether the application wants "
                "that or not. Libraries should add "
                "logging.getLogger(__name__).addHandler("
                "logging.NullHandler()) and let the application "
                "decide; applications can ignore this"))

    # ----------------------------------------------------------
    # Call classification.
    # ----------------------------------------------------------

    def _call_kind(self, node):
        """Canonical logging name for a call, or None.

        Covers logging.basicConfig, an aliased module, and
        from-imports (from logging.handlers import FileHandler).
        """
        name = _call_name(node)
        if not name:
            return None
        parts = name.split(".")
        if parts[0] in self.logging_modules:
            return parts[-1]
        if len(parts) == 1 and parts[0] in self.from_logging:
            return self.from_logging[parts[0]]
        return None

    def _is_getlogger_call(self, node):
        return self._call_kind(node) == "getLogger" or \
            _short_name(node) == "getLogger"

    def _is_logger_receiver(self, recv):
        if recv is None:
            return False
        name = _expr_name(recv)
        if name is None:
            # Chained: logging.getLogger(__name__).info(...)
            return isinstance(recv, ast.Call) and \
                self._is_getlogger_call(recv)
        short = name.rsplit(".", 1)[-1]
        if name in self.logger_vars or short in self.logger_vars:
            return True
        if short in LOGGER_NAMES:
            return True
        return "logger" in _tokens(short)

    def _log_method(self, node):
        """Log method name if node is a log call, else None.

        Includes root-logger calls (logging.info) and calls on
        logger-shaped receivers (logger.info, self.log.info).
        """
        if not isinstance(node, ast.Call):
            return None
        short = _short_name(node)
        if short not in LOG_METHODS:
            return None
        recv = _receiver(node)
        if recv is None:
            return None
        recv_name = _expr_name(recv)
        if recv_name and recv_name.split(".")[0] in \
                self.logging_modules and "." not in recv_name:
            return short
        if self._is_logger_receiver(recv):
            return short
        return None

    def _is_root_call(self, node):
        recv = _receiver(node)
        name = _expr_name(recv) if recv is not None else None
        return bool(name) and "." not in name and \
            name in self.logging_modules

    # ----------------------------------------------------------
    # Context tracking.
    # ----------------------------------------------------------

    def visit_FunctionDef(self, node):
        self.function_depth += 1
        self.function_names.append(node.name)
        saved_except = self.except_depth
        saved_names = self.except_names
        # A function defined inside an except block runs later,
        # outside it; exception context does not carry in.
        self.except_depth = 0
        self.except_names = []
        self.generic_visit(node)
        self.except_depth = saved_except
        self.except_names = saved_names
        self.function_names.pop()
        self.function_depth -= 1

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ExceptHandler(self, node):
        self.except_depth += 1
        if node.name:
            self.except_names.append(node.name)
        self.generic_visit(node)
        if node.name:
            self.except_names.pop()
        self.except_depth -= 1

    def visit_If(self, node):
        main_guard = self._is_main_guard(node.test)
        handlers_guard = self._mentions_handlers(node.test)
        if main_guard:
            self.main_guard_depth += 1
        if handlers_guard:
            self.handlers_guard_depth += 1
        self.generic_visit(node)
        if handlers_guard:
            self.handlers_guard_depth -= 1
        if main_guard:
            self.main_guard_depth -= 1

    @staticmethod
    def _is_main_guard(test):
        return isinstance(test, ast.Compare) and \
            isinstance(test.left, ast.Name) and \
            test.left.id == "__name__" and \
            any(_str_literal(c) == "__main__"
                for c in test.comparators)

    @staticmethod
    def _mentions_handlers(test):
        for sub in ast.walk(test):
            if isinstance(sub, ast.Attribute) and \
                    sub.attr == "handlers":
                return True
        return False

    # ----------------------------------------------------------
    # Calls.
    # ----------------------------------------------------------

    def visit_Call(self, node):
        kind = self._call_kind(node)
        short = _short_name(node)
        method = self._log_method(node)

        if method is not None:
            self._check_log_call(node, method)
        if kind == "basicConfig":
            self._check_basicconfig(node)
        elif kind in ("dictConfig", "fileConfig"):
            self._check_config_call(node, kind)
        elif kind == "getLogger" or short == "getLogger":
            self._check_getlogger(node)
        elif kind == "disable" and self._is_root_call(node):
            self._check_disable(node)
        if kind in FILE_HANDLERS or (
                short in FILE_HANDLERS and kind is not None):
            self._check_file_handler(node, kind or short)
        if kind == "Formatter" or (
                short == "Formatter" and kind is not None):
            self._check_formatter_call(node)
        if short == "addHandler" and self.function_depth > 0:
            self._check_add_handler(node)
        if short == "setLevel":
            self._check_setlevel(node)
        if short == "print" and _receiver(node) is None:
            self._check_print(node)
        self.generic_visit(node)

    def visit_Assign(self, node):
        for target in node.targets:
            self._check_assign_target(node, target, node.value)
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        if node.value is not None:
            self._check_assign_target(node, node.target,
                                      node.value)
        self.generic_visit(node)

    def visit_Attribute(self, node):
        if node.attr == "WARN":
            base = _expr_name(node.value)
            if base and base.split(".")[0] in \
                    self.logging_modules:
                self.add(
                    node, "warning", "deprecated-warn",
                    "logging.WARN is a deprecated alias kept for "
                    "Python 2 compatibility; the level's real "
                    "name is logging.WARNING, and WARN has been "
                    "marked for removal for years. Use "
                    "logging.WARNING")
        self.generic_visit(node)

    def _check_assign_target(self, node, target, value):
        if not isinstance(target, ast.Attribute):
            return
        if target.attr == "propagate" and _is_false(value):
            self.add(
                node, "warning", "propagate-false",
                "propagate = False cuts this logger off from "
                "its parents: records no longer reach the root "
                "logger's handlers, so if this logger has no "
                "handler of its own (or the application "
                "configured handlers on the root, as basicConfig "
                "does), its logs silently go nowhere. Only set "
                "this when the logger has its own handlers and "
                "you really want to stop double-logging")
        elif target.attr == "disabled" and _is_true(value):
            self.add(
                node, "warning", "logging-disabled",
                "logger.disabled = True silences this logger "
                "and all its children completely, whatever "
                "levels and handlers are configured; it is "
                "usually leftover debugging. Remove it, or set "
                "a level instead so the decision stays visible "
                "in configuration")

    # ----------------------------------------------------------
    # Log calls: the big one.
    # ----------------------------------------------------------

    def _check_log_call(self, node, method):
        root = self._is_root_call(node)
        if root:
            self.add(
                node, "warning", "root-logger-use",
                "logging.%s() logs through the root logger: "
                "every module shares it, so you cannot raise "
                "or silence this module's logging without "
                "affecting everything, and the record carries "
                "no module name. Create logger = "
                "logging.getLogger(__name__) once per module "
                "and call logger.%s(...) instead"
                % (method, method))
        if method == "warn":
            self.add(
                node, "warning", "deprecated-warn",
                "logger.warn() is a deprecated alias from "
                "Python 2; the method is logger.warning(), "
                "and warn() has been marked for removal for "
                "years. Rename the call")

        args = list(node.args)
        if method == "log":
            # logger.log(level, msg, *args)
            if args and _str_literal(args[0]) is not None:
                self.add(
                    node, "error", "invalid-level-name",
                    "logger.log(%r, ...) passes the level as a "
                    "string, but log() expects the numeric "
                    "level constant: comparing a string level "
                    "against the logger's level raises TypeError "
                    "when the call runs. Use logger.log("
                    "logging.%s, ...) or logger.%s(...)"
                    % (args[0].value,
                       args[0].value.upper()
                       if args[0].value.upper() in LEVEL_NAMES
                       else "INFO",
                       args[0].value.lower()
                       if args[0].value.lower() in
                       ("debug", "info", "warning", "error",
                        "critical") else "info"))
            args = args[1:]

        if not args and _keyword(node, "msg") is None:
            self.add(
                node, "error", "log-call-missing-message",
                "logger.%s() with no message argument raises "
                "TypeError the moment this line runs -- and "
                "if it sits in an error path, it replaces the "
                "original failure with a logging bug. Pass a "
                "message: logger.%s('...')" % (method, method))
            return

        msg = args[0] if args else _keyword(node, "msg")
        extra_args = args[1:] if args else []

        self._check_message_shape(node, method, msg, extra_args)
        self._check_exc_info(node, method, extra_args)
        self._check_extra(node)
        self._check_sensitive(node, args)

    def _check_message_shape(self, node, method, msg,
                             extra_args):
        if isinstance(msg, ast.JoinedStr):
            self.add(
                node, "warning", "fstring-log-message",
                "f-string log message is built on every call, "
                "even when this level is disabled and the "
                "record is thrown away -- and if an interpolated "
                "value's __format__ raises, the log call itself "
                "crashes the code it was only observing. Pass "
                "lazy arguments instead: logger.%s('user %%s', "
                "name); logging only formats them if the record "
                "is actually emitted" % method)
            return
        if isinstance(msg, ast.BinOp) and \
                isinstance(msg.op, ast.Mod):
            self.add(
                node, "warning", "eager-format-log-message",
                "message formatted with %% before the log call: "
                "the string is built even when this level is "
                "disabled, and a formatting error raises here "
                "instead of being contained by logging. Pass "
                "the values as arguments -- logger.%s('user "
                "%%s', name) -- and logging formats lazily, "
                "only for records it emits" % method)
            return
        if isinstance(msg, ast.Call) and \
                _short_name(msg) in ("format", "format_map"):
            self.add(
                node, "warning", "eager-format-log-message",
                "message built with .format() before the log "
                "call: it runs even when this level is disabled "
                "and the record is discarded. Use lazy %%s "
                "arguments -- logger.%s('user %%s', name) -- "
                "which logging only formats for records it "
                "actually emits" % method)
            return
        if isinstance(msg, ast.BinOp) and \
                isinstance(msg.op, ast.Add) and \
                self._concat_has_value(msg):
            self.add(
                node, "warning", "eager-format-log-message",
                "message glued together with + before the log "
                "call: the concatenation (and any str() in it) "
                "runs even when this level is disabled. Use "
                "lazy %%s arguments -- logger.%s('user %%s', "
                "name) -- which logging only formats for "
                "records it actually emits" % method)
            return

        fmt = _str_literal(msg)
        if fmt is None or _has_star_kwargs(node):
            return
        positional, keys = _placeholders(fmt)
        if keys and positional:
            self.add(
                node, "error", "log-args-mismatch",
                "message mixes %%(name)s mapping placeholders "
                "with positional %%s placeholders: logging "
                "formats with msg %% args, which cannot satisfy "
                "both, so the handler prints a logging error "
                "instead of this message. Pick one style -- "
                "usually positional %%s with arguments")
            return
        if keys:
            if len(extra_args) == 1 and isinstance(
                    extra_args[0], ast.Dict):
                given = {_str_literal(k) for k in
                         extra_args[0].keys}
                missing = [k for k in keys if k not in given]
                if missing and None not in given:
                    self.add(
                        node, "error", "log-args-mismatch",
                        "message asks for %%(%s)s but the dict "
                        "argument has no such key: formatting "
                        "raises KeyError inside the handler and "
                        "logging prints its own error instead of "
                        "this record. Fix the placeholder or add "
                        "the key" % missing[0])
            elif extra_args:
                self.add(
                    node, "error", "log-args-mismatch",
                    "message uses %%(name)s mapping placeholders "
                    "but the arguments are positional values: "
                    "msg %% args with a tuple raises TypeError "
                    "inside the handler and the record is lost. "
                    "Pass one dict -- logger.info('%%(user)s', "
                    "{'user': name}) -- or switch to %%s")
            return
        if positional != len(extra_args):
            if self._exc_info_positional(extra_args):
                return  # reported by its own, clearer rule
            if not extra_args:
                detail = ("the message has %d placeholder(s) "
                          "but no arguments follow it, so the "
                          "literal %%s is printed and the value "
                          "you meant to log never appears"
                          % positional)
            elif positional == 0:
                detail = ("the message has no placeholders but "
                          "%d argument(s) follow it, so logging "
                          "raises 'not all arguments converted' "
                          "inside the handler and prints its own "
                          "error instead of this record"
                          % len(extra_args))
            else:
                detail = ("the message has %d placeholder(s) "
                          "but %d argument(s) follow it, so "
                          "formatting fails inside the handler "
                          "and logging prints its own error "
                          "instead of this record"
                          % (positional, len(extra_args)))
            self.add(
                node, "error", "log-args-mismatch",
                "log arguments do not match the message: %s. "
                "Count the %%s placeholders against the "
                "arguments after the message" % detail)

    @staticmethod
    def _concat_has_value(node):
        if isinstance(node, ast.BinOp) and \
                isinstance(node.op, ast.Add):
            return _Scanner._concat_has_value(node.left) or \
                _Scanner._concat_has_value(node.right)
        return _str_literal(node) is None

    def _exc_info_positional(self, extra_args):
        for arg in extra_args:
            if isinstance(arg, ast.Call) and \
                    _call_name(arg) in ("sys.exc_info",
                                        "exc_info"):
                return arg
            name = _expr_name(arg)
            if name and (name.rsplit(".", 1)[-1] == "exc_info"
                         or name in self.except_names):
                return arg
        return None

    def _check_exc_info(self, node, method, extra_args):
        bad = self._exc_info_positional(extra_args)
        if bad is not None:
            self.add(
                node, "error", "exc-info-as-positional-arg",
                "exception info passed as a positional "
                "argument: logging treats everything after the "
                "message as %s formatting values, so this "
                "either raises 'not all arguments converted' "
                "inside the handler or prints the tuple where "
                "a value was expected -- and no traceback is "
                "attached either way. Use logger.exception("
                "'...') inside the except block, or pass "
                "exc_info=True as a keyword")
        exc_kw = _keyword(node, "exc_info")
        if method == "exception":
            if self.except_depth == 0:
                self.add(
                    node, "warning", "exception-outside-except",
                    "logger.exception() outside an except block: "
                    "there is no active exception, so it logs "
                    "the message followed by 'NoneType: None' "
                    "and no traceback. Inside an except block "
                    "it attaches the real traceback; anywhere "
                    "else use logger.error(...)")
            elif exc_kw is not None and _is_false(exc_kw):
                self.add(
                    node, "warning", "exception-exc-info-false",
                    "logger.exception(..., exc_info=False) "
                    "switches off the one thing exception() "
                    "exists to do: the traceback is dropped and "
                    "only the message survives, which is rarely "
                    "enough to debug from. Remove exc_info=False, "
                    "or use logger.error(...) if you truly do "
                    "not want the traceback")
        elif exc_kw is not None and _is_true(exc_kw) and \
                self.except_depth == 0:
            self.add(
                node, "warning", "exception-outside-except",
                "exc_info=True outside an except block: there "
                "is no active exception, so the record gets "
                "'NoneType: None' instead of a traceback. Move "
                "the call into the except block, or drop "
                "exc_info=True")
        elif method in ("error", "critical") and \
                self.except_depth > 0 and \
                not (exc_kw is not None and _is_true(exc_kw)):
            self.add(
                node, "warning",
                "error-in-except-without-exc-info",
                "logger.%s() inside an except block without "
                "exc_info: the log line survives but the "
                "traceback does not, so the next person gets "
                "'it failed' with no idea where or why. Use "
                "logger.exception('...') here, or pass "
                "exc_info=True" % method)

    def _check_extra(self, node):
        extra = _keyword(node, "extra")
        if not isinstance(extra, ast.Dict):
            return
        for key_node in extra.keys:
            key = _str_literal(key_node) if key_node else None
            if key in RESERVED_EXTRA_KEYS:
                self.add(
                    node, "error", "extra-reserved-key",
                    "extra={%r: ...} overwrites a LogRecord "
                    "attribute: Logger.makeRecord raises "
                    "KeyError('Attempt to overwrite %r in "
                    "LogRecord') -- but only when this level is "
                    "enabled, so it can pass every test with "
                    "logging turned down and crash in "
                    "production. Rename the extra key"
                    % (key, key))

    def _check_sensitive(self, node, args):
        seen = set()
        extra = _keyword(node, "extra")
        if extra is not None:
            args = list(args) + [extra]
        for arg in args:
            for name in self._sensitive_names(arg):
                if name in seen:
                    continue
                seen.add(name)
                self.add(
                    node, "error", "sensitive-data-in-log",
                    "%r is passed to a log call: logs get "
                    "shipped, aggregated, retained and read by "
                    "far more people and systems than the "
                    "database, so a secret that reaches a log "
                    "line should be treated as published and "
                    "rotated. Log an identifier instead, or a "
                    "masked form (last 4 characters), never the "
                    "value itself" % name)

    def _sensitive_names(self, node):
        """Secret-shaped names inside an argument expression."""
        found = []
        if isinstance(node, ast.Call) and \
                _short_name(node) in ("len", "bool", "hash",
                                      "type"):
            return found
        if isinstance(node, (ast.Name, ast.Attribute)):
            name = _expr_name(node)
            if name:
                short = name.rsplit(".", 1)[-1]
                toks = _tokens(short)
                if any(t in SECRET_TOKENS for t in toks) and \
                        not any(t in SECRET_SAFE_TOKENS
                                for t in toks):
                    found.append(name)
            if isinstance(node, ast.Attribute):
                found.extend(self._sensitive_names(node.value))
            return found
        if isinstance(node, ast.Dict):
            for key_node, value in zip(node.keys, node.values):
                key = _str_literal(key_node) if key_node \
                    else None
                if key and any(t in SECRET_TOKENS
                               for t in _tokens(key)):
                    found.append(key)
                else:
                    found.extend(self._sensitive_names(value))
            return found
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                found.extend(self._sensitive_names(child))
            elif isinstance(child, ast.keyword):
                found.extend(self._sensitive_names(child.value))
        return found

    # ----------------------------------------------------------
    # Configuration calls.
    # ----------------------------------------------------------

    def _check_basicconfig(self, node):
        force = _keyword(node, "force")
        forced = force is not None and _is_true(force)
        earlier = [ln for ln in self.basicconfig_lines
                   if ln < node.lineno]
        if earlier and not forced:
            self.add(
                node, "warning", "basicconfig-repeated",
                "basicConfig() called again (first call on "
                "line %d): basicConfig only does something if "
                "the root logger has no handlers yet, so this "
                "call is silently ignored and the format, "
                "level and handlers from the first call stay "
                "in force. Configure once, at program start, "
                "or pass force=True (Python 3.8+) to replace "
                "the existing handlers" % earlier[0])
        elif not forced and self.first_log_line is not None \
                and self.first_log_line < node.lineno:
            self.add(
                node, "warning", "basicconfig-after-first-log",
                "basicConfig() called after the first log "
                "record (line %d): that first logging call "
                "already installed a default handler on the "
                "root logger, and basicConfig does nothing "
                "when handlers exist -- so this format and "
                "level never apply and nobody is told. Move "
                "basicConfig to the very start of the program, "
                "before anything logs, or pass force=True"
                % self.first_log_line)
        level = _keyword(node, "level")
        if level is not None:
            self._check_level_value(node, level, "basicConfig")
        fmt = _keyword(node, "format")
        if fmt is not None:
            style = _str_literal(_keyword(node, "style")) \
                if _keyword(node, "style") is not None else "%"
            self._check_format_string(node, fmt, style or "%")

    def _check_config_call(self, node, kind):
        if kind == "fileConfig":
            kw = _keyword(node, "disable_existing_loggers")
            if kw is None or _is_true(kw):
                self.add(
                    node, "warning",
                    "disable-existing-loggers",
                    "fileConfig() without "
                    "disable_existing_loggers=False: the "
                    "parameter defaults to True, so every "
                    "logger created before this call that the "
                    "config file does not name is disabled and "
                    "its records vanish with no error. Pass "
                    "disable_existing_loggers=False unless "
                    "silencing those loggers is deliberate")
            return
        # dictConfig
        config = node.args[0] if node.args else \
            _keyword(node, "config")
        if not isinstance(config, ast.Dict):
            return
        entries = {}
        for key_node, value in zip(config.keys, config.values):
            key = _str_literal(key_node) if key_node else None
            if key is not None:
                entries[key] = value
        disable = entries.get("disable_existing_loggers")
        if disable is None:
            self.add(
                node, "warning", "disable-existing-loggers",
                "dictConfig() with no "
                "'disable_existing_loggers' key: it defaults "
                "to True, so every logger created before this "
                "call that the dict does not name is disabled "
                "and its records vanish with no error -- "
                "usually the library loggers you most wanted. "
                "Add 'disable_existing_loggers': False")
        elif _is_true(disable):
            self.add(
                node, "warning", "disable-existing-loggers",
                "'disable_existing_loggers': True disables "
                "every logger created before this dictConfig "
                "call that the dict does not name; their "
                "records vanish with no error. That is "
                "occasionally deliberate, but far more often "
                "it is copied from an example -- use False "
                "unless you can name the loggers you are "
                "silencing")
        self._check_config_dict(node, config)

    def _check_config_dict(self, node, config):
        """Levels, formats and propagate flags inside a dict."""
        for sub in ast.walk(config):
            if not isinstance(sub, ast.Dict):
                continue
            for key_node, value in zip(sub.keys, sub.values):
                key = _str_literal(key_node) if key_node \
                    else None
                if key == "level":
                    self._check_level_value(node, value,
                                            "dictConfig")
                elif key == "format":
                    self._check_format_string(node, value, "%")
                elif key == "propagate" and _is_false(value):
                    self.add(
                        node, "warning", "propagate-false",
                        "'propagate': False in this dictConfig "
                        "cuts the logger off from its parents: "
                        "records no longer reach the root "
                        "logger's handlers, so unless this "
                        "logger has handlers of its own in the "
                        "dict, its logs silently go nowhere")

    def _check_getlogger(self, node):
        if not node.args or _is_none(node.args[0]):
            self.add(
                node, "warning", "root-logger-use",
                "getLogger() with no name returns the root "
                "logger: every module shares it, so you cannot "
                "raise or silence this module's logging "
                "without affecting everything. Pass __name__: "
                "logging.getLogger(__name__)")
            return
        arg = node.args[0]
        if isinstance(arg, ast.Name) and arg.id == "__file__":
            self.add(
                node, "warning", "getlogger-file",
                "getLogger(__file__) names the logger after a "
                "filesystem path ('/srv/app/worker.py') instead "
                "of the module: level configuration for "
                "'app.worker' never matches it, the hierarchy "
                "is meaningless, and the name changes with the "
                "deployment directory. Use "
                "getLogger(__name__)")
            return
        name = _str_literal(arg)
        if name is not None:
            self.add(
                node, "info", "hardcoded-logger-name",
                "getLogger(%r) hardcodes the logger name: "
                "rename or move the module and the name (and "
                "any level configuration keyed to it) silently "
                "stops matching where the records come from. "
                "getLogger(__name__) tracks the module for "
                "free; a fixed name is fine only when it is a "
                "deliberate, stable channel name" % name)

    def _check_disable(self, node):
        if not node.args:
            level, label = 50, "CRITICAL (the default)"
        else:
            arg = node.args[0]
            num = _num_literal(arg)
            attr = arg.attr if isinstance(arg, ast.Attribute) \
                else None
            if num is not None:
                level, label = num, str(num)
            elif attr in LEVEL_VALUES:
                level, label = LEVEL_VALUES[attr], attr
            else:
                return
        if level >= 30:
            self.add(
                node, "warning", "logging-disabled",
                "logging.disable(%s) suppresses every record "
                "at that level and below, in every logger, "
                "process-wide -- including the error lines "
                "you will want during the next outage. It is "
                "usually leftover debugging or a test helper "
                "that escaped; remove it, or scope the change "
                "to one logger's level" % label)

    def _check_file_handler(self, node, kind):
        encoding = _keyword(node, "encoding")
        # Positional encoding: FileHandler(filename, mode,
        # encoding, delay, errors); the rotating handlers take
        # (filename, mode, maxBytes, backupCount, encoding...).
        positional = 5 if kind in ROTATING_HANDLERS else 3
        has_positional = len(node.args) >= positional and \
            not _is_none(node.args[positional - 1])
        if (encoding is None or _is_none(encoding)) and \
                not has_positional and \
                not _has_star_kwargs(node):
            self.add(
                node, "warning", "filehandler-no-encoding",
                "%s without encoding=: the file is opened "
                "with the locale encoding, which on many "
                "servers is ASCII or cp1252, so the first log "
                "record containing a non-ASCII name or "
                "exception message raises UnicodeEncodeError "
                "inside the handler and that record is lost. "
                "Pass encoding='utf-8'" % kind)
        if kind == "RotatingFileHandler":
            max_bytes = _keyword(node, "maxBytes")
            if max_bytes is None and len(node.args) >= 3:
                max_bytes = node.args[2]
            backup = _keyword(node, "backupCount")
            if backup is None and len(node.args) >= 4:
                backup = node.args[3]
            if max_bytes is not None and \
                    _num_literal(max_bytes) == 0:
                self.add(
                    node, "warning", "rotating-handler-zero",
                    "RotatingFileHandler with maxBytes=0 never "
                    "rotates: rollover only happens when the "
                    "file would exceed maxBytes and maxBytes "
                    "is non-zero, so this file grows until the "
                    "disk fills. Set a real size, e.g. "
                    "maxBytes=10 * 1024 * 1024")
            if backup is not None and \
                    _num_literal(backup) == 0:
                self.add(
                    node, "warning", "rotating-handler-zero",
                    "RotatingFileHandler with backupCount=0 "
                    "keeps no backups: at rollover the current "
                    "file is truncated instead of renamed, so "
                    "the history you were rotating to preserve "
                    "is deleted at exactly the moment it "
                    "matters. Set backupCount to how many old "
                    "files to keep, e.g. 5")
        if kind == "TimedRotatingFileHandler":
            when = _keyword(node, "when")
            if when is None and len(node.args) >= 2:
                when = node.args[1]
            value = _str_literal(when) if when is not None \
                else None
            if value is not None and \
                    value.upper() not in VALID_WHEN:
                self.add(
                    node, "error", "invalid-rotation-when",
                    "TimedRotatingFileHandler(when=%r) is not "
                    "a valid interval: when must be 'S', 'M', "
                    "'H', 'D', 'midnight' or 'W0'..'W6', and "
                    "anything else raises ValueError when the "
                    "handler is constructed -- often at "
                    "startup, taking the program with it"
                    % value)

    def _check_formatter_call(self, node):
        fmt = _keyword(node, "fmt")
        if fmt is None and node.args:
            fmt = node.args[0]
        style_node = _keyword(node, "style")
        style = _str_literal(style_node) if style_node \
            is not None else "%"
        if fmt is not None:
            self._check_format_string(node, fmt, style or "%")

    def _check_format_string(self, node, fmt_node, style):
        fmt = _str_literal(fmt_node)
        if fmt is None:
            return
        if style == "{":
            keys = _BRACE_KEY_RE.findall(fmt)
        elif style == "$":
            keys = re.findall(r"\$([A-Za-z_][A-Za-z0-9_]*)",
                              fmt)
        else:
            keys = _FORMAT_KEY_RE.findall(fmt)
            # %(name) with no conversion letter after it.
            for match in re.finditer(r"%\(([^)]*)\)", fmt):
                rest = fmt[match.end():]
                conv = re.match(
                    r"[#0\- +]*(?:\*|\d+)?(?:\.\d+)?"
                    r"([diouxXeEfFgGcrsa])", rest)
                if conv is None:
                    self.add(
                        node, "error", "formatter-unknown-key",
                        "format string has %%(%s) with no "
                        "conversion letter after it (it needs "
                        "%%(%s)s): formatting raises inside the "
                        "handler, logging swallows handler "
                        "errors, and every record through this "
                        "handler vanishes"
                        % (match.group(1), match.group(1)))
                    return
        unknown = [k for k in keys if k not in RECORD_KEYS]
        if unknown:
            self.add(
                node, "error", "formatter-unknown-key",
                "format string asks for %r, which is not a "
                "LogRecord attribute: formatting raises "
                "KeyError inside the handler, logging "
                "swallows handler errors (printing at most a "
                "'--- Logging error ---' trace to stderr), "
                "and every record through this handler is "
                "lost. Known keys include %%(asctime)s, "
                "%%(name)s, %%(levelname)s and %%(message)s; "
                "custom keys only work if every call passes "
                "them via extra=" % unknown[0])

    def _check_add_handler(self, node):
        recv = _receiver(node)
        if not self._is_logger_receiver(recv):
            return
        fname = self.function_names[-1] if self.function_names \
            else ""
        lowered = fname.lower()
        if "setup" in lowered or "config" in lowered:
            return
        if self.handlers_guard_depth > 0:
            return
        self.add(
            node, "warning", "handler-added-in-function",
            "addHandler() inside %s(): every call adds "
            "another handler to the same logger, so after N "
            "calls every record is written N times -- the "
            "classic 'why is each line printed nine times' "
            "bug, usually appearing only in long-running "
            "processes and tests that call the function "
            "repeatedly. Add handlers once at startup, or "
            "guard with 'if not logger.handlers:'" % fname)

    def _check_setlevel(self, node):
        if node.args:
            self._check_level_value(node, node.args[0],
                                    "setLevel")

    def _check_level_value(self, node, value, where):
        name = _str_literal(value)
        if name is not None and name not in LEVEL_NAMES:
            hint = ""
            if name.upper() in LEVEL_NAMES:
                hint = (" Level names are case-sensitive; "
                        "did you mean %r?" % name.upper())
            self.add(
                node, "error", "invalid-level-name",
                "%s(%r) is not a logging level: valid names "
                "are DEBUG, INFO, WARNING, ERROR, CRITICAL "
                "and NOTSET, and anything else raises "
                "ValueError('Unknown level') when this line "
                "runs.%s" % (where, name, hint))

    def _check_print(self, node):
        if not self.imports_logging:
            return
        if self.main_guard_depth > 0:
            return
        self.add(
            node, "info", "print-instead-of-logging",
            "print() in a module that uses logging: printed "
            "output has no level, no timestamp and no module "
            "name, cannot be silenced or redirected by "
            "configuration, and in a daemon or container it "
            "often goes somewhere nobody reads. Use "
            "logger.info(...) (or logger.debug for "
            "diagnostics); keep print for actual program "
            "output to the user")


def scan_text(text, filename="<stdin>"):
    """Scan Python source *text* and return a list of Finding.

    A file that does not parse yields one ``syntax-error`` finding
    rather than an exception or a silent skip.
    """
    return _Scanner(text, filename).run()


def scan_file(path):
    """Read and scan one file. Raises OSError if unreadable."""
    with open(path, "rb") as fh:
        raw = fh.read()
    return scan_text(raw.decode("utf-8", errors="replace"),
                     filename=path)


def _collect_paths(paths):
    """Expand directories to their *.py files, recursively."""
    files = []
    errors = []
    for path in paths:
        if path == "-":
            files.append(path)
        elif os.path.isdir(path):
            found = []
            for root, dirs, names in os.walk(path):
                dirs[:] = sorted(d for d in dirs
                                 if d not in SKIP_DIRS)
                for name in sorted(names):
                    if name.endswith(".py"):
                        found.append(os.path.join(root, name))
            if not found:
                errors.append("logging-traps: no *.py files "
                              "under %s" % path)
            files.extend(found)
        elif os.path.isfile(path):
            files.append(path)
        else:
            errors.append(
                "logging-traps: %s: no such file or directory"
                % path)
    return files, errors


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="logging-traps",
        description="Scan Python for logging mistakes that "
                    "lose logs, crash at runtime, or leak "
                    "secrets: basicConfig called too late or "
                    "twice, f-string log messages, argument "
                    "counts that do not match the message, "
                    "exceptions logged without tracebacks, "
                    "getLogger(__file__), handlers stacked in "
                    "functions, dictConfig silencing existing "
                    "loggers, format-string typos, secrets in "
                    "log calls. Exit code: 0 clean (info "
                    "findings don't count), 1 findings, 2 usage "
                    "problems or unreadable files.")
    parser.add_argument("paths", nargs="*", metavar="PATH",
                        help="Python files to scan; a directory "
                             "is scanned recursively for *.py, "
                             "and - reads standard input")
    parser.add_argument("--format", choices=("text", "json"),
                        default="text", help="output format")
    parser.add_argument("--version", action="version",
                        version="logging-traps " + __version__)
    args = parser.parse_args(argv)
    if not args.paths:
        parser.error("give at least one Python file, directory, "
                     "or - for stdin")

    files, errors = _collect_paths(args.paths)
    for message in errors:
        print(message, file=sys.stderr)
    unreadable = bool(errors)

    all_findings = []
    scanned = 0
    for path in files:
        try:
            if path == "-":
                found = scan_text(sys.stdin.read(),
                                  filename="<stdin>")
            else:
                found = scan_file(path)
        except OSError as exc:
            print("logging-traps: %s: %s"
                  % (path, exc.strerror or exc), file=sys.stderr)
            unreadable = True
            continue
        scanned += 1
        all_findings.extend(found)

    counts = {"error": 0, "warning": 0, "info": 0}
    for finding in all_findings:
        counts[finding.severity] += 1

    if args.format == "json":
        print(json.dumps({
            "files": scanned,
            "findings": [f.as_dict() for f in all_findings],
            "summary": counts,
        }, indent=2, ensure_ascii=True))
    else:
        for finding in all_findings:
            print(finding)
        print("logging-traps: %d file(s), %d error(s), %d "
              "warning(s), %d info"
              % (scanned, counts["error"], counts["warning"],
                 counts["info"]))

    if unreadable:
        return 2
    if counts["error"] or counts["warning"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
