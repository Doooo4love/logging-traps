import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from logging_traps import main, scan_file, scan_text  # noqa: E402


def codes(source):
    return [f.code for f in scan_text(source)]


def run_cli(argv, stdin_text=None):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        if stdin_text is None:
            rc = main(argv)
        else:
            with mock.patch.object(sys, "stdin",
                                   io.StringIO(stdin_text)):
                rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


class SyntaxErrorRule(unittest.TestCase):
    def test_unparseable(self):
        self.assertIn("syntax-error", codes("def broken(:\n"))

    def test_parseable_clean(self):
        self.assertEqual([], codes("x = 1\n"))

    def test_syntax_error_is_error(self):
        findings = scan_text("def broken(:\n")
        self.assertEqual("error", findings[0].severity)


class BasicConfig(unittest.TestCase):
    def test_after_first_log(self):
        src = ("import logging\n"
               "logging.info('boot')\n"
               "logging.basicConfig(level=logging.INFO)\n")
        self.assertIn("basicconfig-after-first-log", codes(src))

    def test_after_logger_log(self):
        src = ("import logging\n"
               "logger = logging.getLogger(__name__)\n"
               "logger.info('boot')\n"
               "logging.basicConfig()\n")
        self.assertIn("basicconfig-after-first-log", codes(src))

    def test_before_any_log_ok(self):
        src = ("import logging\n"
               "logging.basicConfig(level=logging.INFO)\n"
               "logger = logging.getLogger(__name__)\n"
               "logger.info('boot')\n")
        self.assertNotIn("basicconfig-after-first-log",
                         codes(src))

    def test_force_after_log_ok(self):
        src = ("import logging\n"
               "logging.info('boot')\n"
               "logging.basicConfig(force=True)\n")
        self.assertNotIn("basicconfig-after-first-log",
                         codes(src))

    def test_repeated(self):
        src = ("import logging\n"
               "logging.basicConfig()\n"
               "logging.basicConfig(level=logging.DEBUG)\n")
        self.assertIn("basicconfig-repeated", codes(src))

    def test_repeated_with_force_ok(self):
        src = ("import logging\n"
               "logging.basicConfig()\n"
               "logging.basicConfig(force=True)\n")
        self.assertNotIn("basicconfig-repeated", codes(src))

    def test_single_ok(self):
        src = "import logging\nlogging.basicConfig()\n"
        self.assertNotIn("basicconfig-repeated", codes(src))

    def test_aliased_module(self):
        src = ("import logging as log\n"
               "log.info('boot')\n"
               "log.basicConfig()\n")
        self.assertIn("basicconfig-after-first-log", codes(src))

    def test_from_import(self):
        src = ("from logging import basicConfig, info\n"
               "basicConfig()\n"
               "basicConfig()\n")
        self.assertIn("basicconfig-repeated", codes(src))


class PrintInsteadOfLogging(unittest.TestCase):
    def test_print_with_logging_imported(self):
        src = "import logging\nprint('hello')\n"
        self.assertIn("print-instead-of-logging", codes(src))

    def test_print_without_logging_ok(self):
        self.assertNotIn("print-instead-of-logging",
                         codes("print('hello')\n"))

    def test_print_in_main_guard_ok(self):
        src = ("import logging\n"
               "if __name__ == '__main__':\n"
               "    print('hello')\n")
        self.assertNotIn("print-instead-of-logging", codes(src))

    def test_print_in_function(self):
        src = ("import logging\n"
               "def f():\n"
               "    print('debug')\n")
        self.assertIn("print-instead-of-logging", codes(src))

    def test_method_print_ok(self):
        src = "import logging\nprinter.print('x')\n"
        self.assertNotIn("print-instead-of-logging", codes(src))

    def test_print_is_info(self):
        findings = scan_text("import logging\nprint('x')\n")
        sev = [f.severity for f in findings
               if f.code == "print-instead-of-logging"]
        self.assertEqual(["info"], sev)


class FstringMessage(unittest.TestCase):
    def test_fstring(self):
        self.assertIn("fstring-log-message",
                      codes("logger.info(f'user {name}')"))

    def test_fstring_debug(self):
        self.assertIn("fstring-log-message",
                      codes("logger.debug(f'x={x!r}')"))

    def test_lazy_args_ok(self):
        self.assertNotIn("fstring-log-message",
                         codes("logger.info('user %s', name)"))

    def test_plain_string_ok(self):
        self.assertNotIn("fstring-log-message",
                         codes("logger.info('started')"))

    def test_non_logger_fstring_ok(self):
        self.assertNotIn("fstring-log-message",
                         codes("cache.info(f'user {name}')"))

    def test_self_logger(self):
        self.assertIn("fstring-log-message",
                      codes("self.logger.info(f'x {y}')"))

    def test_assigned_logger_name(self):
        src = ("import logging\n"
               "audit = logging.getLogger(__name__)\n"
               "audit.info(f'x {y}')\n")
        self.assertIn("fstring-log-message", codes(src))


class EagerFormat(unittest.TestCase):
    def test_percent_format(self):
        self.assertIn("eager-format-log-message",
                      codes("logger.info('user %s' % name)"))

    def test_percent_tuple(self):
        self.assertIn(
            "eager-format-log-message",
            codes("logger.info('%s %s' % (a, b))"))

    def test_str_format(self):
        self.assertIn(
            "eager-format-log-message",
            codes("logger.info('user {}'.format(name))"))

    def test_format_map(self):
        self.assertIn(
            "eager-format-log-message",
            codes("logger.info('user {u}'.format_map(d))"))

    def test_concat_variable(self):
        self.assertIn("eager-format-log-message",
                      codes("logger.info('user ' + name)"))

    def test_concat_str_call(self):
        self.assertIn("eager-format-log-message",
                      codes("logger.info('user ' + str(uid))"))

    def test_literal_concat_ok(self):
        self.assertNotIn(
            "eager-format-log-message",
            codes("logger.info('a very long ' 'message')"))

    def test_lazy_args_ok(self):
        self.assertNotIn("eager-format-log-message",
                         codes("logger.info('user %s', name)"))


class ArgsMismatch(unittest.TestCase):
    def test_too_many_args(self):
        self.assertIn("log-args-mismatch",
                      codes("logger.info('user %s', a, b)"))

    def test_too_few_args(self):
        self.assertIn("log-args-mismatch",
                      codes("logger.info('%s %s', a)"))

    def test_no_placeholder_with_arg(self):
        self.assertIn("log-args-mismatch",
                      codes("logger.info('retrying', job_id)"))

    def test_placeholder_no_args(self):
        self.assertIn("log-args-mismatch",
                      codes("logger.info('synced %s orders')"))

    def test_exact_match_ok(self):
        self.assertNotIn("log-args-mismatch",
                         codes("logger.info('%s %s', a, b)"))

    def test_escaped_percent_ok(self):
        self.assertNotIn(
            "log-args-mismatch",
            codes("logger.info('100%% done for %s', job)"))

    def test_percent_literal_only_ok(self):
        self.assertNotIn("log-args-mismatch",
                         codes("logger.info('100%% done')"))

    def test_width_and_precision_ok(self):
        self.assertNotIn(
            "log-args-mismatch",
            codes("logger.info('%05d %.2f', n, x)"))

    def test_mapping_with_dict_ok(self):
        self.assertNotIn(
            "log-args-mismatch",
            codes("logger.info('%(user)s', {'user': name})"))

    def test_mapping_missing_key(self):
        self.assertIn(
            "log-args-mismatch",
            codes("logger.info('%(user)s', {'name': name})"))

    def test_mapping_with_positional(self):
        self.assertIn("log-args-mismatch",
                      codes("logger.info('%(user)s', name)"))

    def test_mixed_mapping_positional(self):
        self.assertIn(
            "log-args-mismatch",
            codes("logger.info('%(user)s %s', {'user': n})"))

    def test_variable_message_ok(self):
        self.assertNotIn("log-args-mismatch",
                         codes("logger.info(msg, a, b)"))

    def test_kwargs_ok(self):
        self.assertNotIn(
            "log-args-mismatch",
            codes("logger.info('%s', **opts)"))

    def test_exc_info_kwarg_not_an_arg(self):
        src = ("try:\n    pass\nexcept Exception:\n"
               "    logger.error('failed %s', job, "
               "exc_info=True)\n")
        self.assertNotIn("log-args-mismatch", codes(src))


class ExceptionLogging(unittest.TestCase):
    def test_exception_outside_except(self):
        self.assertIn("exception-outside-except",
                      codes("logger.exception('boom')"))

    def test_exception_inside_except_ok(self):
        src = ("try:\n    pass\nexcept Exception:\n"
               "    logger.exception('boom')\n")
        self.assertNotIn("exception-outside-except", codes(src))

    def test_exc_info_true_outside_except(self):
        self.assertIn(
            "exception-outside-except",
            codes("logger.error('boom', exc_info=True)"))

    def test_exc_info_true_inside_ok(self):
        src = ("try:\n    pass\nexcept Exception:\n"
               "    logger.error('boom', exc_info=True)\n")
        self.assertNotIn("exception-outside-except", codes(src))

    def test_exception_in_nested_function_in_except(self):
        # The inner function runs later, outside the except.
        src = ("try:\n    pass\nexcept Exception:\n"
               "    def report():\n"
               "        logger.exception('boom')\n")
        self.assertIn("exception-outside-except", codes(src))

    def test_error_in_except_without_exc_info(self):
        src = ("try:\n    pass\nexcept Exception:\n"
               "    logger.error('boom')\n")
        self.assertIn("error-in-except-without-exc-info",
                      codes(src))

    def test_critical_in_except_without_exc_info(self):
        src = ("try:\n    pass\nexcept Exception:\n"
               "    logger.critical('boom')\n")
        self.assertIn("error-in-except-without-exc-info",
                      codes(src))

    def test_error_outside_except_ok(self):
        self.assertNotIn("error-in-except-without-exc-info",
                         codes("logger.error('boom')"))

    def test_warning_in_except_ok(self):
        src = ("try:\n    pass\nexcept Exception:\n"
               "    logger.warning('retrying')\n")
        self.assertNotIn("error-in-except-without-exc-info",
                         codes(src))

    def test_exception_exc_info_false(self):
        src = ("try:\n    pass\nexcept Exception:\n"
               "    logger.exception('boom', exc_info=False)\n")
        self.assertIn("exception-exc-info-false", codes(src))

    def test_exception_plain_ok(self):
        src = ("try:\n    pass\nexcept Exception:\n"
               "    logger.exception('boom')\n")
        self.assertNotIn("exception-exc-info-false", codes(src))

    def test_exc_info_positional_name(self):
        self.assertIn(
            "exc-info-as-positional-arg",
            codes("logger.error('boom', exc_info)"))

    def test_exc_info_positional_sys(self):
        self.assertIn(
            "exc-info-as-positional-arg",
            codes("logger.error('boom', sys.exc_info())"))

    def test_except_variable_positional(self):
        src = ("try:\n    pass\nexcept Exception as exc:\n"
               "    logger.error('boom %s', exc)\n")
        self.assertIn("exc-info-as-positional-arg", codes(src))

    def test_ordinary_arg_ok(self):
        self.assertNotIn("exc-info-as-positional-arg",
                         codes("logger.error('boom %s', job)"))


class GetLogger(unittest.TestCase):
    def test_getlogger_file(self):
        src = "import logging\nlogging.getLogger(__file__)\n"
        self.assertIn("getlogger-file", codes(src))

    def test_getlogger_name_ok(self):
        src = ("import logging\n"
               "logger = logging.getLogger(__name__)\n"
               "logger.addHandler(logging.NullHandler())\n")
        self.assertNotIn("getlogger-file", codes(src))
        self.assertNotIn("hardcoded-logger-name", codes(src))

    def test_getlogger_no_name(self):
        src = "import logging\nlogging.getLogger()\n"
        self.assertIn("root-logger-use", codes(src))

    def test_getlogger_none(self):
        src = "import logging\nlogging.getLogger(None)\n"
        self.assertIn("root-logger-use", codes(src))

    def test_hardcoded_name(self):
        src = "import logging\nlogging.getLogger('orders')\n"
        self.assertIn("hardcoded-logger-name", codes(src))

    def test_name_plus_suffix_ok(self):
        src = ("import logging\n"
               "logging.getLogger(__name__ + '.worker')\n")
        self.assertNotIn("hardcoded-logger-name", codes(src))

    def test_root_info_call(self):
        src = "import logging\nlogging.info('boot')\n"
        self.assertIn("root-logger-use", codes(src))

    def test_root_error_call(self):
        src = "import logging\nlogging.error('boom')\n"
        self.assertIn("root-logger-use", codes(src))

    def test_module_logger_call_ok(self):
        src = ("import logging\n"
               "logger = logging.getLogger(__name__)\n"
               "logger.addHandler(logging.NullHandler())\n"
               "logger.info('boot')\n")
        self.assertNotIn("root-logger-use", codes(src))

    def test_chained_getlogger_call_ok(self):
        src = ("import logging\n"
               "logging.getLogger(__name__).info('boot')\n")
        self.assertNotIn("root-logger-use", codes(src))


class HandlerAddedInFunction(unittest.TestCase):
    def test_add_in_function(self):
        src = ("def attach():\n"
               "    logger.addHandler(handler)\n")
        self.assertIn("handler-added-in-function", codes(src))

    def test_add_at_module_level_ok(self):
        src = "logger.addHandler(handler)\n"
        self.assertNotIn("handler-added-in-function", codes(src))

    def test_add_in_setup_ok(self):
        src = ("def setup_logging():\n"
               "    logger.addHandler(handler)\n")
        self.assertNotIn("handler-added-in-function", codes(src))

    def test_add_in_configure_ok(self):
        src = ("def configure_logging():\n"
               "    logger.addHandler(handler)\n")
        self.assertNotIn("handler-added-in-function", codes(src))

    def test_guarded_add_ok(self):
        src = ("def attach():\n"
               "    if not logger.handlers:\n"
               "        logger.addHandler(handler)\n")
        self.assertNotIn("handler-added-in-function", codes(src))

    def test_non_logger_receiver_ok(self):
        src = ("def attach():\n"
               "    registry.addHandler(handler)\n")
        self.assertNotIn("handler-added-in-function", codes(src))


class FileHandlers(unittest.TestCase):
    def test_filehandler_no_encoding(self):
        src = ("import logging\n"
               "logging.FileHandler('app.log')\n")
        self.assertIn("filehandler-no-encoding", codes(src))

    def test_filehandler_with_encoding_ok(self):
        src = ("import logging\n"
               "logging.FileHandler('app.log', "
               "encoding='utf-8')\n")
        self.assertNotIn("filehandler-no-encoding", codes(src))

    def test_filehandler_encoding_none(self):
        src = ("import logging\n"
               "logging.FileHandler('app.log', encoding=None)\n")
        self.assertIn("filehandler-no-encoding", codes(src))

    def test_filehandler_positional_encoding_ok(self):
        src = ("import logging\n"
               "logging.FileHandler('app.log', 'a', 'utf-8')\n")
        self.assertNotIn("filehandler-no-encoding", codes(src))

    def test_from_import_rotating(self):
        src = ("from logging.handlers import "
               "RotatingFileHandler\n"
               "RotatingFileHandler('app.log', maxBytes=1000, "
               "backupCount=3, encoding='utf-8')\n")
        self.assertNotIn("filehandler-no-encoding", codes(src))
        self.assertNotIn("rotating-handler-zero", codes(src))

    def test_maxbytes_zero(self):
        src = ("from logging.handlers import "
               "RotatingFileHandler\n"
               "RotatingFileHandler('app.log', maxBytes=0, "
               "backupCount=3, encoding='utf-8')\n")
        self.assertIn("rotating-handler-zero", codes(src))

    def test_backupcount_zero(self):
        src = ("from logging.handlers import "
               "RotatingFileHandler\n"
               "RotatingFileHandler('app.log', maxBytes=1000, "
               "backupCount=0, encoding='utf-8')\n")
        self.assertIn("rotating-handler-zero", codes(src))

    def test_positional_zeros(self):
        src = ("from logging.handlers import "
               "RotatingFileHandler\n"
               "RotatingFileHandler('app.log', 'a', 0, 0, "
               "'utf-8')\n")
        self.assertEqual(2, codes(src).count(
            "rotating-handler-zero"))

    def test_kwargs_encoding_ok(self):
        src = ("import logging\n"
               "logging.FileHandler('app.log', **opts)\n")
        self.assertNotIn("filehandler-no-encoding", codes(src))

    def test_invalid_when(self):
        src = ("from logging.handlers import "
               "TimedRotatingFileHandler\n"
               "TimedRotatingFileHandler('app.log', "
               "when='daily', encoding='utf-8')\n")
        self.assertIn("invalid-rotation-when", codes(src))

    def test_valid_when_ok(self):
        for when in ("S", "M", "H", "D", "midnight", "W0",
                     "W6", "d"):
            src = ("from logging.handlers import "
                   "TimedRotatingFileHandler\n"
                   "TimedRotatingFileHandler('app.log', "
                   "when=%r, encoding='utf-8')\n" % when)
            self.assertNotIn("invalid-rotation-when",
                             codes(src), when)

    def test_when_positional_invalid(self):
        src = ("from logging.handlers import "
               "TimedRotatingFileHandler\n"
               "TimedRotatingFileHandler('app.log', 'weekly', "
               "1, 5, 'utf-8')\n")
        self.assertIn("invalid-rotation-when", codes(src))


class Levels(unittest.TestCase):
    def test_setlevel_typo(self):
        self.assertIn("invalid-level-name",
                      codes("logger.setLevel('DEBG')"))

    def test_setlevel_lowercase(self):
        self.assertIn("invalid-level-name",
                      codes("logger.setLevel('debug')"))

    def test_setlevel_valid_name_ok(self):
        self.assertNotIn("invalid-level-name",
                         codes("logger.setLevel('DEBUG')"))

    def test_setlevel_constant_ok(self):
        src = "import logging\nlogger.setLevel(logging.DEBUG)\n"
        self.assertNotIn("invalid-level-name", codes(src))

    def test_setlevel_numeric_ok(self):
        self.assertNotIn("invalid-level-name",
                         codes("logger.setLevel(10)"))

    def test_basicconfig_level_typo(self):
        src = "import logging\nlogging.basicConfig(level='INF0')\n"
        self.assertIn("invalid-level-name", codes(src))

    def test_dictconfig_level_typo(self):
        src = ("import logging.config\n"
               "logging.config.dictConfig({'version': 1, "
               "'disable_existing_loggers': False, "
               "'root': {'level': 'DEBG'}})\n")
        self.assertIn("invalid-level-name", codes(src))

    def test_log_string_level(self):
        self.assertIn("invalid-level-name",
                      codes("logger.log('INFO', 'ready')"))

    def test_log_constant_level_ok(self):
        src = ("import logging\n"
               "logger.log(logging.INFO, 'ready %s', job)\n")
        self.assertNotIn("invalid-level-name", codes(src))
        self.assertNotIn("log-args-mismatch", codes(src))

    def test_warn_method(self):
        self.assertIn("deprecated-warn",
                      codes("logger.warn('old')"))

    def test_warn_constant(self):
        src = "import logging\nlogger.setLevel(logging.WARN)\n"
        self.assertIn("deprecated-warn", codes(src))

    def test_warning_method_ok(self):
        self.assertNotIn("deprecated-warn",
                         codes("logger.warning('new')"))


class SensitiveData(unittest.TestCase):
    def test_password_arg(self):
        self.assertIn("sensitive-data-in-log",
                      codes("logger.info('pw %s', password)"))

    def test_api_token_arg(self):
        self.assertIn("sensitive-data-in-log",
                      codes("logger.debug('t %s', api_token)"))

    def test_attribute(self):
        self.assertIn(
            "sensitive-data-in-log",
            codes("logger.info('u %s', user.password)"))

    def test_dict_key(self):
        self.assertIn(
            "sensitive-data-in-log",
            codes("logger.info('req %s', {'password': pw})"))

    def test_extra_value(self):
        self.assertIn(
            "sensitive-data-in-log",
            codes("logger.info('login', "
                  "extra={'token': token})"))

    def test_fstring_secret(self):
        self.assertIn("sensitive-data-in-log",
                      codes("logger.info(f'pw {password}')"))

    def test_token_count_ok(self):
        self.assertNotIn(
            "sensitive-data-in-log",
            codes("logger.info('tokens %s', token_count)"))

    def test_password_length_ok(self):
        self.assertNotIn(
            "sensitive-data-in-log",
            codes("logger.info('len %s', len(password))"))

    def test_masked_password_ok(self):
        self.assertNotIn(
            "sensitive-data-in-log",
            codes("logger.info('pw %s', masked_password)"))

    def test_ordinary_arg_ok(self):
        self.assertNotIn("sensitive-data-in-log",
                         codes("logger.info('user %s', user_id)"))

    def test_word_password_in_message_ok(self):
        self.assertNotIn(
            "sensitive-data-in-log",
            codes("logger.info('password reset for %s', uid)"))


class DictConfig(unittest.TestCase):
    def test_missing_disable_key(self):
        src = ("import logging.config\n"
               "logging.config.dictConfig({'version': 1})\n")
        self.assertIn("disable-existing-loggers", codes(src))

    def test_disable_true(self):
        src = ("import logging.config\n"
               "logging.config.dictConfig({'version': 1, "
               "'disable_existing_loggers': True})\n")
        self.assertIn("disable-existing-loggers", codes(src))

    def test_disable_false_ok(self):
        src = ("import logging.config\n"
               "logging.config.dictConfig({'version': 1, "
               "'disable_existing_loggers': False})\n")
        self.assertNotIn("disable-existing-loggers", codes(src))

    def test_non_literal_config_ok(self):
        src = ("import logging.config\n"
               "logging.config.dictConfig(CONFIG)\n")
        self.assertNotIn("disable-existing-loggers", codes(src))

    def test_fileconfig_default(self):
        src = ("import logging.config\n"
               "logging.config.fileConfig('logging.ini')\n")
        self.assertIn("disable-existing-loggers", codes(src))

    def test_fileconfig_false_ok(self):
        src = ("import logging.config\n"
               "logging.config.fileConfig('logging.ini', "
               "disable_existing_loggers=False)\n")
        self.assertNotIn("disable-existing-loggers", codes(src))

    def test_propagate_false_in_dict(self):
        src = ("import logging.config\n"
               "logging.config.dictConfig({'version': 1, "
               "'disable_existing_loggers': False, 'loggers': "
               "{'app': {'propagate': False}}})\n")
        self.assertIn("propagate-false", codes(src))


class NullHandlerAndPropagate(unittest.TestCase):
    def test_missing_nullhandler(self):
        src = ("import logging\n"
               "logger = logging.getLogger(__name__)\n")
        self.assertIn("missing-nullhandler", codes(src))

    def test_nullhandler_present_ok(self):
        src = ("import logging\n"
               "logger = logging.getLogger(__name__)\n"
               "logger.addHandler(logging.NullHandler())\n")
        self.assertNotIn("missing-nullhandler", codes(src))

    def test_basicconfig_present_ok(self):
        src = ("import logging\n"
               "logging.basicConfig()\n"
               "logger = logging.getLogger(__name__)\n")
        self.assertNotIn("missing-nullhandler", codes(src))

    def test_missing_nullhandler_is_info(self):
        src = ("import logging\n"
               "logger = logging.getLogger(__name__)\n")
        sev = [f.severity for f in scan_text(src)
               if f.code == "missing-nullhandler"]
        self.assertEqual(["info"], sev)

    def test_propagate_false(self):
        self.assertIn("propagate-false",
                      codes("logger.propagate = False"))

    def test_propagate_true_ok(self):
        self.assertNotIn("propagate-false",
                         codes("logger.propagate = True"))


class FormatterAndExtra(unittest.TestCase):
    def test_unknown_key(self):
        src = ("import logging\n"
               "logging.Formatter('%(mesage)s')\n")
        self.assertIn("formatter-unknown-key", codes(src))

    def test_known_keys_ok(self):
        src = ("import logging\n"
               "logging.Formatter('%(asctime)s %(name)s "
               "%(levelname)s %(message)s')\n")
        self.assertNotIn("formatter-unknown-key", codes(src))

    def test_missing_conversion(self):
        src = ("import logging\n"
               "logging.Formatter('%(asctime) %(message)s')\n")
        self.assertIn("formatter-unknown-key", codes(src))

    def test_basicconfig_format_typo(self):
        src = ("import logging\n"
               "logging.basicConfig(format='%(level)s')\n")
        self.assertIn("formatter-unknown-key", codes(src))

    def test_brace_style_typo(self):
        src = ("import logging\n"
               "logging.Formatter('{mesage}', style='{')\n")
        self.assertIn("formatter-unknown-key", codes(src))

    def test_brace_style_ok(self):
        src = ("import logging\n"
               "logging.Formatter('{asctime} {message}', "
               "style='{')\n")
        self.assertNotIn("formatter-unknown-key", codes(src))

    def test_dictconfig_format_typo(self):
        src = ("import logging.config\n"
               "logging.config.dictConfig({'version': 1, "
               "'disable_existing_loggers': False, "
               "'formatters': {'f': {'format': "
               "'%(mesage)s'}}})\n")
        self.assertIn("formatter-unknown-key", codes(src))

    def test_extra_reserved_message(self):
        self.assertIn(
            "extra-reserved-key",
            codes("logger.info('x', extra={'message': 'y'})"))

    def test_extra_reserved_name(self):
        self.assertIn(
            "extra-reserved-key",
            codes("logger.info('x', extra={'name': 'y'})"))

    def test_extra_custom_key_ok(self):
        self.assertNotIn(
            "extra-reserved-key",
            codes("logger.info('x', extra={'request_id': rid})"))


class MissingMessageAndDisable(unittest.TestCase):
    def test_missing_message(self):
        self.assertIn("log-call-missing-message",
                      codes("logger.info()"))

    def test_log_missing_message(self):
        src = "import logging\nlogger.log(logging.INFO)\n"
        self.assertIn("log-call-missing-message", codes(src))

    def test_message_present_ok(self):
        self.assertNotIn("log-call-missing-message",
                         codes("logger.info('ready')"))

    def test_disable_critical(self):
        src = "import logging\nlogging.disable(logging.CRITICAL)\n"
        self.assertIn("logging-disabled", codes(src))

    def test_disable_no_arg(self):
        src = "import logging\nlogging.disable()\n"
        self.assertIn("logging-disabled", codes(src))

    def test_disable_debug_ok(self):
        src = "import logging\nlogging.disable(logging.DEBUG)\n"
        self.assertNotIn("logging-disabled", codes(src))

    def test_disable_notset_ok(self):
        src = "import logging\nlogging.disable(logging.NOTSET)\n"
        self.assertNotIn("logging-disabled", codes(src))

    def test_logger_disabled_true(self):
        self.assertIn("logging-disabled",
                      codes("logger.disabled = True"))

    def test_logger_disabled_false_ok(self):
        self.assertNotIn("logging-disabled",
                         codes("logger.disabled = False"))


class Cli(unittest.TestCase):
    def test_clean_file_exit_0(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "clean.py")
            with open(path, "w") as fh:
                fh.write("x = 1\n")
            rc, out, _ = run_cli([path])
        self.assertEqual(0, rc)
        self.assertIn("0 error(s), 0 warning(s), 0 info", out)

    def test_findings_exit_1(self):
        rc, out, _ = run_cli(["-"], "logger.info(f'x {y}')\n")
        self.assertEqual(1, rc)
        self.assertIn("fstring-log-message", out)

    def test_info_only_exit_0(self):
        rc, out, _ = run_cli(["-"], "import logging\nprint('x')\n")
        self.assertEqual(0, rc)
        self.assertIn("print-instead-of-logging", out)

    def test_missing_path_exit_2(self):
        rc, _, err = run_cli(["/no/such/file.py"])
        self.assertEqual(2, rc)
        self.assertIn("no such file", err)

    def test_json_format(self):
        rc, out, _ = run_cli(["--format", "json", "-"],
                             "logger.exception('boom')\n")
        self.assertEqual(1, rc)
        payload = json.loads(out)
        self.assertEqual(1, payload["files"])
        self.assertEqual("exception-outside-except",
                         payload["findings"][0]["code"])
        self.assertEqual(1, payload["summary"]["warning"])

    def test_directory_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "a.py"), "w") as fh:
                fh.write("logger.warn('x')\n")
            with open(os.path.join(tmp, "b.txt"), "w") as fh:
                fh.write("logger.warn('x')\n")
            rc, out, _ = run_cli([tmp])
        self.assertEqual(1, rc)
        self.assertIn("1 file(s)", out)
        self.assertIn("deprecated-warn", out)

    def test_empty_directory_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc, _, err = run_cli([tmp])
        self.assertEqual(2, rc)
        self.assertIn("no *.py files", err)

    def test_scan_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "a.py")
            with open(path, "w") as fh:
                fh.write("logger.info()\n")
            findings = scan_file(path)
        self.assertEqual(["log-call-missing-message"],
                         [f.code for f in findings])
        self.assertEqual(path, findings[0].file)

    def test_version_flag(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli(["--version"])
        self.assertEqual(0, ctx.exception.code)

    def test_no_paths_is_usage_error(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli([])
        self.assertEqual(2, ctx.exception.code)


if __name__ == "__main__":
    unittest.main()
