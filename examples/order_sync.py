"""Nightly order sync -- deliberately trap-laden, do not copy.

Every function here logs in a way that looks fine in testing
and bites later: the configuration that never applied, the
traceback that was never attached, the password in the log
file. Run logging-traps on this file to see each one explained.
"""

import logging
import logging.config
import sys
from logging.handlers import RotatingFileHandler, \
    TimedRotatingFileHandler

logger = logging.getLogger(__file__)
audit = logging.getLogger("orders.audit")

logging.info("order sync starting")

# Too late: the logging.info above already installed a default
# handler, so this format and level never apply. The level name
# is lowercase (ValueError) and the format string has a typo
# and a missing conversion letter, for good measure.
logging.basicConfig(level="debug",
                    format="%(asctime) %(levelname)s %(mesage)s")

# Also ignored: basicConfig only works once.
logging.basicConfig(level=logging.INFO)

# Silences every logger created above that the dict does not
# name, because disable_existing_loggers defaults to True.
logging.config.dictConfig({
    "version": 1,
    "root": {"level": "DEBG"},
    "loggers": {"orders": {"propagate": False}},
})


def sync_orders(orders, api_token):
    print("syncing", len(orders), "orders")
    # Built on every call, even with INFO disabled -- and the
    # token ends up in the log file.
    logger.info(f"syncing {len(orders)} orders with {api_token}")
    logger.info("starting batch %s" % orders[0]["id"])
    logger.info("batch {} of {}".format(1, 10))
    logger.info("customer " + str(orders[0]["customer"]))
    # One placeholder, two arguments: logging error, no record.
    logger.info("order %s synced", orders[0]["id"], "extra")
    # No placeholder at all, but an argument follows.
    logger.warning("retrying", orders[0]["id"])
    # Placeholder with nothing to fill it: prints literally.
    logger.info("synced %s orders")
    for order in orders:
        try:
            push(order)
        except Exception as exc:
            # No traceback attached, and the exception object
            # is a formatting argument, not exc_info.
            logger.error("push failed", exc)
            # exception() with the traceback switched off.
            logger.exception("push failed", exc_info=False)
    logger.exception("sync finished with errors")


def configure_file_logging():
    # Never rotates, keeps no backups, locale encoding.
    handler = RotatingFileHandler("orders.log", maxBytes=0,
                                  backupCount=0)
    logger.addHandler(handler)
    daily = TimedRotatingFileHandler("daily.log",
                                     when="daily")
    audit.addHandler(daily)


def attach_handler():
    # Called per request in the real code: one more handler
    # every time, so each line prints once per call so far.
    handler = logging.FileHandler("orders.log")
    logger.addHandler(handler)
    logger.propagate = False
    logger.setLevel("VERBOSE")
    logger.warn("handler attached")
    logger.info("attached", extra={"message": "again"})
    logger.info()
    logger.log("INFO", "ready")


def quiet_everything():
    logging.disable(logging.CRITICAL)
    audit.disabled = True
    logging.getLogger().error("root logger says hi")
    logger.error("giving up", exc_info=True)


if __name__ == "__main__":
    sync_orders([], sys.argv[1])
