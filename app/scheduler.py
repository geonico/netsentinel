"""Nightly backup scheduler (background thread; run a single app worker)."""
import logging
import threading
import time
from datetime import datetime

from . import core, db

log = logging.getLogger("netsentinel.scheduler")
_started = False


def _tick():
    if db.get_setting("backup_enabled", "1") != "1":
        return
    now = datetime.now()  # server local time
    hh, mm = (int(x) for x in db.get_setting("backup_time", "02:00").split(":"))
    due = now.replace(hour=hh, minute=mm, second=0, microsecond=0)
    today = now.date().isoformat()
    if now >= due and db.get_setting("last_scheduled_run") != today:
        db.set_setting("last_scheduled_run", today)
        job = core.backup_all(user=None, source="scheduled backup")
        log.info("Scheduled backup started (job %s)", job)


def _loop():
    while True:
        try:
            _tick()
        except Exception:
            log.exception("Scheduler tick failed")
        time.sleep(30)


def start():
    global _started
    if db.get_setting("last_scheduled_run") is None:
        # First start: don't back up everything immediately; first run is the next scheduled time.
        now = datetime.now()
        hh, mm = (int(x) for x in db.get_setting("backup_time", "02:00").split(":"))
        if now >= now.replace(hour=hh, minute=mm, second=0, microsecond=0):
            db.set_setting("last_scheduled_run", now.date().isoformat())
    if not _started:
        _started = True
        threading.Thread(target=_loop, daemon=True, name="scheduler").start()
