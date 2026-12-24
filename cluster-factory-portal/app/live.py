"""One PostgreSQL listener per active portal process. Events carry no report data."""
import logging
import secrets
import threading
import time

from flask import Response
from .security_store import _connect

# Gunicorn runs 12 threads per worker. Reserve four for forms, probes and reads.
JOB_SLOTS = threading.BoundedSemaphore(4)
REPORT_SLOTS = threading.BoundedSemaphore(4)
CHANNELS = {"factory_edge": "edge", "factory_software": "software",
            "factory_patches": "patches", "factory_vulnerabilities": "vulnerabilities"}
LIFETIME = 120


def stream(events, slots):
    if not slots.acquire(blocking=False):
        # A valid short SSE response lets EventSource retry after a load spike.
        return Response('retry: 15000\nevent: busy\ndata: {}\n\n', mimetype='text/event-stream')
    response = Response(events(), mimetype="text/event-stream",
                        headers={"X-Accel-Buffering": "no"})
    response.call_on_close(slots.release)
    return response


class Reports:
    def __init__(self):
        self.condition = threading.Condition()
        self.versions = {}
        self.readers = 0
        self.running = False

    def change(self, topic):
        with self.condition:
            self.versions[topic] = secrets.token_hex(12)
            self.condition.notify_all()

    def listen(self):
        while True:
            with self.condition:
                if not self.readers:
                    self.running = False
                    self.versions.clear()
                    return
            try:
                with _connect() as db:
                    db.autocommit = True
                    for channel in CHANNELS:
                        db.execute("LISTEN " + channel)
                    for topic in CHANNELS.values():
                        self.change(topic)
                    while True:
                        with self.condition:
                            if not self.readers:
                                break
                        for event in db.notifies(timeout=15):
                            topic = CHANNELS.get(event.channel)
                            if topic:
                                self.change(topic)
                        db.execute("SELECT 1")
            except Exception:
                logging.exception("Factory live listener disconnected")
                with self.condition:
                    self.versions.clear()
                    self.condition.notify_all()
                time.sleep(5)

    def events(self, topic, previous):
        with self.condition:
            self.readers += 1
            if not self.running:
                self.running = True
                threading.Thread(target=self.listen, daemon=True, name="report-listener").start()
        deadline = time.monotonic() + LIFETIME
        try:
            yield "retry: 3000\n: connected\n\n"
            while time.monotonic() < deadline:
                with self.condition:
                    self.condition.wait_for(lambda: self.versions.get(topic) != previous, timeout=12)
                    current = self.versions.get(topic)
                if not current:
                    yield 'event: offline\ndata: {}\n\n'
                elif current != previous:
                    yield f'id: {current}\nevent: changed\ndata: {{}}\n\n'
                else:
                    yield 'event: heartbeat\ndata: {}\n\n'
                previous = current
            yield 'event: renew\ndata: {}\n\n'
        finally:
            with self.condition:
                self.readers -= 1


reports = Reports()


class Sample:
    """Share reads between SSE subscribers without Kubernetes watch privileges."""
    def __init__(self, read, ttl):
        self.read, self.ttl = read, ttl
        self.lock = threading.Lock()
        self.until = 0

    def get(self):
        with self.lock:
            if time.monotonic() >= self.until:
                self.value = self.read()
                self.until = time.monotonic() + self.ttl
            return self.value

    def invalidate(self):
        self.until = 0


def sampled(read, previous):
    import hashlib
    import json
    stop = time.monotonic() + LIFETIME
    yield "retry: 3000\n: connected\n\n"
    while time.monotonic() < stop:
        try:
            revision = hashlib.sha256(json.dumps(read(), sort_keys=True).encode()).hexdigest()
        except Exception:
            logging.exception("Factory live snapshot unavailable")
            yield 'event: offline\ndata: {}\n\n'
            previous = None
        else:
            if revision != previous:
                yield f'id: {revision}\nevent: changed\ndata: {{}}\n\n'
                previous = revision
            else:
                yield 'event: heartbeat\ndata: {}\n\n'
        time.sleep(12)
    yield 'event: renew\ndata: {}\n\n'
