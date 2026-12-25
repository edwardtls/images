"""Trusted in-cluster dispatcher kept separate from the public web identity."""

import logging
import time
import threading
from . import control_server

from . import kube


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    threading.Thread(target=control_server.run,daemon=True).start()
    while True:
        try:
            kube.dispatch_pending()
            kube.reconcile()
        except Exception:
            logging.exception("factory dispatch loop failed")
        time.sleep(3)


if __name__ == "__main__":
    main()
