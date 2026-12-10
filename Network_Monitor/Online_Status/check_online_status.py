# -*- coding: utf-8 -*-
#   File:       check_online_status.py
#   Created by: jocker2410
#   Created:    2024/05/23 17:19:03 by jocker2410
#   Updated:    2024/04/08 17:20:27 by jocker2410

#  This tool checks whether a system can be reached via the configured TCP port
#  and writes the status of the system to a log file.
import os
import socket
import time
import datetime

# --- Configuration -------------------------------------------------------
# Host and port that are checked are read from the environment so that no
# internal target system is hardcoded in the source code.
# Host that is checked for reachability.
MONITOR_TARGET_IP = os.environ.get("MONITOR_TARGET_IP", "127.0.0.2")
# TCP port that is used for the reachability check.
MONITOR_TARGET_PORT = int(os.environ.get("MONITOR_TARGET_PORT", "22"))

class PingChecker:
    def __init__(self, ip, port=MONITOR_TARGET_PORT):
        self.ip = ip
        self.port = port
        self.log_file = "session_log.txt"
        self.online_status = False

    def ping(self):
        try:
            # Check connection on the configured port
            socket.create_connection((self.ip, self.port), timeout=1)
            return True
        except OSError:
            return False

    def log(self, message):
        with open(self.log_file, "a") as f:
            f.write(f"{datetime.datetime.now()} - {message}\n")

    def check_status(self):
        status = self.ping()
        if status and not self.online_status:
            print(f"{self.ip} is online")
            self.log(f"{self.ip} ist online")
        elif not status and self.online_status:
            print(f"{self.ip} is offline")
            self.log(f"{self.ip} ist offline")
        else:
            print(f"{self.ip} is {'online' if status else 'offline'}")

        self.online_status = status
        return status

def main(ip, port=MONITOR_TARGET_PORT):
    checker = PingChecker(ip, port)
    while True:
        if not checker.check_status():
            # sleep for 120 sec
            time.sleep(120)
        else:
            time.sleep(1)

if __name__ == "__main__":
    main(MONITOR_TARGET_IP, MONITOR_TARGET_PORT)
