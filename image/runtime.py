"""Bounded subprocesses, signal-aware waits and deliberately limited logging."""
import os
import signal
import subprocess
import threading
import time

stop = threading.Event()


class Failure(Exception):
    pass


class Shutdown(Exception):
    pass


def pause(seconds):
    if stop.wait(seconds):
        raise Shutdown


def spawn(*args, capture=False, env=None, stdin=None):
    child_env = {"PATH": os.environ["PATH"], "HOME": "/root"}
    child_env.update(env or {})
    try:
        return subprocess.Popen(args, start_new_session=True, env=child_env,
                                stdin=stdin, text=True,
                                stdout=subprocess.PIPE if capture else None,
                                stderr=subprocess.PIPE if capture else None)
    except OSError as exc:
        raise Failure(f"{args[0]} could not start: {exc.strerror}") from exc


def terminate(proc):
    if proc.poll() is not None:
        return
    os.killpg(proc.pid, signal.SIGTERM)
    try:
        proc.wait(timeout=4)
    except subprocess.TimeoutExpired:
        print("child did not stop, forcing termination")
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait(timeout=2)


def run(*args, timeout=5, env=None, data=None, cleanup=False, private=False):
    """Do not put command arguments (potential credentials) in exceptions."""
    proc = spawn(*args, capture=True, env=env, stdin=subprocess.PIPE)
    deadline = time.monotonic() + timeout
    try:
        while True:
            if stop.is_set() and not cleanup:
                raise Shutdown
            try:
                output, errors = proc.communicate(data, timeout=0.25)
                break
            except subprocess.TimeoutExpired:
                data = None
                if time.monotonic() >= deadline:
                    raise Failure(f"{args[0]} timed out")
    finally:
        if proc.poll() is None:
            # Also stop curl/sed children of an interrupted registration.
            os.killpg(proc.pid, signal.SIGKILL)
            proc.communicate(timeout=2)
    if proc.returncode:
        detail = "" if private else (errors or output).strip()[-300:]
        raise CommandError(proc.returncode, f"{args[0]} exited {proc.returncode} {detail}")
    return output.strip()


class CommandError(Failure):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
