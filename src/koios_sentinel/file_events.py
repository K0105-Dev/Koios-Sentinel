"""Linux filesystem wakeups. Every wakeup requires a fresh integrity snapshot."""
import ctypes
import os
import select
import time

# MODIFY, ATTRIB, CLOSE_WRITE, MOVED_FROM/TO, CREATE, DELETE, DELETE_SELF, MOVE_SELF.
CHANGES = 0x002 | 0x004 | 0x008 | 0xFC0
DONT_FOLLOW = 0x02000000
ONLY_DIRECTORY = 0x01000000


class FileEvents:
    def __init__(self):
        self.fd = -1
        self.watched = 0
        self.unavailable = 0

    def __enter__(self):
        try:
            libc = ctypes.CDLL(None)
            self.add = libc.inotify_add_watch
            self.add.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
            self.fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        except (AttributeError, OSError):
            pass
        return self

    def __exit__(self, *_):
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1

    def register(self, path, directory):
        flags = CHANGES | DONT_FOLLOW | (ONLY_DIRECTORY if directory else 0)
        if self.fd < 0 or self.add(self.fd, os.fsencode(path), flags) < 0:
            self.unavailable += 1
        else:
            self.watched += 1

    def status(self):
        return {'watched': self.watched, 'unavailable': self.unavailable}

    def wait(self, seconds):
        if self.watched:
            poll = select.poll()
            poll.register(self.fd, select.POLLIN)
            # Any event, including overflow or watch loss, triggers a full
            # rescan. Drop the old queue on close, without reading filenames.
            if poll.poll(seconds * 1000):
                time.sleep(0.25)
                return 'filesystem_event'
        else:
            time.sleep(seconds)
        return 'periodic'
