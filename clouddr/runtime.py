"""Private runtime directories and cross-process writer serialization."""
from contextlib import contextmanager
import os
from pathlib import Path
import time

try:
    import fcntl
except ImportError:
    fcntl = None


def private_directory(path):
    if path.is_symlink():
        raise ValueError("Runtime directories cannot be symlinks")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink() or not path.is_dir():
        raise ValueError("A private runtime directory is required")
    if os.name == "posix" and (path.stat().st_mode & 0o077 or path.stat().st_uid != os.getuid()):
        raise ValueError(f"Runtime directory must belong to the service user and have mode 0700: {path.name}")
    return path


class Runtime:
    def __init__(self, root, mode):
        if mode not in {"local", "demo"}:
            raise ValueError("CLOUDDR_MODE must be local or demo")
        root = Path(root).expanduser().absolute()
        self.root = private_directory(root).resolve(strict=True)
        self.mode = mode
        self.sources = private_directory(self.root / "branches")
        self.objects = private_directory(self.root / "objects")
        self.investigative = private_directory(self.root / "investigative")
        self.staging = private_directory(self.root / "staging")
        self.pending = private_directory(self.root / "pending")
        self.restored = private_directory(self.root / "restored")

    @contextmanager
    def exclusive(self):
        open_flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(self.root / ".writer.lock", open_flags, 0o600)
        try:
            if fcntl:
                fcntl.flock(fd, fcntl.LOCK_EX)
            else:
                import msvcrt
                if not os.fstat(fd).st_size:
                    os.write(fd, b"0")
                deadline = time.monotonic() + 15
                while True:
                    try:
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                        break
                    except OSError:
                        if time.monotonic() > deadline:
                            raise
                        time.sleep(0.05)
            yield
        finally:
            os.close(fd)
