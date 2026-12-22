"""Authenticated, local-only storage for history URLs. Never write plaintext."""
import os
import stat
import tempfile
from pathlib import Path




def _cipher(create):
    try:
        from cryptography.fernet import Fernet
    except ImportError as exc:
        raise OSError("Install cryptography to use protected history.") from exc

    directory = Path.home() / ".local" / "share" / "owlsec-private"
    if create:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise OSError("Private key directory must be owned by the user with mode 0700.")
    key = directory / "othreat-history.key"
    if create and not key.exists():
        # Publish a complete key without replacing another process's key.
        with tempfile.NamedTemporaryFile(dir=directory, delete=False) as stream:
            temp = Path(stream.name)
            try:
                stream.write(Fernet.generate_key())
                stream.flush()
                os.fsync(stream.fileno())
                try:
                    os.link(temp, key)
                except FileExistsError:
                    pass
            finally:
                temp.unlink(missing_ok=True)
    fd = os.open(key, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise OSError("Private key must be owned by the user with mode 0600.")
        try:
            return Fernet(stream.read(45))
        except ValueError as exc:
            raise OSError("Invalid history key. Restore the original key.") from exc
