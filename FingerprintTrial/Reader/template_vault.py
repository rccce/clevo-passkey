"""Local, passphrase-encrypted feature-template container for POSIX (macOS/Linux).

Call with a path under an owned 0700 directory. No raw frames, labels or keys
belong here: the caller must serialize, validate and dispose of feature data.
No file path, passphrase or derived material is included in application errors.
Storage is create-only. Deleting a file is *not* secure erasure of backups.
"""
import errno
import os
import stat
import struct
from contextlib import contextmanager
from pathlib import Path

from Cryptodome.Cipher import AES
from Cryptodome.Protocol.KDF import scrypt


class VaultError(Exception):
    """Base class for expected application errors."""


class InvalidInput(VaultError):
    pass


class InvalidVault(VaultError):
    """Wrong passphrase, damaged data, or unsupported file format."""


class UnsafePath(VaultError):
    pass


class NotFound(VaultError):
    pass


class AlreadyExists(VaultError):
    pass


class StorageError(VaultError):
    pass


# Version 1: deterministic algorithm selection; untrusted bytes cannot select
# expensive KDF parameters. Header is authenticated as associated data.
_MAGIC = b"C0078FV\x01"
_HEADER = struct.Struct(">8s16s12s")
_TAG = 16
MAX_PLAINTEXT = 4 * 1024 * 1024
MAX_FILE_SIZE = _HEADER.size + MAX_PLAINTEXT + _TAG
_MIN_FILE_SIZE = _HEADER.size + _TAG + 1
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_NEW_FLAGS = os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
_BAD_FILE = "invalid passphrase or template file"
_UNSAFE = "unsafe template path, owner or permissions"


def _password(value):
    if not isinstance(value, str) or not (1 <= len(value) <= 1024):
        raise InvalidInput("passphrase must contain 1-1024 UTF-8 bytes")
    try:
        b = value.encode("utf-8")
    except UnicodeError:
        raise InvalidInput("passphrase must be valid UTF-8") from None
    if len(b) > 1024 or not value.strip():
        raise InvalidInput("passphrase must contain 1-1024 nonblank UTF-8 bytes")
    return b


def _cipher(password, header):
    _, salt, nonce = _HEADER.unpack(header)
    try:
        key = scrypt(password, salt, 32, N=1 << 17, r=8, p=1)
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=_TAG)
        cipher.update(header)
        return cipher
    except (ValueError, MemoryError, OverflowError, RuntimeError):
        raise StorageError("local cryptography unavailable") from None


def _seal(plaintext, password):
    header = _HEADER.pack(_MAGIC, os.urandom(16), os.urandom(12))
    body, tag = _cipher(password, header).encrypt_and_digest(plaintext)
    return header + body + tag


def _unseal(data, password):
    if not data.startswith(_MAGIC) or not _MIN_FILE_SIZE <= len(data) <= MAX_FILE_SIZE:
        raise InvalidVault(_BAD_FILE)
    cipher = _cipher(password, data[:_HEADER.size])
    try:
        return cipher.decrypt_and_verify(data[_HEADER.size:-_TAG], data[-_TAG:])
    except ValueError:
        raise InvalidVault(_BAD_FILE) from None


@contextmanager
def _directory(path, create=False):
    """Walk from / or cwd by dirfd, never resolving a symlink or '..'."""
    try:
        path = Path(path)
    except (TypeError, ValueError):
        raise UnsafePath(_UNSAFE) from None
    if not path.name or path.anchor not in ("", "/") or ".." in path.parts or "\x00" in str(path):
        raise UnsafePath(_UNSAFE)
    dirs = path.parts[int(path.is_absolute()):-1]
    fd = None
    try:
        fd = os.open("/" if path.is_absolute() else ".", _DIR_FLAGS)
        for i, part in enumerate(dirs):
            if create and i == len(dirs)-1:
                try:
                    os.mkdir(part, mode=0o700, dir_fd=fd)
                except FileExistsError:
                    pass
            newfd = os.open(part, _DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = newfd
        meta = os.fstat(fd)
        if meta.st_uid != os.geteuid() or stat.S_IMODE(meta.st_mode) != 0o700:
            raise UnsafePath(_UNSAFE)
        yield fd, path.name
    except FileNotFoundError:
        raise NotFound("template or parent not found") from None
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.ENOTDIR, errno.EACCES, errno.EPERM):
            raise UnsafePath(_UNSAFE) from None
        raise StorageError("template filesystem error") from None
    finally:
        if fd is not None:
            os.close(fd)


def _check(meta):
    if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid()
            or stat.S_IMODE(meta.st_mode) != 0o600 or meta.st_nlink != 1):
        raise UnsafePath(_UNSAFE)


def _checked_entry(dfd, name):
    info = os.stat(name, dir_fd=dfd, follow_symlinks=False)
    _check(info)
    return info


def _same_entry(dfd, name, fd):
    meta = os.fstat(fd)
    _check(meta)
    if not os.path.samestat(meta, _checked_entry(dfd, name)):
        raise UnsafePath(_UNSAFE)
    return meta


def _sync_dir(dfd):
    try:
        os.fsync(dfd)
    except OSError as e:
        # Some macOS filesystems do not support directory fsync.
        if e.errno not in (errno.EINVAL, errno.ENOTSUP, errno.EBADF):
            raise StorageError("directory sync failed; check file state") from None


def _store(dfd, name, sealed):
    tmp = ".c0078-" + os.urandom(16).hex()
    fd = os.open(tmp, _NEW_FLAGS, 0o600, dir_fd=dfd)
    try:
        try:
            os.fchmod(fd, 0o600)
            view = memoryview(sealed)
            while view:
                n = os.write(fd, view)
                if n <= 0:
                    raise StorageError("short template write")
                view = view[n:]
            os.fsync(fd)
            meta = _same_entry(dfd, tmp, fd)
            if meta.st_size != len(sealed):
                raise StorageError("short template write")
            try:
                # Same-directory hard link is atomic and, unlike replace(), can
                # never overwrite an existing file, even if another writer won.
                os.link(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd, follow_symlinks=False)
            except FileExistsError:
                raise AlreadyExists("template already exists") from None
        finally:
            os.close(fd)
    finally:
        os.unlink(tmp, dir_fd=dfd)
    _sync_dir(dfd)


def write_new(path: Path, plaintext: bytes, passphrase: str) -> None:
    """Encrypt and create a 0600 file; only its direct parent may be created."""
    if not isinstance(plaintext, bytes) or not 1 <= len(plaintext) <= MAX_PLAINTEXT:
        raise InvalidInput("feature data must be 1 to 4194304 bytes")
    password = _password(passphrase)
    with _directory(path, create=True) as (dfd, name):
        try:
            os.stat(name, dir_fd=dfd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise AlreadyExists("template already exists")
        _store(dfd, name, _seal(plaintext, password))


def read(path: Path, passphrase: str) -> bytes:
    """Return only authenticated plaintext. Missing file -> NotFound."""
    password = _password(passphrase)
    with _directory(path) as (dfd, name):
        _checked_entry(dfd, name)
        fd = os.open(name, _READ_FLAGS, dir_fd=dfd)
        try:
            size = _same_entry(dfd, name, fd).st_size
            if not _MIN_FILE_SIZE <= size <= MAX_FILE_SIZE:
                raise InvalidVault(_BAD_FILE)
            with os.fdopen(fd, "rb", closefd=False) as stream:
                data = stream.read(size+1)
            if len(data) != size:
                raise InvalidVault(_BAD_FILE)
        finally:
            os.close(fd)
    return _unseal(data, password)


def delete(path: Path) -> bool:
    """Unlink only a checked private regular file. Caller confirms exact path."""
    try:
        with _directory(path) as (dfd, name):
            _checked_entry(dfd, name)
            fd = os.open(name, _READ_FLAGS, dir_fd=dfd)
            try:
                _same_entry(dfd, name, fd)
                os.unlink(name, dir_fd=dfd)
            finally:
                os.close(fd)
            _sync_dir(dfd)
    except NotFound:
        return False
    return True
