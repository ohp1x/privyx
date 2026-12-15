"""Local CA for HTTPS Protect. The caller owns client trust and host policy."""

from __future__ import annotations

import errno
import os
import re
import ssl
import stat
import sys
from collections import OrderedDict
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from secrets import token_hex
from threading import Lock
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePrivateKey

    from privyx.security._forward_ca_windows import WindowsState

type _State = int | WindowsState

_ROOT = "root.private.pem"
_PENDING = ".root.pending"
_KEY_MARKER = b"-----BEGIN PRIVATE KEY-----\n"
_ROOT_LIFETIME = timedelta(days=365)
_LEAF_LIFETIME = timedelta(days=1)
_CLOCK_SKEW = timedelta(minutes=5)
_CACHE_SIZE = 64
_DNS_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
_FILESYSTEM_ERROR = "Cannot access forward CA state. Check the path, ownership and permissions."


class ForwardCAError(RuntimeError):
    """The forward CA could not be accessed or used safely."""


@dataclass(frozen=True, slots=True)
class ForwardCAStatus:
    """Public certificate identity and UTC validity bounds."""

    public_pem: bytes
    fingerprint: str
    not_before: datetime
    not_after: datetime


@dataclass(frozen=True, slots=True, repr=False)
class _Root:
    cert: x509.Certificate
    key: EllipticCurvePrivateKey
    status: ForwardCAStatus

    def check_validity(self, now: datetime) -> None:
        if not self.status.not_before <= now < self.status.not_after:
            raise ForwardCAError("Forward CA certificate is outside its validity period.")


class ForwardCA:
    """Use an explicit, dedicated state directory on a supported local filesystem.

    Export only the status's public_pem for clients that opt into trust.
    TLS contexts are shared per DNS name. Treat them as read-only and request one
    per connection so new connections see rotations from other processes.
    """

    def __init__(self, state_dir: str | Path) -> None:
        self._state_dir = Path(state_dir).absolute()
        self._generation: str | None = None
        self._contexts: OrderedDict[str, tuple[datetime, datetime, ssl.SSLContext]] = OrderedDict()
        self._cache_lock = Lock()

    def init(self) -> ForwardCAStatus:
        """Create a root once, or return the identity already on disk."""
        with self._state(create=True, exclusive=True) as directory:
            assert directory is not None
            _check_pending(directory, cleanup=True)
            root = _read_root(directory)
            if root is None:
                root = _new_root(_now())
                _publish_root(directory, root)
            return root.status

    def load(self, *, cleanup_pending: bool = True) -> ForwardCAStatus:
        """Validate the root and staging files, optionally discarding staging."""
        with self._state(exclusive=cleanup_pending) as directory:
            if directory is not None:
                _check_pending(directory, cleanup=cleanup_pending)
            root = _require_root(directory)
            root.check_validity(_now())
            return root.status

    def status(self) -> ForwardCAStatus | None:
        """Read the current identity, including an expired root, without creating one."""
        with self._state() as directory:
            root = _read_root(directory)
            return root.status if root else None

    def rotate(self) -> ForwardCAStatus:
        """Replace the root immediately. Existing connections keep their old TLS."""
        with self._state(exclusive=True) as directory:
            _require_root(directory)
            assert directory is not None
            _check_pending(directory, cleanup=True)
            root = _new_root(_now())
            _publish_root(directory, root)
            with self._cache_lock:
                self._set_generation(root.status.fingerprint)
            return root.status

    def server_context(
        self, hostname: str, *, expected_fingerprint: str | None = None
    ) -> ssl.SSLContext:
        """Issue a TLS server context, optionally bound to the caller's startup root."""
        labels = hostname.split(".")
        if (
            len(hostname) > 253
            or len(labels) < 2
            or labels[-1].isdigit()
            or not all(_DNS_LABEL.fullmatch(label) for label in labels)
        ):
            raise ForwardCAError("Forward TLS requires a valid ASCII DNS hostname.")
        hostname = hostname.lower()
        with self._state() as directory, self._cache_lock:
            root = _require_root(directory)
            assert directory is not None
            if expected_fingerprint is not None and root.status.fingerprint != expected_fingerprint:
                raise ForwardCAError("Forward CA changed since startup. Restart the listener.")
            now = _now()
            root.check_validity(now)
            self._set_generation(root.status.fingerprint)
            cached = self._contexts.get(hostname)
            if cached is not None and cached[0] <= now < cached[1]:
                self._contexts.move_to_end(hostname)
                return cached[2]
            context, not_before, not_after = _leaf_context(directory, root, hostname, now)
            self._contexts[hostname] = (not_before, not_after, context)
            self._contexts.move_to_end(hostname)
            if len(self._contexts) > _CACHE_SIZE:
                self._contexts.popitem(last=False)
            return context

    def _set_generation(self, fingerprint: str) -> None:
        if self._generation != fingerprint:
            self._contexts.clear()
            self._generation = fingerprint

    @contextmanager
    def _state(self, *, create: bool = False, exclusive: bool = False) -> Iterator[_State | None]:
        try:
            import cryptography.x509  # noqa: F401
        except ImportError:
            raise ForwardCAError("Forward CA requires the 'privyx[forward]' extra.") from None

        try:
            if os.name == "nt":
                try:
                    from privyx.security._forward_ca_windows import open_state
                except ImportError:
                    raise ForwardCAError(
                        "Forward CA on Windows requires pywin32 from 'privyx[forward]'."
                    ) from None
                with open_state(self._state_dir, create=create) as state:
                    yield state
                return
            if os.name != "posix":
                raise ForwardCAError(
                    "Forward CA requires verified owner-only storage on this platform."
                )
            import fcntl

            directory = _open_directory(self._state_dir, create=create)
            if directory is None:
                yield None
                return
            try:
                _check_private(directory, 0o700)
                fcntl.flock(directory, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
                yield directory
            finally:
                os.close(directory)
        except (OSError, ValueError):
            raise ForwardCAError(_FILESYSTEM_ERROR) from None


def _now() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def _open_directory(path: Path, *, create: bool) -> int | None:
    # Keep every lookup relative to the opened parent. Symlinks are rejected at
    # each step, including the state directory itself.
    if ".." in path.parts:
        raise ForwardCAError(_FILESYSTEM_ERROR)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    directory = os.open(path.anchor, flags)
    try:
        for component in path.parts[1:]:
            try:
                child = os.open(component, flags, dir_fd=directory)
            except FileNotFoundError:
                if not create:
                    return None
                try:
                    os.mkdir(component, 0o700, dir_fd=directory)
                except FileExistsError:
                    pass
                else:
                    os.fsync(directory)
                child = os.open(component, flags, dir_fd=directory)
            os.close(directory)
            directory = child
        result, directory = directory, -1
        return result
    finally:
        if directory >= 0:
            os.close(directory)


def _check_private(fd: int, mode: int) -> None:
    info = os.fstat(fd)
    kind = stat.S_IFDIR if mode == 0o700 else stat.S_IFREG
    if (
        info.st_uid != os.geteuid()
        or stat.S_IFMT(info.st_mode) != kind
        or stat.S_IMODE(info.st_mode) != mode
        or (kind == stat.S_IFREG and info.st_nlink != 1)
    ):
        raise ForwardCAError(_FILESYSTEM_ERROR)
    if sys.platform == "darwin":
        _reject_macos_acl(fd)


def _reject_macos_acl(fd: int) -> None:
    import ctypes

    # macOS extended ACLs can grant access independently of the mode bits.
    libc = ctypes.CDLL(None, use_errno=True)
    libc.acl_get_fd.restype = ctypes.c_void_p
    libc.acl_free.argtypes = [ctypes.c_void_p]
    acl = libc.acl_get_fd(fd)
    if acl is not None:
        libc.acl_free(acl)
        raise ForwardCAError(_FILESYSTEM_ERROR)
    if ctypes.get_errno() not in (errno.ENOENT, errno.ENOTSUP):
        raise ForwardCAError(_FILESYSTEM_ERROR)


def _read_root(directory: _State | None) -> _Root | None:
    # A P-256 key and root are small. Bound reads even if state is corrupt.
    if directory is None or (record := _read_record(directory, 8193)) is None:
        return None
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    cert_pem, marker, key_pem = record.partition(_KEY_MARKER)
    try:
        if not marker or len(record) > 8192:
            raise ValueError
        cert = x509.load_pem_x509_certificate(cert_pem)
        key = load_pem_private_key(marker + key_pem, password=None)
        cert.verify_directly_issued_by(cert)
        root = _root_details(cert, key)
        if (
            root.status.public_pem != cert_pem
            or not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
            or not cert.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign
        ):
            raise ValueError
        return root
    except (
        ValueError,
        TypeError,
        InvalidSignature,
        UnsupportedAlgorithm,
        x509.DuplicateExtension,
        x509.ExtensionNotFound,
    ):
        raise ForwardCAError("Forward CA state contains an invalid certificate or key.") from None


def _read_record(directory: _State, limit: int) -> bytes | None:
    if not isinstance(directory, int):
        return directory.read(_ROOT, limit)
    try:
        fd = os.open(_ROOT, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as private_file:
        _check_private(fd, 0o600)
        return private_file.read(limit)


def _require_root(directory: _State | None) -> _Root:
    root = _read_root(directory)
    if root is None:
        raise ForwardCAError("Forward CA is not initialized. Run 'privyx cert init'.")
    return root


def _root_details(cert: x509.Certificate, key: object) -> _Root:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    public_key = cert.public_key()
    if (
        not isinstance(key, ec.EllipticCurvePrivateKey)
        or not isinstance(key.curve, ec.SECP256R1)
        or not isinstance(public_key, ec.EllipticCurvePublicKey)
        or public_key.public_numbers() != key.public_key().public_numbers()
    ):
        raise ValueError
    return _Root(
        cert,
        key,
        ForwardCAStatus(
            cert.public_bytes(serialization.Encoding.PEM),
            cert.fingerprint(hashes.SHA256()).hex(),
            cert.not_valid_before_utc,
            cert.not_valid_after_utc,
        ),
    )


def _new_root(now: datetime) -> _Root:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Privyx Forward Proxy CA")])
    not_before = now - _CLOCK_SKEW
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_before + _ROOT_LIFETIME)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(_key_usage(ca=True), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return _root_details(cert, key)


def _key_usage(*, ca: bool) -> x509.KeyUsage:
    from cryptography import x509

    return x509.KeyUsage(
        digital_signature=not ca,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=ca,
        crl_sign=False,
        encipher_only=False,
        decipher_only=False,
    )


def _private_pem(key: EllipticCurvePrivateKey, password: bytes | None = None) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()
        if password is None
        else serialization.BestAvailableEncryption(password),
    )


def _check_pending(directory: _State, *, cleanup: bool) -> None:
    if not isinstance(directory, int):
        directory.check_staging_file(_PENDING, cleanup=cleanup)
        directory.check_leaf_files(cleanup=cleanup)
        return
    try:
        fd = os.open(_PENDING, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    except FileNotFoundError:
        return
    try:
        _check_private(fd, 0o600)
        if cleanup:
            os.unlink(_PENDING, dir_fd=directory)
            os.fsync(directory)
    finally:
        os.close(fd)


def _publish_root(directory: _State, root: _Root) -> None:
    # The active name always contains a complete key/cert pair. An interrupted
    # writer's staging file is discarded when loading or updating the root.
    record = root.status.public_pem + _private_pem(root.key)
    if not isinstance(directory, int):
        directory.publish(_PENDING, _ROOT, record)
        return
    fd = os.open(
        _PENDING, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory
    )
    try:
        with os.fdopen(fd, "wb") as pending:
            _check_private(fd, 0o600)
            pending.write(record)
            pending.flush()
            os.fsync(fd)
        os.replace(_PENDING, _ROOT, src_dir_fd=directory, dst_dir_fd=directory)
    except BaseException:
        with suppress(FileNotFoundError):
            os.unlink(_PENDING, dir_fd=directory)
        raise
    os.fsync(directory)


@contextmanager
def _leaf_file(directory: int, data: bytes) -> Iterator[str]:
    # OpenSSL's path-based API can use an unlinked file via its descriptor.
    # Unlink before writing sensitive bytes so a crash cannot leave a leaf key.
    name = f".leaf-{token_hex(16)}"
    fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
    with os.fdopen(fd, "w+b") as stream:
        try:
            _check_private(fd, 0o600)
        finally:
            os.unlink(name, dir_fd=directory)
        stream.write(data)
        stream.seek(0)
        yield f"/dev/fd/{fd}"


def _leaf_context(
    directory: _State, root: _Root, hostname: str, now: datetime
) -> tuple[ssl.SSLContext, datetime, datetime]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID

    not_before = max(now - _CLOCK_SKEW, root.status.not_before)
    not_after = min(not_before + _LEAF_LIFETIME, root.status.not_after)
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([]))
        .issuer_name(root.cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=True)
        .add_extension(_key_usage(ca=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(root.key.public_key()),
            critical=False,
        )
        .sign(root.key, hashes.SHA256())
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_alpn_protocols(["http/1.1"])

    def check_sni(
        _socket: ssl.SSLSocket | ssl.SSLObject, server_name: str | None, _context: ssl.SSLContext
    ) -> int | None:
        if server_name is None or server_name.lower() != hostname:
            return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
        return None

    context.sni_callback = check_sni
    certificate = leaf.public_bytes(serialization.Encoding.PEM)
    if isinstance(directory, int):
        with (
            _leaf_file(directory, certificate) as certificate_file,
            _leaf_file(directory, _private_pem(key)) as key_file,
        ):
            context.load_cert_chain(certificate_file, key_file)
    else:
        # OpenSSL requires named files on Windows. Encrypt with a one-use password
        # so a process exit leaves no usable leaf private key on disk.
        password = token_hex(32).encode("ascii")
        directory.load_leaf(context, certificate, _private_pem(key, password), password)
    return context, not_before, not_after
