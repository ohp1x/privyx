"""Tests for a forward CA using synthetic DNS names and isolated state."""

from __future__ import annotations

import os
import ssl
import stat
import subprocess
import sys
import traceback
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from importlib import import_module
from pathlib import Path
from threading import Barrier

import pytest

from privyx.security import _forward_ca
from privyx.security._forward_ca import ForwardCA, ForwardCAError

HOST = "provider.example.test"
OTHER_HOST = "other.example.test"


@pytest.fixture
def state_path(tmp_path: Path) -> Path:
    if os.name == "nt":
        import_module("win32security")
    elif os.name != "posix":
        pytest.skip("Requires POSIX or Windows private state")
    pytest.importorskip("cryptography")
    return tmp_path.resolve() / "state"


def _assert_state_files(state: Path) -> None:
    names = {"root.private.pem"}
    if os.name == "nt":
        names.add(".state.lock")
    assert {path.name for path in state.iterdir()} == names


def _handshake(server_context: ssl.SSLContext, pem: bytes | None, hostname: str) -> bytes:
    # No network or platform trust. OpenSSL verifies the peer supplied to these BIOs.
    client_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client_context.verify_flags |= ssl.VERIFY_X509_STRICT
    client_context.set_alpn_protocols(["h2", "http/1.1"])
    if pem is not None:
        client_context.load_verify_locations(cadata=pem.decode("ascii"))
    server_in, server_out = ssl.MemoryBIO(), ssl.MemoryBIO()
    client_in, client_out = ssl.MemoryBIO(), ssl.MemoryBIO()
    server = server_context.wrap_bio(server_in, server_out, server_side=True)
    client = client_context.wrap_bio(client_in, client_out, server_hostname=hostname)
    for _ in range(10):
        completed = 0
        for endpoint, outgoing, peer_incoming in (
            (client, client_out, server_in),
            (server, server_out, client_in),
        ):
            try:
                endpoint.do_handshake()
            except ssl.SSLWantReadError:
                pass
            except ssl.SSLError:
                if endpoint is server and outgoing.pending:
                    # Read the wire alert on the client even when OpenSSL
                    # reports a callback failure on the server first.
                    client_in.write(outgoing.read())
                    client.do_handshake()
                raise
            else:
                completed += 1
            peer_incoming.write(outgoing.read())
        if completed == 2:
            assert client.selected_alpn_protocol() == "http/1.1"
            peer_cert = client.getpeercert(binary_form=True)
            assert peer_cert is not None
            return peer_cert
    pytest.fail("TLS handshake stalled")


def test_root_identity_and_public_export(state_path: Path) -> None:
    from cryptography import x509

    ca = ForwardCA(state_path)
    assert ca.status() is None
    assert not state_path.exists()
    with pytest.raises(ForwardCAError, match="not initialized"):
        ca.load()
    with pytest.raises(ForwardCAError, match="not initialized"):
        ca.rotate()

    root = ca.init()
    assert ForwardCA(state_path).init() == ca.status() == ca.load() == root
    assert root != ForwardCA(state_path.with_name("another-install")).init()
    private_file = state_path / "root.private.pem"
    _assert_state_files(state_path)
    if os.name == "posix":
        assert stat.S_IMODE(state_path.stat().st_mode) == 0o700
        assert stat.S_IMODE(private_file.stat().st_mode) == 0o600
    assert b"PRIVATE KEY" in private_file.read_bytes()
    assert b"PRIVATE KEY" not in root.public_pem
    assert "PRIVATE KEY" not in repr(root)
    assert len(x509.load_pem_x509_certificates(root.public_pem)) == 1
    assert (
        root.fingerprint == sha256(ssl.PEM_cert_to_DER_cert(root.public_pem.decode())).hexdigest()
    )
    assert root.not_after - root.not_before == timedelta(days=365)
    assert root.not_before.tzinfo is root.not_after.tzinfo is UTC


def test_concurrent_init_shares_one_root_across_processes(state_path: Path) -> None:
    code = """
from pathlib import Path
import sys
from privyx.security._forward_ca import ForwardCA
print(ForwardCA(Path(sys.argv[1])).init().fingerprint)
"""
    start = Barrier(4)

    def initialize() -> str:
        start.wait(timeout=10)
        result = subprocess.run(
            [sys.executable, "-c", code, str(state_path)],
            check=True,
            capture_output=True,
            text=True,
            timeout=15,
        )
        return result.stdout.strip()

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = [pool.submit(initialize) for _ in range(4)]
        assert {result.result() for result in results} == {ForwardCA(state_path).init().fingerprint}


@pytest.mark.parametrize("location", ["directory", "ancestor", "root.private.pem", ".root.pending"])
def test_refuses_symlinks(state_path: Path, location: str) -> None:
    other = state_path.with_name("other")
    root = ForwardCA(other).init()
    try:
        if location in {"directory", "ancestor"}:
            state_path.symlink_to(other, target_is_directory=True)
            if location == "ancestor":
                state_path /= "nested"
        else:
            ForwardCA(state_path).init()
            (state_path / location).unlink(missing_ok=True)
            (state_path / location).symlink_to(other / "root.private.pem")
    except OSError as exc:
        if os.name == "nt" and getattr(exc, "winerror", None) == 1314:
            pytest.skip("Windows runner lacks symbolic link privilege; junctions tested separately")
        raise
    with pytest.raises(ForwardCAError, match="Check the path"):
        ForwardCA(state_path).init()
    assert ForwardCA(other).load() == root


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_refuses_nonprivate_state(state_path: Path) -> None:
    ca = ForwardCA(state_path)
    ca.init()
    state_path.chmod(0o755)
    with pytest.raises(ForwardCAError, match="permissions"):
        ca.load()
    state_path.chmod(0o700)
    (state_path / "root.private.pem").chmod(0o640)
    with pytest.raises(ForwardCAError, match="permissions"):
        ca.load()


def test_refuses_existing_hard_link_to_private_key(state_path: Path) -> None:
    ca = ForwardCA(state_path)
    ca.init()
    os.link(state_path / "root.private.pem", state_path / "duplicate")
    with pytest.raises(ForwardCAError, match="permissions"):
        ca.load()


@pytest.mark.skipif(sys.platform != "darwin", reason="Requires macOS extended ACLs")
def test_macos_rejects_extended_acl_on_private_key(state_path: Path) -> None:
    ca = ForwardCA(state_path)
    ca.init()
    subprocess.run(
        ["/bin/chmod", "+a", "everyone allow read", str(state_path / "root.private.pem")],
        check=True,
        timeout=10,
    )
    with pytest.raises(ForwardCAError, match="permissions"):
        ca.load()


def test_corrupt_state_fails_without_echoing_or_replacing_key(state_path: Path) -> None:
    ca = ForwardCA(state_path)
    ca.init()
    private_file = state_path / "root.private.pem"
    fake_pem = b"-----BEGIN PRIVATE KEY-----\nsynthetic-error-canary\n-----END PRIVATE KEY-----\n"
    private_file.write_bytes(fake_pem)
    with pytest.raises(ForwardCAError, match="invalid certificate or key") as exc:
        ca.init()
    assert "synthetic-error-canary" not in "".join(traceback.format_exception(exc.value))
    assert private_file.read_bytes() == fake_pem


def test_root_key_mismatch_fails_closed(state_path: Path) -> None:
    ca = ForwardCA(state_path)
    root = ca.init()
    other = state_path.with_name("other")
    other_root = ForwardCA(other).init()
    other_private = (other / "root.private.pem").read_bytes()
    (state_path / "root.private.pem").write_bytes(
        root.public_pem + other_private[len(other_root.public_pem) :]
    )
    with pytest.raises(ForwardCAError, match="invalid certificate or key"):
        ca.load()


@pytest.mark.parametrize(
    "hostname",
    [
        "",
        "*.example.test",
        "example.test.",
        "-x.example.test",
        "x-.example.test",
        "https://example.test",
        "example.test:443",
        "alice@example.test",
        "a..test",
        "a_b.test",
        "127.0.0.1",
        "::1",
        "0x7f.1",
        "localhost",
        "é.example.test",
        "x\n.test",
        "x" * 64 + ".test",
        ("x" * 63 + ".") * 4 + "test",
    ],
)
def test_rejects_invalid_dns_names(state_path: Path, hostname: str) -> None:
    with pytest.raises(ForwardCAError, match="valid ASCII DNS hostname"):
        ForwardCA(state_path).server_context(hostname)


def test_serves_only_the_dns_name_in_its_san(state_path: Path) -> None:
    from cryptography import x509
    from cryptography.x509.oid import ExtendedKeyUsageOID

    ca = ForwardCA(state_path)
    root = ca.init()
    context = ca.server_context(HOST)
    assert context is ca.server_context(HOST.upper())
    leaf = x509.load_der_x509_certificate(_handshake(context, root.public_pem, HOST))
    assert list(leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value) == [
        x509.DNSName(HOST)
    ]
    assert list(leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value) == [
        ExtendedKeyUsageOID.SERVER_AUTH
    ]
    assert not leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    assert root.not_before <= leaf.not_valid_before_utc < leaf.not_valid_after_utc <= root.not_after
    assert leaf.not_valid_after_utc - leaf.not_valid_before_utc <= timedelta(days=1)
    for wrong_host in (OTHER_HOST, "127.0.0.1"):  # IP literals omit SNI.
        with pytest.raises(ssl.SSLError, match="UNRECOGNIZED_NAME") as error:
            _handshake(context, root.public_pem, wrong_host)
        assert isinstance(error.value.__context__, ssl.SSLError)
    second = ca.server_context(OTHER_HOST)
    assert second is not context
    _handshake(second, root.public_pem, OTHER_HOST)
    _assert_state_files(state_path)


def test_leaf_expiry_is_clipped_to_the_root(
    state_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from cryptography import x509

    now = datetime.now(UTC).replace(microsecond=0)
    monkeypatch.setattr(
        _forward_ca, "_now", lambda: now - timedelta(days=365) + timedelta(minutes=10)
    )
    ca = ForwardCA(state_path)
    root = ca.init()
    monkeypatch.setattr(_forward_ca, "_now", lambda: now)
    leaf = x509.load_der_x509_certificate(
        _handshake(ca.server_context(HOST), root.public_pem, HOST)
    )
    assert leaf.not_valid_after_utc == root.not_after
    assert leaf.not_valid_before_utc >= root.not_before


@pytest.mark.parametrize("offset", [timedelta(days=-1), timedelta(days=365)])
def test_invalid_root_time_rejects_load_and_cached_context(
    state_path: Path, monkeypatch: pytest.MonkeyPatch, offset: timedelta
) -> None:
    now = _forward_ca._now()
    ca = ForwardCA(state_path)
    root = ca.init()
    ca.server_context(HOST)
    monkeypatch.setattr(_forward_ca, "_now", lambda: now + offset)
    assert ca.status() == root
    with pytest.raises(ForwardCAError, match="validity period"):
        ca.load()
    with pytest.raises(ForwardCAError, match="validity period"):
        ca.server_context(HOST)


def test_cache_renews_expired_leaves_and_is_bounded(
    state_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ca = ForwardCA(state_path)
    ca.init()
    monkeypatch.setattr(_forward_ca, "_CACHE_SIZE", 2)
    first = ca.server_context(HOST)
    second = ca.server_context(OTHER_HOST)
    assert ca.server_context(HOST) is first
    ca.server_context("third.example.test")
    assert ca.server_context(HOST) is first
    renewed = ca.server_context(OTHER_HOST)
    assert renewed is not second
    later = _forward_ca._now() + timedelta(days=1)
    monkeypatch.setattr(_forward_ca, "_now", lambda: later)
    assert ca.server_context(OTHER_HOST) is not renewed


def test_rotation_invalidates_cached_contexts_and_changes_client_trust(state_path: Path) -> None:
    ca = ForwardCA(state_path)
    root = ca.init()
    old_context = ca.server_context(HOST)
    _handshake(old_context, root.public_pem, HOST)
    rotated = ForwardCA(state_path).rotate()
    assert rotated.fingerprint != root.fingerprint
    assert ca.load() == rotated
    context = ca.server_context(HOST)
    assert context is not old_context
    with pytest.raises(ssl.SSLCertVerificationError):
        _handshake(context, root.public_pem, HOST)
    _handshake(context, rotated.public_pem, HOST)
    _assert_state_files(state_path)


def test_pinned_context_rejects_rotation_by_another_process(
    state_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ca = ForwardCA(state_path)
    startup = ca.init()
    cached = ca.server_context(HOST)
    assert ca.server_context(HOST, expected_fingerprint=startup.fingerprint) is cached
    code = """
import sys
from privyx.security._forward_ca import ForwardCA
ForwardCA(sys.argv[1]).rotate()
"""
    subprocess.run([sys.executable, "-c", code, str(state_path)], check=True, timeout=15)

    def unexpected_issuance(*args: object) -> None:
        pytest.fail("A pinned listener must reject the new root before issuing a leaf")

    with monkeypatch.context() as issuing:
        issuing.setattr(_forward_ca, "_leaf_context", unexpected_issuance)
        for hostname in (HOST, OTHER_HOST):
            with pytest.raises(ForwardCAError, match="changed since startup"):
                ca.server_context(hostname, expected_fingerprint=startup.fingerprint)

    restarted = ForwardCA(state_path)
    active = restarted.load()
    assert active.fingerprint != startup.fingerprint
    context = restarted.server_context(HOST, expected_fingerprint=active.fingerprint)
    _handshake(context, active.public_pem, HOST)
    assert ca.server_context(HOST) is not cached


def test_rotation_recovers_from_process_exit_before_publication(state_path: Path) -> None:
    ca = ForwardCA(state_path)
    root = ca.init()
    code = """
import os
import sys
from privyx.security._forward_ca import ForwardCA
if os.name == "nt":
    import win32file
    set_information = win32file.SetFileInformationByHandle
    def crash_at_rename(handle, kind, information):
        if kind == win32file.FileRenameInfo:
            os._exit(41)
        return set_information(handle, kind, information)
    win32file.SetFileInformationByHandle = crash_at_rename
else:
    os.replace = lambda *args, **kwargs: os._exit(41)
ForwardCA(sys.argv[1]).rotate()
"""
    result = subprocess.run([sys.executable, "-c", code, str(state_path)], timeout=15)
    assert result.returncode == 41
    assert ca.status() == root
    pending = state_path / ".root.pending"
    if os.name == "nt":
        _assert_windows_owner_dacl(pending)
    else:
        assert stat.S_IMODE(pending.stat().st_mode) == 0o600
    assert ca.load(cleanup_pending=False) == root
    assert pending.exists()
    assert ca.load() == root
    assert not pending.exists()
    assert ca.rotate() != root


def test_context_load_failure_sanitizes_error_and_leaves_no_leaf_files(
    state_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ca = ForwardCA(state_path)
    ca.init()

    def fail_load(
        _context: ssl.SSLContext,
        certfile: str | Path,
        keyfile: str | Path,
        password: bytes | None = None,
    ) -> None:
        if os.name == "nt":
            assert password is not None
            assert b"ENCRYPTED PRIVATE KEY" in Path(keyfile).read_bytes()
            assert b"PRIVATE KEY" not in Path(certfile).read_bytes()
            _assert_windows_owner_dacl(Path(keyfile))
            _assert_windows_owner_dacl(Path(certfile))
        else:
            assert stat.S_IMODE(os.fstat(int(Path(keyfile).name)).st_mode) == 0o600
            assert stat.S_IMODE(os.fstat(int(Path(certfile).name)).st_mode) == 0o600
        raise ssl.SSLError("synthetic-error-canary")

    monkeypatch.setattr(ssl.SSLContext, "load_cert_chain", fail_load)
    with pytest.raises(ForwardCAError) as exc:
        ca.server_context(HOST)
    assert "synthetic-error-canary" not in "".join(traceback.format_exception(exc.value))
    _assert_state_files(state_path)


def test_does_not_load_or_modify_system_trust(
    state_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unexpected(*args: object, **kwargs: object) -> None:
        pytest.fail("Unexpected access to OS trust")

    monkeypatch.setattr(ssl.SSLContext, "load_default_certs", unexpected)
    monkeypatch.setattr(ssl.SSLContext, "set_default_verify_paths", unexpected)
    monkeypatch.setattr(ssl, "create_default_context", unexpected)
    monkeypatch.setattr(subprocess, "Popen", unexpected)

    ca = ForwardCA(state_path)
    for operation in (ca.init, ca.rotate):
        root = operation()
        context = ca.server_context(HOST)
        _handshake(context, root.public_pem, HOST)
        with pytest.raises(ssl.SSLCertVerificationError):
            _handshake(context, None, HOST)
    assert list(state_path.parent.iterdir()) == [state_path]


def test_crypto_dependency_is_lazy(tmp_path: Path) -> None:
    state = tmp_path / "state"
    code = """
import importlib.abc
import sys

class MissingExtra(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname == "cryptography":
            raise ModuleNotFoundError("synthetic-error-canary")

sys.meta_path.insert(0, MissingExtra())
from privyx.security._forward_ca import ForwardCA, ForwardCAError
ca = ForwardCA(sys.argv[1])
try:
    ca.init()
except ForwardCAError as exc:
    assert "privyx[forward]" in str(exc)
else:
    raise AssertionError("initialized without cryptography")
"""
    subprocess.run([sys.executable, "-c", code, str(state)], check=True, timeout=15)
    assert not state.exists()


@pytest.mark.skipif(os.name != "nt", reason="Requires a native Windows NTFS filesystem")
def test_windows_creates_protected_owner_dacl(state_path: Path) -> None:
    security = import_module("win32security")
    constants = import_module("win32con")
    rights = import_module("ntsecuritycon")
    foreign = security.ConvertStringSidToSid("S-1-1-0")
    dacl = security.GetNamedSecurityInfo(
        str(state_path.parent),
        security.SE_FILE_OBJECT,
        security.DACL_SECURITY_INFORMATION,
    ).GetSecurityDescriptorDacl()
    dacl.AddAccessAllowedAceEx(
        security.ACL_REVISION,
        constants.OBJECT_INHERIT_ACE | constants.CONTAINER_INHERIT_ACE | constants.INHERIT_ONLY_ACE,
        rights.FILE_GENERIC_READ,
        foreign,
    )
    security.SetNamedSecurityInfo(
        str(state_path.parent),
        security.SE_FILE_OBJECT,
        security.DACL_SECURITY_INFORMATION,
        None,
        None,
        dacl,
        None,
    )
    ForwardCA(state_path).init()
    for path in (state_path, state_path / "root.private.pem", state_path / ".state.lock"):
        _assert_windows_owner_dacl(path)


def _assert_windows_owner_dacl(path: Path) -> None:
    from contextlib import closing

    api = import_module("win32api")
    security = import_module("win32security")
    constants = import_module("win32con")
    rights = import_module("ntsecuritycon")
    with closing(
        security.OpenProcessToken(api.GetCurrentProcess(), constants.TOKEN_QUERY)
    ) as token:
        owner = security.GetTokenInformation(token, security.TokenUser)[0]
    descriptor = security.GetNamedSecurityInfo(
        str(path),
        security.SE_FILE_OBJECT,
        security.OWNER_SECURITY_INFORMATION | security.DACL_SECURITY_INFORMATION,
    )
    assert descriptor.GetSecurityDescriptorOwner() == owner
    assert descriptor.GetSecurityDescriptorControl()[0] & security.SE_DACL_PROTECTED
    dacl = descriptor.GetSecurityDescriptorDacl()
    assert dacl.GetAceCount() == 1
    assert dacl.GetAce(0) == ((constants.ACCESS_ALLOWED_ACE_TYPE, 0), rights.FILE_ALL_ACCESS, owner)


@pytest.mark.skipif(os.name != "nt", reason="Requires a native Windows NTFS filesystem")
@pytest.mark.parametrize(
    "target",
    [".", "root.private.pem", ".root.pending", ".state.lock", ".leaf.key.pem", ".leaf.cert.pem"],
)
def test_windows_refuses_broad_existing_dacl(state_path: Path, target: str) -> None:
    security = import_module("win32security")
    rights = import_module("ntsecuritycon")
    ca = ForwardCA(state_path)
    ca.init()
    path = state_path / target
    if target in {".root.pending", ".leaf.key.pem", ".leaf.cert.pem"}:
        path.touch()
    dacl = security.GetNamedSecurityInfo(
        str(path),
        security.SE_FILE_OBJECT,
        security.DACL_SECURITY_INFORMATION,
    ).GetSecurityDescriptorDacl()
    dacl.AddAccessAllowedAce(
        security.ACL_REVISION, rights.FILE_GENERIC_READ, security.ConvertStringSidToSid("S-1-1-0")
    )
    security.SetNamedSecurityInfo(
        str(path),
        security.SE_FILE_OBJECT,
        security.DACL_SECURITY_INFORMATION,
        None,
        None,
        dacl,
        None,
    )
    for cleanup in (False, True):
        with pytest.raises(ForwardCAError, match="permissions"):
            ca.load(cleanup_pending=cleanup)
        assert path.exists()


@pytest.mark.skipif(os.name != "nt", reason="Requires a native Windows NTFS filesystem")
@pytest.mark.parametrize("name", [".root.pending", ".leaf.key.pem", ".leaf.cert.pem"])
def test_windows_refuses_readonly_staging(state_path: Path, name: str) -> None:
    windows = import_module("privyx.security._forward_ca_windows")
    ca = ForwardCA(state_path)
    root = ca.init()
    with windows.open_state(state_path, create=False) as state:
        with state.open_file(name, windows.win32con.GENERIC_WRITE, windows.win32con.CREATE_NEW):
            pass

    staged = state_path / name
    staged.write_bytes(b"interrupted staging fixture")
    _assert_windows_owner_dacl(staged)
    attributes = windows.win32file.GetFileAttributes(str(staged))
    readonly = attributes | windows.win32con.FILE_ATTRIBUTE_READONLY
    windows.win32file.SetFileAttributes(str(staged), readonly)
    try:
        for cleanup in (False, True):
            with pytest.raises(ForwardCAError, match="permissions"):
                ca.load(cleanup_pending=cleanup)
            assert staged.read_bytes() == b"interrupted staging fixture"
            assert windows.win32file.GetFileAttributes(str(staged)) == readonly
    finally:
        windows.win32file.SetFileAttributes(str(staged), attributes)

    assert ca.load(cleanup_pending=False) == root
    assert staged.exists()
    assert ca.load() == root
    _assert_state_files(state_path)


@pytest.mark.skipif(os.name != "nt", reason="Requires a native Windows NTFS filesystem")
def test_windows_refuses_junction_ancestor(state_path: Path) -> None:
    other = state_path.with_name("junction-target")
    root = ForwardCA(other).init()
    subprocess.run(
        [os.environ["ComSpec"], "/d", "/c", "mklink", "/J", str(state_path), str(other)],
        check=True,
        capture_output=True,
        timeout=10,
    )
    try:
        for state in (state_path, state_path / "new"):
            with pytest.raises(ForwardCAError, match="permissions"):
                ForwardCA(state).init()
        assert ForwardCA(other).load() == root
        assert not (other / "new").exists()
    finally:
        state_path.rmdir()


@pytest.mark.skipif(os.name != "nt", reason="Requires a native Windows NTFS filesystem")
def test_windows_recovers_encrypted_leaf_after_process_exit(state_path: Path) -> None:
    ca = ForwardCA(state_path)
    root = ca.init()
    code = """
import os
import ssl
import sys
from privyx.security._forward_ca import ForwardCA
ssl.SSLContext.load_cert_chain = lambda *args: os._exit(42)
ForwardCA(sys.argv[1]).server_context(sys.argv[2])
"""
    result = subprocess.run([sys.executable, "-c", code, str(state_path), HOST], timeout=15)
    assert result.returncode == 42
    staged_key = state_path / ".leaf.key.pem"
    _assert_windows_owner_dacl(staged_key)
    assert staged_key.read_bytes().startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
    assert ca.load(cleanup_pending=False) == root
    assert staged_key.exists()
    assert (state_path / ".leaf.cert.pem").exists()
    assert ca.load() == root
    _assert_state_files(state_path)
    _handshake(ca.server_context(HOST), root.public_pem, HOST)


def test_separate_ca_only_accepts_its_own_root(state_path: Path) -> None:
    first = ForwardCA(state_path)
    second = ForwardCA(state_path.with_name("separate"))
    first_root, second_root = first.init(), second.init()
    for ca, good, wrong in ((first, first_root, second_root), (second, second_root, first_root)):
        context = ca.server_context(HOST)
        _handshake(context, good.public_pem, HOST)
        with pytest.raises(ssl.SSLCertVerificationError):
            _handshake(context, wrong.public_pem, HOST)
