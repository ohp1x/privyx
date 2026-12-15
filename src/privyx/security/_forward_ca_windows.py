"""Private ForwardCA state on local Windows NTFS volumes."""

from __future__ import annotations

import os
import re
import ssl
from collections.abc import Iterator
from contextlib import ExitStack, closing, contextmanager
from importlib import import_module
from pathlib import Path
from typing import Any

win32api = import_module("win32api")
win32con = import_module("win32con")
win32file = import_module("win32file")
win32security = import_module("win32security")
pywintypes = import_module("pywintypes")
winerror = import_module("winerror")
ntsecuritycon = import_module("ntsecuritycon")

_LOCK = ".state.lock"
_LEAF_CERT = ".leaf.cert.pem"
_LEAF_KEY = ".leaf.key.pem"
_MISSING = (winerror.ERROR_FILE_NOT_FOUND, winerror.ERROR_PATH_NOT_FOUND)
_READ = win32con.READ_CONTROL | ntsecuritycon.FILE_READ_ATTRIBUTES
_SHARE = win32con.FILE_SHARE_READ | win32con.FILE_SHARE_WRITE


def _current_user() -> Any:
    with closing(
        win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
    ) as token:
        return win32security.GetTokenInformation(token, win32security.TokenUser)[0]


def _private_attributes(owner: Any) -> Any:
    sid = win32security.ConvertSidToStringSid(owner)
    attributes = pywintypes.SECURITY_ATTRIBUTES()
    attributes.SECURITY_DESCRIPTOR = (
        win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
            f"O:{sid}D:P(A;;FA;;;{sid})", win32security.SDDL_REVISION_1
        )
    )
    return attributes


def _check_security(handle: Any, owner: Any) -> None:
    descriptor = win32security.GetSecurityInfo(
        handle,
        win32security.SE_FILE_OBJECT,
        win32security.OWNER_SECURITY_INFORMATION | win32security.DACL_SECURITY_INFORMATION,
    )
    control, _ = descriptor.GetSecurityDescriptorControl()
    dacl = descriptor.GetSecurityDescriptorDacl()
    if (
        descriptor.GetSecurityDescriptorOwner() != owner
        or not control & win32security.SE_DACL_PROTECTED
        or dacl is None
        or dacl.GetAceCount() != 1
        or dacl.GetAce(0)
        != ((win32con.ACCESS_ALLOWED_ACE_TYPE, 0), ntsecuritycon.FILE_ALL_ACCESS, owner)
    ):
        raise OSError("Forward CA requires an explicit, protected owner-only Windows DACL.")


def _checked_path(handle: Any, *, directory: bool) -> Path:
    info = win32file.GetFileInformationByHandle(handle)
    attributes, links = info[0], info[7]
    if (
        attributes & (win32con.FILE_ATTRIBUTE_REPARSE_POINT | win32con.FILE_ATTRIBUTE_DEVICE)
        or bool(attributes & win32con.FILE_ATTRIBUTE_DIRECTORY) != directory
        or (not directory and links != 1)
    ):
        raise OSError("Invalid forward CA filesystem object.")
    return Path(win32file.GetFinalPathNameByHandle(handle, win32con.VOLUME_NAME_GUID))


def _open_directory(path: Path) -> Any:
    return win32file.CreateFile(
        os.fspath(path),
        _READ,
        win32con.FILE_SHARE_READ,
        None,
        win32con.OPEN_EXISTING,
        win32file.FILE_FLAG_BACKUP_SEMANTICS | win32file.FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )


def _check_volume(path: Path) -> None:
    if not re.fullmatch(r"[A-Za-z]:", path.drive) or len(path.parts) < 2:
        raise OSError("Forward CA requires a state directory on a local Windows drive.")
    if any(
        part.endswith((".", " ")) or any(character in part for character in '<>:"/|?*\0')
        for part in path.parts[1:]
    ):
        raise OSError("Invalid forward CA path component.")
    if win32file.GetDriveType(path.anchor) != win32file.DRIVE_FIXED:
        raise OSError("Forward CA requires a fixed local NTFS volume.")
    _, _, _, flags, filesystem = win32api.GetVolumeInformation(path.anchor)
    if filesystem != "NTFS" or not flags & win32con.FILE_PERSISTENT_ACLS:
        raise OSError("Forward CA requires a fixed local NTFS volume.")


@contextmanager
def open_state(path: Path, *, create: bool) -> Iterator[WindowsState | None]:
    try:
        _check_volume(path)
        owner = _current_user()
        security = _private_attributes(owner)
        with ExitStack() as directories:
            volume = directories.enter_context(closing(_open_directory(Path(path.anchor))))
            current = _checked_path(volume, directory=True)
            if current != Path(current.anchor):
                raise OSError("Forward CA does not accept a redirected drive.")
            # Pin each ancestor without delete sharing, so path-based APIs
            # cannot be redirected through a renamed or replaced ancestor.
            for part in path.parts[1:]:
                candidate = current / part
                try:
                    directory = _open_directory(candidate)
                except pywintypes.error as exc:
                    if exc.winerror not in _MISSING:
                        raise
                    if not create:
                        yield None
                        return
                    try:
                        win32file.CreateDirectory(os.fspath(candidate), security)
                    except pywintypes.error as mkdir_error:
                        if mkdir_error.winerror != winerror.ERROR_ALREADY_EXISTS:
                            raise
                    directory = _open_directory(candidate)
                directories.enter_context(closing(directory))
                actual = _checked_path(directory, directory=True)
                if os.fspath(actual.parent) != os.fspath(current):
                    raise OSError("Forward CA directory was redirected.")
                current = actual

            _check_security(directory, owner)
            state = WindowsState(current, owner, security)
            # Serialize even readers because OpenSSL must reopen the two leaf paths.
            try:
                lock = directories.enter_context(
                    state.open_file(
                        _LOCK,
                        win32con.GENERIC_READ | win32con.GENERIC_WRITE,
                        win32con.OPEN_ALWAYS if create else win32con.OPEN_EXISTING,
                        sharing=_SHARE,
                    )
                )
            except pywintypes.error as exc:
                if exc.winerror not in _MISSING:
                    raise
                yield None
                return
            overlapped = pywintypes.OVERLAPPED()
            win32file.LockFileEx(lock, win32con.LOCKFILE_EXCLUSIVE_LOCK, 1, 0, overlapped)
            try:
                yield state
            finally:
                win32file.UnlockFileEx(lock, 1, 0, overlapped)
    except pywintypes.error:
        raise OSError("Windows could not access private forward CA state.") from None


class WindowsState:
    def __init__(self, path: Path, owner: Any, security: Any) -> None:
        self.path = path
        self._owner = owner
        self._security = security

    @contextmanager
    def open_file(
        self,
        name: str,
        access: int,
        disposition: int,
        *,
        sharing: int = win32con.FILE_SHARE_READ,
    ) -> Iterator[Any]:
        path = self.path / name
        with closing(
            win32file.CreateFile(
                os.fspath(path),
                access | _READ,
                sharing,
                self._security,
                disposition,
                win32file.FILE_FLAG_OPEN_REPARSE_POINT | win32file.FILE_FLAG_BACKUP_SEMANTICS,
                None,
            )
        ) as handle:
            actual = _checked_path(handle, directory=False)
            if os.fspath(actual.parent) != os.fspath(self.path):
                raise OSError("Forward CA file was redirected.")
            _check_security(handle, self._owner)
            yield handle

    def read(self, name: str, limit: int) -> bytes | None:
        try:
            with self.open_file(name, win32con.GENERIC_READ, win32con.OPEN_EXISTING) as handle:
                result, data = win32file.ReadFile(handle, limit)
                if result != 0 or not isinstance(data, bytes):
                    raise OSError("Could not read forward CA state.")
                return data
        except pywintypes.error as exc:
            if exc.winerror not in _MISSING:
                raise
            return None

    def check_staging_file(self, name: str, *, cleanup: bool) -> None:
        try:
            # Check cleanup eligibility while holding the validated file handle.
            with self.open_file(name, win32con.DELETE, win32con.OPEN_EXISTING) as handle:
                attributes = win32file.GetFileInformationByHandle(handle)[0]
                if attributes & win32con.FILE_ATTRIBUTE_READONLY:
                    raise OSError("Cannot remove a read-only forward CA staging file.")
                if cleanup:
                    win32file.SetFileInformationByHandle(
                        handle, win32file.FileDispositionInfo, True
                    )
        except pywintypes.error as exc:
            if exc.winerror not in _MISSING:
                raise

    @staticmethod
    def _write(handle: Any, data: bytes) -> None:
        result, written = win32file.WriteFile(handle, data)
        if result != 0 or written != len(data):
            raise OSError("Could not write forward CA state.")

    def publish(self, pending: str, root: str, record: bytes) -> None:
        with self.open_file(
            pending,
            win32con.GENERIC_WRITE | win32con.DELETE,
            win32con.CREATE_NEW,
        ) as handle:
            try:
                self._write(handle, record)
                win32file.FlushFileBuffers(handle)
                win32file.SetFileInformationByHandle(
                    handle,
                    win32file.FileRenameInfo,
                    {
                        "ReplaceIfExists": True,
                        "RootDirectory": None,
                        "FileName": os.fspath(self.path / root),
                    },
                )
            except BaseException:
                win32file.SetFileInformationByHandle(handle, win32file.FileDispositionInfo, True)
                raise

    def check_leaf_files(self, *, cleanup: bool) -> None:
        self.check_staging_file(_LEAF_KEY, cleanup=cleanup)
        self.check_staging_file(_LEAF_CERT, cleanup=cleanup)

    def load_leaf(
        self, context: ssl.SSLContext, certificate: bytes, encrypted_key: bytes, password: bytes
    ) -> None:
        self.check_leaf_files(cleanup=True)
        try:
            for name, data in ((_LEAF_CERT, certificate), (_LEAF_KEY, encrypted_key)):
                with self.open_file(name, win32con.GENERIC_WRITE, win32con.CREATE_NEW) as handle:
                    self._write(handle, data)
            # Close the write handles before OpenSSL opens the files. Keep read
            # handles to deny replacements and writes during those opens.
            with (
                self.open_file(_LEAF_CERT, win32con.GENERIC_READ, win32con.OPEN_EXISTING),
                self.open_file(_LEAF_KEY, win32con.GENERIC_READ, win32con.OPEN_EXISTING),
            ):
                context.load_cert_chain(self.path / _LEAF_CERT, self.path / _LEAF_KEY, password)
        finally:
            self.check_leaf_files(cleanup=True)
