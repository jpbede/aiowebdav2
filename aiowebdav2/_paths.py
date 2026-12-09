"""Remote path and URL helpers."""

from posixpath import normpath
from urllib.parse import unquote, urlsplit

import yarl

from .exceptions import OptionNotValidError


def _has_relative_component(path: str) -> bool:
    # Also reject encoded dot segments, which some servers decode
    decoded_path = unquote(_path_part(path))
    return any(part in {".", ".."} for part in decoded_path.split("/"))


def _reject_relative_components(name: str, path: str) -> None:
    if _has_relative_component(path):
        raise OptionNotValidError(name=name, value=path)


def normalize_path(path: str, *, directory: bool = False) -> str:
    """Normalize a remote WebDAV path.

    Paths are taken literally, so percent escapes are kept. Only absolute URLs
    are decoded, because their paths are always percent-encoded.
    """
    if (url_path := _absolute_url_path(path)) is not None:
        path = unquote(url_path)
    trailing_slash = path.endswith("/")

    # normpath keeps exactly two leading slashes, so collapse them first
    path = f"/{path.lstrip('/')}"

    normalized = normpath(path)
    if normalized == ".":
        normalized = "/"
    if not normalized.startswith("/"):
        normalized = f"/{normalized}"

    if normalized == "/":
        return normalized
    if directory or trailing_slash:
        return f"{normalized.rstrip('/')}/"
    return normalized


def parent_path(path: str) -> str:
    """Return the parent directory for a remote path."""
    normalized = normalize_path(path).rstrip("/")
    parent = normalized.rsplit("/", 1)[0]
    return "/" if not parent else f"{parent}/"


def basename(path: str) -> str:
    """Return the final path component for a remote path."""
    normalized = normalize_path(path)
    if normalized == "/":
        return ""
    return normalized.rstrip("/").rsplit("/", 1)[-1]


def join_url(base_url: str, root: str, path: str) -> str:
    """Join base URL, configured root, and remote path."""
    url = yarl.URL(base_url)
    _reject_relative_components("base_url", url.path)
    _reject_relative_components("root", root)
    _reject_relative_components("path", path)
    parts = [url.path.strip("/"), root.strip("/"), path.strip("/")]
    joined = "/".join(part for part in parts if part)
    full_path = normalize_path(f"/{joined}", directory=path.endswith("/"))
    return str(url.with_path(full_path))


def base_path(base_url: str, root: str) -> str:
    """Return the URL path prefix hidden from public paths."""
    url = yarl.URL(base_url)
    parts = [url.path.strip("/"), root.strip("/")]
    joined = "/".join(part for part in parts if part)
    return normalize_path(f"/{joined}", directory=True)


def strip_base(path: str, prefix: str, *, directory: bool = False) -> str:
    """Strip a configured base path from a percent-encoded server href."""
    # Prefix with "/" so a colon in a relative name is not parsed as a scheme
    decoded_path = unquote(_path_part(path))
    normalized_path = normalize_path(f"/{decoded_path}", directory=directory)
    normalized_prefix = normalize_path(prefix, directory=True)

    if normalized_path.rstrip("/") == normalized_prefix.rstrip("/"):
        return "/"
    if normalized_path.startswith(normalized_prefix):
        stripped = normalized_path.removeprefix(normalized_prefix)
        return normalize_path(f"/{stripped}", directory=directory)
    return normalized_path


def same_path(left: str, right: str) -> bool:
    """Compare remote paths after normalization."""
    return _comparison_path(left) == _comparison_path(right)


def _comparison_path(path: str) -> str:
    normalized = normalize_path(path)
    if normalized == "/":
        return normalized
    return normalized.rstrip("/")


def _path_part(path: str) -> str:
    url_path = _absolute_url_path(path)
    return path if url_path is None else url_path


def _absolute_url_path(path: str) -> str | None:
    """Return the path of an absolute URL, or None for a plain remote path.

    A path starting with "/" is never parsed as a URL: urlsplit would read
    "//[04] Backups/" as a network-path reference with an IPv6 host and raise.
    """
    if path.startswith("/"):
        return None
    parsed = urlsplit(path)
    return parsed.path if parsed.scheme else None
