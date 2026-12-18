"""Reading and parsing one input file.

The checks run in a fixed order, so a file with several faults always gets the
same refusal: path and file type, then size, then encoding, then nesting depth
and JSON syntax. Schema checks are a separate step in schema.py.

Every path component is opened relative to the descriptor of the directory
before it, with symbolic links refused at each step. A "." or ".." component is
walked like any other, so "file/." is refused because a regular file is not a
directory, just as the operating system would refuse it. A component is examined
with a no-follow stat before it is opened, so a named pipe, a device or a
directory is refused without being opened, and the final file is checked
again through the descriptor that was actually opened.
"""

import json
import os
import stat

from .errors import INPUT_ENCODING, INPUT_JSON, INPUT_LIMIT, INPUT_PATH, INPUT_SIZE, Refusal

MAX_BYTES = 262144
MAX_DEPTH = 8

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_BOM = b"\xef\xbb\xbf"


def _open_regular(path):
    """Return a descriptor for a regular file reached without any symbolic link."""
    if not isinstance(path, str) or not path or "\x00" in path:
        raise Refusal(INPUT_PATH)
    absolute = path.startswith("/")
    parts = [part for part in path.split("/") if part != ""]
    if not parts or path.endswith("/"):
        raise Refusal(INPUT_PATH)
    directory = None
    try:
        directory = os.open("/" if absolute else ".", _DIR_FLAGS)
        for part in parts[:-1]:
            info = os.stat(part, dir_fd=directory, follow_symlinks=False)
            if not stat.S_ISDIR(info.st_mode):
                raise Refusal(INPUT_PATH)
            child = os.open(part, _DIR_FLAGS, dir_fd=directory)
            os.close(directory)
            directory = child
        name = parts[-1]
        before = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if not stat.S_ISREG(before.st_mode):
            raise Refusal(INPUT_PATH)
        descriptor = os.open(name, _FILE_FLAGS, dir_fd=directory)
    except OSError:
        raise Refusal(INPUT_PATH) from None
    finally:
        if directory is not None:
            os.close(directory)
    try:
        after = os.fstat(descriptor)
        if not stat.S_ISREG(after.st_mode) or (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino):
            raise Refusal(INPUT_PATH)
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def read_bounded(path):
    """Read at most MAX_BYTES from a regular file; one byte more is a refusal."""
    descriptor = _open_regular(path)
    try:
        chunks = []
        remaining = MAX_BYTES + 1
        while remaining > 0:
            try:
                chunk = os.read(descriptor, min(remaining, 65536))
            except OSError:
                raise Refusal(INPUT_PATH) from None
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    finally:
        os.close(descriptor)
    data = b"".join(chunks)
    if len(data) > MAX_BYTES:
        raise Refusal(INPUT_SIZE)
    return data


def _depth(text):
    """Deepest container nesting, counted outside strings. The root object is depth 1."""
    deepest = level = 0
    in_string = escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            level += 1
            deepest = max(deepest, level)
        elif char in "]}":
            level -= 1
    return deepest


def _reject_duplicates(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise ValueError("duplicate key")
        seen[key] = value
    return seen


def _reject_constant(_name):
    raise ValueError("non-finite number")


# An integer token longer than any valid tick is never converted. It becomes a
# value that no schema field accepts. A well-formed number out of range is then
# refused as INPUT_SCHEMA, not as a syntax fault, and the interpreter never
# builds a huge integer.
_MAX_INTEGER_DIGITS = 7
OUT_OF_RANGE = type("OutOfRangeInteger", (), {"__slots__": ()})()


def _parse_int(token):
    digits = token[1:] if token.startswith("-") else token
    if len(digits) > _MAX_INTEGER_DIGITS:
        return OUT_OF_RANGE
    return int(token)


def decode(data):
    """Turn raw bytes into a JSON value, or refuse with exactly one code."""
    if data.startswith(_BOM):
        raise Refusal(INPUT_ENCODING)
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise Refusal(INPUT_ENCODING) from None
    if _depth(text) > MAX_DEPTH:
        raise Refusal(INPUT_LIMIT)
    try:
        # strict=False lets a raw control character through the parser, so the
        # schema step refuses it as INPUT_SCHEMA, as the contract requires.
        return json.loads(
            text, strict=False, object_pairs_hook=_reject_duplicates, parse_constant=_reject_constant,
            parse_int=_parse_int,
        )
    except RecursionError:
        raise Refusal(INPUT_LIMIT) from None
    except ValueError:
        raise Refusal(INPUT_JSON) from None


def load(path):
    return decode(read_bounded(path))
