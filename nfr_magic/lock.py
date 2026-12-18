"""One writer per output folder: parallel scans, reports and verdict writes must not read each other's half-written files."""
import contextlib, os

_held = {}  # real path of the lock file -> depth, so nested calls in one process do not deadlock


@contextlib.contextmanager
def out_lock(out):
    os.makedirs(out, exist_ok=True)
    path = os.path.realpath(os.path.join(out, ".lock"))
    if _held.get(path):
        _held[path] += 1
        try:
            yield
        finally:
            _held[path] -= 1
        return
    fh = open(path, "a+")
    try:
        try:
            import fcntl
            fcntl.flock(fh, fcntl.LOCK_EX)
        except ImportError:  # Windows: no flock; single writer in practice
            pass
        _held[path] = 1
        yield
    finally:
        _held.pop(path, None)
        fh.close()
