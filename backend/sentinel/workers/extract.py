"""Child process that reads one document from stdin and writes JSON to stdout. See core/documents.py."""

from __future__ import annotations

import json
import sys


def main() -> None:
    try:
        import resource  # POSIX only; on Windows the parent's timeout is the only limit

        resource.setrlimit(resource.RLIMIT_AS, (768 * 1024 * 1024,) * 2)
        resource.setrlimit(resource.RLIMIT_CPU, (20, 20))
        resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    except (ImportError, ValueError, OSError):
        pass

    from sentinel.core.documents import DocumentError, extract_in_process, to_json

    try:
        result = to_json(extract_in_process(sys.argv[1], sys.stdin.buffer.read()))
    except DocumentError as e:
        result = json.dumps({"error": str(e)})
    except Exception:  # hostile input can raise anything; details stay out of the reply
        result = json.dumps({"error": "The document could not be read"})
    sys.stdout.write(result)


if __name__ == "__main__":
    main()
