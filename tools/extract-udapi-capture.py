"""Pull the captured udapi document out of the web cache file and redact it.

The cache file is the markdown the fetcher wrote: a header, then the raw document, then a shell
prompt at the end. This script finds the JSON between the first "{" and the last "}" and hands it
to the redaction tool.

Run it with:  python tools/extract-udapi-capture.py <cache.md> <out.json>
"""

import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REDACTOR = os.path.join(HERE, "redact-udapi-capture.py")


def main(argv):
    if len(argv) != 3:
        print(__doc__)
        return 2
    with open(argv[1]) as fh:
        text = fh.read()
    start = text.index("{")
    end = text.rindex("}") + 1
    raw = os.path.join(os.path.dirname(argv[2]), "_udapi_raw.json")
    with open(raw, "w") as fh:
        fh.write(text[start:end])
    try:
        return subprocess.call([sys.executable, REDACTOR, raw, argv[2]])
    finally:
        if os.path.exists(raw):
            os.remove(raw)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
