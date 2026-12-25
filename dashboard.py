"""Launch the private dashboard and restore monitors before opening the browser."""
from pathlib import Path
import sys

from streamlit.web import cli
import connections


if __name__ == "__main__":
    connections.restore()
    sys.argv = ["streamlit", "run", str(Path(__file__).with_name("app.py")),
                "--server.address=127.0.0.1"]
    cli.main()
