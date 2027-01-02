"""Start the packaged application without a global Python environment."""
import os
from pathlib import Path
import runpy
import site
import sys

ROOT=Path(__file__).resolve().parent
os.chdir(ROOT)
site.addsitedir(str(ROOT/"vendor"))
sys.path.insert(0,str(ROOT))
os.environ["STREAMLIT_GLOBAL_DEVELOPMENT_MODE"]="false"
os.environ["STREAMLIT_BROWSER_GATHER_USAGE_STATS"]="false"
if "--check" in sys.argv:
    from streamlit.testing.v1 import AppTest
    from importlib.metadata import distributions
    import json
    app=AppTest.from_file(str(ROOT/"app.py"),default_timeout=50).run()
    if app.exception or app.selectbox(key="area").value!="Operational":
        raise RuntimeError(str(app.exception))
    (ROOT/"dependencies.json").write_text(json.dumps(sorted(
        (d.name,d.version) for d in distributions(path=[str(ROOT/"vendor")])
    ),indent=2))
    print("Operational dashboard loaded")
else:
    runpy.run_path(str(ROOT/"dashboard.py"),run_name="__main__")
