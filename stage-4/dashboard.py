"""The operations dashboard page, served as a single self-contained HTML file."""
import os

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboard.html"), encoding="utf-8") as fh:
    PAGE = fh.read()
