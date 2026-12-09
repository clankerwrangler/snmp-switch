"""Checks for the checked-in OpenAPI specification."""
import json
from pathlib import Path

from switchlab.api import create_app

SCHEMA_PATH = Path(__file__).resolve().parents[1] / "docs" / "openapi.json"


def test_checked_in_openapi_schema_matches_fastapi():
    """Prevent the published README API schema from drifting out of sync with FastAPI."""
    expected = json.dumps(create_app().openapi(), indent=2) + "\n"
    actual = SCHEMA_PATH.read_text(encoding="utf-8")
    assert actual == expected, (
        "docs/openapi.json is out of sync with switchlab.api.create_app().openapi(); "
        "regenerate it with json.dumps(create_app().openapi(), indent=2) + '\\n'."
    )
