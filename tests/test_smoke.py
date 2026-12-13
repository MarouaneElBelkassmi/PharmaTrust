"""Smoke test: the application factory builds an app. Proof for step 1 (CI green)."""

from fastapi import FastAPI

from app.main import create_app
from tests.helpers import make_settings


def test_app_factory_builds_a_fastapi_app():
    assert isinstance(create_app(make_settings()), FastAPI)
