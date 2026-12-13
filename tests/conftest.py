import pytest
from fastapi.testclient import TestClient

from tests.helpers import make_app


@pytest.fixture
def app():
    return make_app()


@pytest.fixture
def client(app):
    return TestClient(app)


@pytest.fixture
def services(app):
    return app.state.services
