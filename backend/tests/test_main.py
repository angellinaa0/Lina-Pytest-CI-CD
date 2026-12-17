import pytest
from fastapi.testclient import TestClient
from main import app, get_db
import sqlite3


@pytest.fixture
def client(tmp_path, monkeypatch):
    test_db = tmp_path / "test_users.db"

    def get_test_db():
        connection = sqlite3.connect(test_db)
        connection.row_factory = sqlite3.Row
        return connection

    monkeypatch.setattr("main.get_db", get_test_db)

    with get_test_db() as connection:
        connection.execute("""
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            )
        """)

    return TestClient(app)


def test_home_page(client):
    response = client.get("/")

    assert response.status_code == 200
    assert response.json()["message"] == "Lina API is working"


def test_get_products(client):
    response = client.get("/api/products")

    assert response.status_code == 200
    assert len(response.json()) == 7


def test_get_product(client):
    response = client.get("/api/products/1")

    assert response.status_code == 200
    assert response.json()["name"] == "Golden Elegance"


def test_product_not_found(client):
    response = client.get("/api/products/999")

    assert response.status_code == 404


def test_register_user(client):
    response = client.post(
        "/api/auth/register",
        json={
            "name": "Test User",
            "email": "test@example.com",
            "password": "123456"
        }
    )

    assert response.status_code == 200
    assert response.json()["user"]["email"] == "test@example.com"


def test_login_user(client):
    client.post(
        "/api/auth/register",
        json={
            "name": "Test User",
            "email": "login@example.com",
            "password": "123456"
        }
    )

    response = client.post(
        "/api/auth/login",
        json={
            "email": "login@example.com",
            "password": "123456"
        }
    )

    assert response.status_code == 200
    assert "access_token" in response.json()
