"""Credential boundaries against the disposable Range API."""
import uuid

import pytest


@pytest.mark.parametrize("username,password", [
    ("", "valid"), (" ", "valid"), ("user", ""), ("user", " "),
    ("u" * 129, "valid"), ("user", "x" * 73), ("user", "é" * 37),
    ("user", "secret\x00value"), ("control\nname", "valid"),
])
def test_invalid_credentials_are_rejected_without_echo(client, username, password):
    response = client.post("/auth/register", json={"username": username, "password": password})
    assert response.status_code == 422
    assert all("input" not in error for error in response.json()["detail"])
    response = client.post("/auth/login", data={"username": username, "password": password})
    assert response.status_code == 422


def test_utf8_byte_boundary_and_exact_password_login(client):
    username = "unicode_" + uuid.uuid4().hex
    password = "é" * 36
    assert client.post("/auth/register", json={"username": username, "password": password}).status_code == 201
    assert client.post("/auth/login", data={"username": username, "password": password}).status_code == 200
    assert client.post("/auth/login", data={"username": username, "password": password[:-1]}).status_code == 401