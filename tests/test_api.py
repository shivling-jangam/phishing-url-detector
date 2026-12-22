import sqlite3
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.api import app

client = TestClient(app)


def test_health_and_scan_and_storage():
    assert client.get("/health").json() == {"status": "healthy"}
    body = client.post("/scan", json={"url": "http://paypal.com.evil.example/login"}).json()
    assert body["verdict"] == "suspicious" and body["scan_id"] == 1
    assert client.get("/scans/1").json()["host"] == "paypal.com.evil.example"
    assert client.get("/top-hosts").json()["top_hosts"][0]["scans"] == 1
    assert client.get("/scans").json()["scans"][0]["id"] == 1


def test_batch_and_no_save():
    urls = ["https://github.com/", "http://192.0.2.1/login", ""]
    body = client.post("/scan/batch", json={"urls": urls}).json()
    assert body["count"] == 3 and body["saved"] == 2
    body = client.post("/scan/batch", json={"urls": urls, "save": False}).json()
    assert "saved" not in body


def test_validation_and_errors():
    assert client.post("/scan", json={}).status_code == 422
    assert client.post("/scan", json={"url": "x" * 5000}).status_code == 422
    assert client.post("/scan/batch", json={"urls": []}).status_code == 422
    assert client.post("/scan/batch", json={"urls": ["a"] * 101}).status_code == 422
    assert client.get("/scans/77").status_code == 404
    assert client.post("/scan", json={"url": ""}).json()["status"] == "invalid_input"


def test_storage_error_does_not_leak():
    with patch("app.db.save_scans", side_effect=sqlite3.OperationalError("/secret/path")):
        response = client.post("/scan", json={"url": "http://a.example/"})
    assert response.status_code == 503 and "secret" not in response.text
