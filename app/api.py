"""FastAPI service. URLs are analysed as text and are never visited."""

import sqlite3

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel, Field

from app import db
from app.analyzer import analyze_url, analyze_urls

app = FastAPI(title="Phishing URL Detector", version="1.0.0")


class ScanRequest(BaseModel):
    url: str = Field(max_length=4096)
    save: bool = True


class BatchRequest(BaseModel):
    urls: list[str] = Field(min_length=1, max_length=100)
    save: bool = True


def _storage(function, *args):
    try:
        return function(*args)
    except (sqlite3.Error, OSError):
        raise HTTPException(status_code=503, detail="Storage is unavailable.")


@app.get("/health")
def health():
    return {"status": "healthy"}


@app.post("/scan")
def scan(request: ScanRequest):
    result = analyze_url(request.url)
    if request.save:
        ids = _storage(db.save_scans, [result])
        result["scan_id"] = ids[0] if ids else None
    return result


@app.post("/scan/batch")
def scan_batch(request: BatchRequest):
    report = analyze_urls(request.urls)
    if request.save:
        report["saved"] = len(_storage(db.save_scans, report["results"]))
    return report


@app.get("/scans")
def scans(limit: int = Query(50, ge=1, le=200)):
    return {"scans": _storage(db.list_scans, limit)}


@app.get("/scans/{scan_id}")
def scan_detail(scan_id: int):
    report = _storage(db.get_scan, scan_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return report


@app.get("/top-hosts")
def top_hosts(limit: int = Query(10, ge=1, le=100)):
    return {"top_hosts": _storage(db.top_hosts, limit)}
