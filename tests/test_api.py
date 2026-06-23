"""Интеграционные тесты REST API и веб-дашборда через ASGI-клиент."""

from __future__ import annotations


async def test_create_and_list_asset(client):
    resp = await client.post("/api/assets", json={
        "name": "Веб-портал", "vendor": "nginx", "product": "nginx",
        "version": "1.25.2", "criticality": "high", "environment": "production"})
    assert resp.status_code == 201
    asset = resp.json()
    assert asset["id"] >= 1
    assert asset["vendor"] == "nginx"

    listing = await client.get("/api/assets")
    assert listing.status_code == 200
    assert len(listing.json()) == 1


async def test_asset_404(client):
    resp = await client.get("/api/assets/999")
    assert resp.status_code == 404


async def test_ingest_sample(client):
    resp = await client.post("/api/vulnerabilities/ingest", json={"use_sample": True})
    assert resp.status_code == 200
    body = resp.json()
    assert body["source"] == "SAMPLE"
    assert body["total"] == 12

    vulns = await client.get("/api/vulnerabilities")
    assert vulns.status_code == 200
    # отсортировано по убыванию CVSS
    scores = [v["cvss_score"] for v in vulns.json()]
    assert scores == sorted(scores, reverse=True)


async def test_full_flow_scan_and_status(client):
    await client.post("/api/assets", json={
        "name": "GW", "vendor": "apache", "product": "log4j",
        "version": "2.14.1", "criticality": "high", "environment": "production"})
    await client.post("/api/vulnerabilities/ingest", json={"use_sample": True})

    scan = await client.post("/api/scan")
    assert scan.status_code == 200
    assert scan.json()["findings_total"] == 1

    findings = (await client.get("/api/findings")).json()
    assert findings[0]["cve_id"] == "CVE-2021-44228"
    assert findings[0]["priority_label"] == "critical"
    fid = findings[0]["id"]

    # обновление статуса
    patch = await client.patch(f"/api/findings/{fid}", json={"status": "fixed"})
    assert patch.status_code == 200
    assert patch.json()["status"] == "fixed"


async def test_patch_unknown_finding(client):
    resp = await client.patch("/api/findings/999", json={"status": "fixed"})
    assert resp.status_code == 404


async def test_dashboard_renders(client):
    await client.post("/api/assets", json={
        "name": "GW", "vendor": "apache", "product": "log4j", "version": "2.14.1",
        "criticality": "high", "environment": "production"})
    await client.post("/api/vulnerabilities/ingest", json={"use_sample": True})
    await client.post("/api/scan")

    resp = await client.get("/")
    assert resp.status_code == 200
    assert "text/html" in resp.headers["content-type"]
    assert "управления уязвимостями" in resp.text
    assert "CVE-2021-44228" in resp.text


async def test_dashboard_escapes_html(client):
    # имя актива с разметкой должно экранироваться в HTML-таблице находок
    await client.post("/api/assets", json={
        "name": "<script>alert(1)</script>", "vendor": "apache",
        "product": "log4j", "version": "2.14.1", "criticality": "high",
        "environment": "production"})
    await client.post("/api/vulnerabilities/ingest", json={"use_sample": True})
    await client.post("/api/scan")
    resp = await client.get("/")
    assert "<script>alert(1)</script>" not in resp.text
    assert "&lt;script&gt;" in resp.text
