"""Встроенный образец данных об уязвимостях в формате ответа NVD API 2.0.

Используется для офлайн-демонстрации и тестов, когда обращение к реальному NVD
недоступно или нежелательно (сетевые ограничения, лимиты запросов). Набор
иллюстративный; часть записей соответствует широко известным публичным
уязвимостям, остальные оформлены как реалистичные примеры.
"""

from __future__ import annotations

from typing import Any


def _vuln(cve_id, desc, score, vector, cwe, vendor, product, version, published):
    """Сконструировать запись уязвимости в форме ответа NVD 2.0."""
    return {"cve": {
        "id": cve_id,
        "published": published,
        "descriptions": [{"lang": "en", "value": desc}],
        "metrics": {"cvssMetricV31": [{"cvssData": {
            "baseScore": score, "vectorString": vector}}]},
        "weaknesses": [{"description": [{"lang": "en", "value": cwe}]}],
        "configurations": [{"nodes": [{"cpeMatch": [{
            "criteria": f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"}]}]}],
    }}


_SAMPLE = [
    _vuln("CVE-2021-44228", "Apache Log4j2 JNDI features allow remote code "
          "execution (Log4Shell).", 10.0,
          "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "CWE-502",
          "apache", "log4j", "2.14.1", "2021-12-10T00:00:00.000"),
    _vuln("CVE-2014-0160", "OpenSSL Heartbeat extension information disclosure "
          "(Heartbleed).", 7.5,
          "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "CWE-125",
          "openssl", "openssl", "1.0.1", "2014-04-07T00:00:00.000"),
    _vuln("CVE-2023-44487", "HTTP/2 rapid reset enables denial of service.", 7.5,
          "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "CWE-400",
          "nginx", "nginx", "1.25.2", "2023-10-10T00:00:00.000"),
    _vuln("CVE-2022-22965", "Spring Framework data binding remote code "
          "execution (Spring4Shell).", 9.8,
          "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CWE-94",
          "vmware", "spring_framework", "5.3.17", "2022-04-01T00:00:00.000"),
    _vuln("CVE-2023-32681", "Requests leaks Proxy-Authorization header on "
          "redirect.", 6.1,
          "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "CWE-200",
          "python", "requests", "2.30.0", "2023-05-26T00:00:00.000"),
    _vuln("CVE-2024-3094", "XZ Utils backdoor in liblzma allows auth bypass.", 10.0,
          "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "CWE-506",
          "tukaani", "xz", "5.6.0", "2024-03-29T00:00:00.000"),
    _vuln("CVE-2022-0778", "OpenSSL BN_mod_sqrt infinite loop on crafted "
          "certificate (DoS).", 7.5,
          "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "CWE-835",
          "openssl", "openssl", "1.1.1", "2022-03-15T00:00:00.000"),
    _vuln("CVE-2023-24329", "Python urllib URL parsing allows filter bypass.", 7.5,
          "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N", "CWE-20",
          "python", "cpython", "3.10.0", "2023-02-17T00:00:00.000"),
    _vuln("CVE-2023-43804", "urllib3 leaks Cookie header on cross-origin "
          "redirect.", 8.1,
          "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N", "CWE-200",
          "python", "urllib3", "2.0.5", "2023-10-04T00:00:00.000"),
    _vuln("CVE-2022-42889", "Apache Commons Text interpolation remote code "
          "execution (Text4Shell).", 9.8,
          "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CWE-94",
          "apache", "commons_text", "1.9", "2022-10-13T00:00:00.000"),
    _vuln("CVE-2021-23337", "Lodash command injection via template function.", 7.2,
          "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", "CWE-77",
          "lodash", "lodash", "4.17.20", "2021-02-15T00:00:00.000"),
    _vuln("CVE-2020-1938", "Apache Tomcat AJP file read/inclusion "
          "(Ghostcat).", 9.8,
          "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CWE-668",
          "apache", "tomcat", "9.0.30", "2020-02-24T00:00:00.000"),
]


def sample_nvd_response() -> dict[str, Any]:
    """Вернуть образец ответа NVD 2.0 со встроенным набором уязвимостей."""
    return {"resultsPerPage": len(_SAMPLE), "totalResults": len(_SAMPLE),
            "vulnerabilities": _SAMPLE}
