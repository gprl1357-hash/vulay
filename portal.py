"""등록된 포털만 허용하는 fetch. 호스트 정확 일치 + HTTPS만, 리다이렉트는 매 홉 재검증."""
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import requests
import yaml

HERE = Path(__file__).parent


class PortalError(Exception):
    pass


def load_portals(path=HERE / "advisory_portals.yaml"):
    out = []
    for p in yaml.safe_load(Path(path).read_text())["portals"]:
        if not p.get("enabled"):
            continue
        check_url(p["url"], p["allowed_domain"])  # 등록 항목 자체도 검증
        out.append(p)
    return out


def load_reference(name, path=HERE / "advisory_portals.yaml"):
    """references 항목 하나(없거나 꺼져 있으면 None). 포털과 같은 도메인 검사를 거친다."""
    for p in yaml.safe_load(Path(path).read_text()).get("references", []):
        if p["name"] == name and p.get("enabled"):
            check_url(p["url"], p["allowed_domain"])
            return p
    return None


def check_url(url, allowed_domain):
    u = urlsplit(url)
    try:
        port = u.port
    except ValueError:
        raise PortalError(f"잘못된 URL: {url}")
    if u.scheme != "https":
        raise PortalError(f"HTTPS만 허용: {url}")
    if u.hostname != allowed_domain or u.username or u.password or port not in (None, 443):
        raise PortalError(f"허용 도메인({allowed_domain})이 아님: {url}")


def get(url, allowed_domain, session=requests, max_redirects=3):
    """(최종 URL, Response). 허용 도메인 HTTPS 안에서의 리다이렉트만 따른다."""
    for _ in range(max_redirects + 1):
        check_url(url, allowed_domain)
        r = session.get(url, allow_redirects=False, timeout=30, headers={"User-Agent": "vulay-prototype"})
        if r.status_code in (301, 302, 303, 307, 308):
            url = urljoin(url, r.headers.get("Location", ""))
            continue
        r.raise_for_status()
        return url, r
    raise PortalError("리다이렉트 횟수 초과")


def make_fetcher(portal, session=requests):
    """fetch(path) -> (요청 URL, 파싱된 JSON)"""
    base = portal["url"].rstrip("/")

    def fetch(path):
        url, r = get(base + path, portal["allowed_domain"], session)
        try:
            return url, r.json()
        except ValueError:
            raise PortalError(f"JSON이 아닌 응답: {url}")

    return fetch
