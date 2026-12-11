"""제품 카탈로그 동기화. 응답 구조가 다르면 쓰기 전에 중단 → 기존 카탈로그 보존."""
import re
from datetime import datetime, timezone
from urllib.parse import quote

from db import set_meta
from portal import PortalError

# 첫 버전: 이 제품만 버전까지 동기화 (나머지는 이름만)
VERSION_PRODUCTS = {"PAN-OS", "GlobalProtect App", "Prisma Access", "Panorama", "Cloud NGFW",
                    "Prisma Access Agent", "Prisma Browser", "Strata Cloud Manager"}


class CatalogError(Exception):
    pass


def clean(name):
    return re.sub(r"\s+", " ", name).strip()


def _data(resp, what):
    ok = isinstance(resp, dict) and resp.get("success") is True and isinstance(resp.get("data"), list) \
        and all(isinstance(x, str) for x in resp["data"])
    if not ok:
        raise CatalogError(f"{what}: 응답 구조가 예상과 다름 — 동기화 중단, 기존 카탈로그 유지")
    return resp["data"]


def sync(db, portal, fetch):
    vendor = portal["vendor"]
    _, resp = fetch("/api/v1/products")
    raw_names = _data(resp, "제품 목록")
    groups = {}  # 정리된 이름 -> 원래 이름들 (API 호출에는 원래 이름)
    for r in raw_names:
        if clean(r):
            groups.setdefault(clean(r), []).append(r)
    versions = {}
    for name in groups:
        if name in VERSION_PRODUCTS:
            vs = []
            for raw in groups[name]:
                _, vr = fetch("/api/v1/products/" + quote(raw, safe=""))
                vs += [v for v in _data(vr, f"{name} 버전") if v not in vs]
            versions[name] = [clean(v) for v in vs]
    # 여기까지 오류가 없을 때만 DB를 건드린다
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    db.execute("UPDATE catalog_product SET missing=1 WHERE vendor=? AND name NOT IN (%s)" % ",".join("?" * len(groups)),
               [vendor, *groups])
    for name, raws in groups.items():
        db.execute("INSERT INTO catalog_product(vendor,name_raw,name,has_versions) VALUES(?,?,?,?) "
                   "ON CONFLICT(vendor,name) DO UPDATE SET missing=0, name_raw=excluded.name_raw, has_versions=excluded.has_versions",
                   (vendor, raws[0], name, int(name in versions)))
        if name in versions:
            pid = db.execute("SELECT id FROM catalog_product WHERE vendor=? AND name=?", (vendor, name)).fetchone()[0]
            db.execute("UPDATE catalog_version SET missing=1 WHERE product_id=? AND version NOT IN (%s)" % ",".join("?" * len(versions[name])),
                       [pid, *versions[name]])
            for v in versions[name]:
                db.execute("INSERT INTO catalog_version(product_id,version) VALUES(?,?) ON CONFLICT(product_id,version) DO UPDATE SET missing=0",
                           (pid, v))
    db.commit()
    set_meta(db, "catalog_synced_at", now)
    return len(groups), {k: len(v) for k, v in versions.items()}
