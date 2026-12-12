"""CISA KEV 동기화. 표시(우선순위 참고) 전용 — 판정·초안에는 쓰지 않는다. 검증을 전부 통과해야 DB를 바꾼다."""
import re
from datetime import datetime, timezone

import portal
from db import set_meta


class KevError(Exception):
    pass


def catalog_url(cve_id):
    """CISA KEV 카탈로그에서 이 CVE만 걸러 보여주는 페이지."""
    return f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve={cve_id}"


def links(notes):
    """notes(외부 텍스트)에서 https 주소만. 마크다운을 깨는 문자 앞에서 자른다."""
    return list(dict.fromkeys(u.rstrip(".,)") for u in re.findall(r"https://[^\s;<>\"'`]+", notes or "")))


def _rows(data):
    bad = KevError("KEV 응답 구조가 예상과 다름 — 갱신 중단, 기존 데이터 유지")
    items = data.get("vulnerabilities") if isinstance(data, dict) else None
    if not isinstance(items, list) or not items or data.get("count") != len(items):
        raise bad
    rows = {}
    for x in items:
        if not isinstance(x, dict):
            raise bad
        v = [x.get(k) for k in ("cveID", "dateAdded", "dueDate", "knownRansomwareCampaignUse",
                                "requiredAction", "vulnerabilityName", "vendorProject", "product")] + [x.get("notes", "")]
        if not all(isinstance(s, str) for s in v) or not re.fullmatch(r"CVE-\d{4}-\d{4,}", v[0]) \
                or not all(re.fullmatch(r"\d{4}-\d\d-\d\d", d) for d in v[1:3]) or v[0] in rows:
            raise bad
        rows[v[0]] = v
    return list(rows.values())


def sync(db, ref, session=portal.requests):
    """등록된 참고 출처 1곳에서 전체 목록을 받아 kev 테이블을 교체(등재 철회 반영). 저장 건수를 돌려준다."""
    url, r = portal.get(ref["url"], ref["allowed_domain"], session)
    try:
        data = r.json()
    except ValueError:
        raise KevError(f"JSON이 아닌 응답: {url}")
    rows = _rows(data)
    with db:  # 한 트랜잭션: 실패하면 기존 데이터 그대로
        db.execute("DELETE FROM kev")
        db.executemany("INSERT INTO kev VALUES(?,?,?,?,?,?,?,?,?)", rows)
    set_meta(db, "kev_synced_at", datetime.now(timezone.utc).isoformat(timespec="seconds"))
    return len(rows)
