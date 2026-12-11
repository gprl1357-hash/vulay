"""권고 수집: /json(목록) + /json/{ID}(CVE JSON 5.0 상세) → 정규화 → SQLite."""
import hashlib
import json
import re
from datetime import datetime, timezone

import requests

from db import set_meta
from portal import PortalError


def split_branch(label, products=()):
    """권고 version[] 라벨 → (제품, 브랜치).
    'PAN-OS 12.1' -> ('PAN-OS','12.1'); 'Cloud NGFW' -> ('Cloud NGFW','').
    products(권고의 product[])가 주어지면 가장 긴 접두 일치 제품명을 쓰고 나머지는 구성요소 표기로 본다:
    'Idira PAM Self-Hosted - Digital Vault 15.2' -> ('Idira PAM Self-Hosted','15.2').
    끝 숫자가 전부 0('… 0')이면 브랜치 없음(''), 3개 이상이면 앞 두 개만(X.Y) 브랜치로 쓴다."""
    label = label.strip()
    for p in sorted(products, key=len, reverse=True):
        if label == p or label.startswith(p + " "):
            product, rest = p, label[len(p):].strip()
            break
    else:
        m = re.match(r"^(.*?)\s+(\d+(?:\.\d+)*)$", label)
        product, rest = (m.group(1), m.group(2)) if m else (label, "")
    m = re.search(r"(?:^|\s)(\d+(?:\.\d+)*)$", rest)
    if not m:
        return product, ""
    parts = m.group(1).split(".")
    if all(int(x) == 0 for x in parts):
        return product, ""
    return product, ".".join(parts[:2]) if len(parts) > 2 else m.group(1)


def _cvss(c):
    for m in c.get("metrics", []):
        for k in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
            if k in m:
                return m[k]
    return {}


def normalize(item, detail, portal_name, list_url, detail_url, now):
    """(advisory dict, affected rows). detail이 없으면 목록 필드만 채운다. 원문에 없는 값은 None."""
    c = (detail or {}).get("containers", {}).get("cna", {})
    cv = _cvss(c)
    em = cv.get("exploitMaturity")
    raw = json.dumps({"list": item, "detail": detail}, ensure_ascii=False, sort_keys=True)
    adv_id = item["ID"]
    desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang", "").startswith("en")), None)
    cwe = ",".join(d["cweId"] for pt in c.get("problemTypes", []) for d in pt.get("descriptions", []) if "cweId" in d)
    adv = dict(
        id=adv_id,
        cve_id=adv_id if adv_id.startswith("CVE-") else None,
        vendor_advisory_id=adv_id,
        url=f"https://security.paloaltonetworks.com/{adv_id}",
        title=item.get("title"),
        summary=desc,
        published=item.get("date"),
        modified=item.get("updated"),
        cvss_score=cv.get("baseScore", item.get("baseScore")),
        cvss_threat_score=cv.get("threatScore", item.get("threatScore")),
        cvss_severity=cv.get("baseSeverity", item.get("baseSeverity")),
        cvss_vector=cv.get("vectorString"),
        cwe=cwe or None,
        exploited=None if em is None else int(em == "ATTACKED"),
        conditions_text="\n".join(x["value"] for x in c.get("configurations", [])) or None,
        mitigation="\n".join(x["value"] for x in c.get("workarounds", [])) or None,
        portal=portal_name,
        request_url=list_url,
        detail_url=detail_url,
        fetched_at=now,
        sha256=hashlib.sha256(raw.encode()).hexdigest(),
        raw_json=raw,
    )
    rows = []
    products = item.get("product") or []
    for label, aff, fix in zip(item.get("version", []), item.get("affected", []), item.get("fixed", [])):
        product, branch = split_branch(label, products)
        rows.append(dict(advisory_id=adv_id, product=product, branch=branch, affected_raw=aff, fixed_raw=fix,
                         star=int("*" in aff), eta=int("ETA" in fix)))
    # 버전 행이 없는 제품(PAN-SA류 등)은 빈 affected_raw 행으로 남겨 판정이 not_affected가 아닌 under_investigation이 되게 한다
    have = {r["product"] for r in rows}
    for p in products:
        if p not in have:
            rows.append(dict(advisory_id=adv_id, product=p, branch="", affected_raw="", fixed_raw="", star=0, eta=0))
    return adv, rows


def _save(db, adv, rows):
    cols = list(adv)
    db.execute(f"INSERT OR REPLACE INTO advisory({','.join(cols)}) VALUES({','.join('?' * len(cols))})",
               [adv[k] for k in cols])
    db.execute("DELETE FROM advisory_affected WHERE advisory_id=?", (adv["id"],))
    for r in rows:
        db.execute("INSERT INTO advisory_affected VALUES(:advisory_id,:product,:branch,:affected_raw,:fixed_raw,:star,:eta)", r)


def collect(db, portal, fetch, n=10):
    """최근 n건 수집. 도메인 위반(PortalError)은 중단하고 오류로 기록. 개별 상세 HTTP 오류는 건너뛰고 errors에 담는다."""
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    errors = []
    try:
        list_url, items = fetch("/json")
        if not isinstance(items, list):
            raise PortalError("/json 응답이 배열이 아님 — 구조 변경 가능성")
        items = sorted((i for i in items if isinstance(i, dict) and "ID" in i), key=lambda i: i.get("updated", ""), reverse=True)[:n]
        for it in items:
            if not re.fullmatch(r"[A-Za-z0-9._-]+", it["ID"]):
                errors.append(f"{it['ID']}: 비정상 ID 건너뜀")
                continue
            durl = detail = None
            try:
                durl, detail = fetch(f"/json/{it['ID']}")
            except requests.RequestException as e:
                errors.append(f"{it['ID']}: 상세 조회 실패({e}) — 목록 필드만 저장")
            adv, rows = normalize(it, detail, portal["name"], list_url, durl, now)
            _save(db, adv, rows)
        db.commit()
    except PortalError as e:
        set_meta(db, "last_collect_error", f"{now} {e}")
        raise
    set_meta(db, "last_collect_error", "")
    set_meta(db, "last_collect_at", now)
    return len(items), errors
