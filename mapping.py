"""결정론적 판정 (LLM 없음). 버전 범위 → 구성 조건. 결과: affected / not_affected / under_investigation."""
import re

import yaml

AFF, NOT, UNK = "affected", "not_affected", "under_investigation"
_VER = re.compile(r"^(\d+(?:\.\d+)*)(?:-[hc](\d+))?$")  # 10.2.7-h42, 6.3.3-c1199
_CLAUSE = re.compile(r"^(<=|>=|<|>)\s*([0-9][^\s*]*)\*?(?:\s+on\s+(.+))?$")


def load_conditions(path):
    """conditions.yaml → {권고ID: [규칙]}. 형식이 틀린 규칙은 조용히 무시하지 않고 ValueError."""
    data = yaml.safe_load(open(path)) or {}
    for adv, rules in data.items():
        ok = isinstance(rules, list) and rules and all(
            isinstance(r, dict) and r.get("attr") and ("equals" in r) != ("contains" in r) for r in rules)
        if not ok:
            raise ValueError(f"conditions.yaml {adv}: 규칙은 attr + (equals 또는 contains 중 하나)의 목록이어야 함")
    return data

# platform 속성은 자유 입력이라 계열로 묶는다. 값의 앞부분만 본다("firewall managed by Panorama"는 방화벽).
_PLATFORMS = [(name, re.compile(rx)) for name, rx in (
    ("panorama", r"(virtual )?panorama\b|m(-series|-?\d{3})\b"), ("windows", r"windows\b"),
    ("macos", r"mac ?os\b|os x\b"), ("linux", r"(linux|ubuntu|rhel|red hat|centos)\b"),
    ("android", r"android\b"), ("ios", r"ios\b"), ("chromeos", r"chrome ?os\b"),
    ("firewall", r"(firewall|ngfw)\b|(pa|vm|cn)-(series|\d)"))]


def _platform_match(plat, qual):
    """자산 플랫폼이 한정 플랫폼인가: True/False, 알 수 없으면 None."""
    plat, qual = plat.strip().lower(), qual.strip().lower()
    if plat == qual:
        return True
    a, b = (next((n for n, rx in _PLATFORMS if rx.match(x)), None) for x in (plat, qual))
    return None if a is None or b is None else a == b


def parse_version(s):
    m = _VER.match((s or "").strip())
    if not m:
        return None
    nums = [int(x) for x in m.group(1).split(".")]
    if len(nums) > 4:
        return None
    return tuple(nums + [0] * (4 - len(nums))) + (int(m.group(2) or 0),)


def _cmp(op, a, b):
    return {"<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b}[op]


def version_status(ver, affected_raw, attrs):
    """(상태, 근거). 상태: AFF/NOT/UNK"""
    a = affected_raw.strip().rstrip("*").strip()
    if a == "None":
        return NOT, "권고상 영향 없음(None)"
    if a == "All":
        return AFF, "권고상 전 버전 영향(All)"
    clauses = []
    for part in affected_raw.split(","):
        m = _CLAUSE.match(part.strip())
        t = parse_version(m.group(2)) if m else None
        if not m or t is None:
            return UNK, f"영향 범위 형식을 해석할 수 없음: '{part.strip()}'"
        clauses.append((m.group(1), t, m.group(2), m.group(3)))
    plat = (attrs.get("platform") or "").lower()
    if any(c[3] for c in clauses) and not plat:
        return UNK, f"영향 범위에 플랫폼 한정이 있음({affected_raw}) — 속성 platform 필요"
    hits = [_platform_match(plat, c[3]) if c[3] else True for c in clauses]
    if None in hits:
        return UNK, f"platform '{plat}'이 영향 범위의 플랫폼 한정({affected_raw})에 해당하는지 알 수 없음"
    clauses = [c for c, hit in zip(clauses, hits) if hit]
    v = parse_version(ver)
    if v is None:
        return UNK, f"버전 '{ver}' 형식을 해석할 수 없음"
    lows = [c for c in clauses if c[0] in (">", ">=")]
    highs = [c for c in clauses if c[0] in ("<", "<=")]
    if not all(_cmp(op, v, t) for op, t, _, _ in lows):
        return NOT, f"{ver}는 하한({', '.join(c[0] + c[2] for c in lows)}) 밖"
    if not highs:
        return (AFF, f"{ver} ∈ {affected_raw}") if clauses else (NOT, "플랫폼 한정 조건에 해당하지 않음")
    # 같은 브랜치(X.Y)에서 패치 번호가 같거나 큰 가장 가까운 임계값 하나와만 비교
    cand = [c for c in highs if c[1][:2] == v[:2] and c[1][2] >= v[2]]
    if not cand and not any(c[1][:2] == v[:2] for c in highs):
        # 브랜치 없이 적힌 임계값(Prisma Browser, 'X 0' 라벨): 모두보다 낮으면 수정 전, 사이면 단정하지 않는다
        if v < min(c[1] for c in highs):
            return AFF, f"{ver} ∈ {affected_raw}"
        if v < max(c[1] for c in highs):
            return UNK, f"{ver}가 나열된 수정 버전 계열 사이라 알 수 없음({affected_raw})"
    if not cand:
        return NOT, f"{ver}는 이 브랜치의 모든 수정 버전보다 높음"
    op, t, ts, _ = min(cand, key=lambda c: c[1])
    if _cmp(op, v, t):
        return AFF, f"{ver} {op} {ts} (수정 전)"
    return NOT, f"{ver} ≥ {ts} (수정 버전 이상)"


def _match(cond, val):
    val = val.lower()
    return cond["equals"].lower() == val if "equals" in cond else cond["contains"].lower() in val


def judge_asset(asset, rows, conds, text=""):
    """asset: {product, version, attrs{}} / rows: advisory_affected dict 목록 / conds: 이 권고의 조건 규칙 목록"""
    prod, attrs = asset["product"], {k.lower(): v for k, v in asset["attrs"].items()}
    prows = [r for r in rows if r["product"].lower() == prod.lower()]
    if not prows:
        # 카탈로그 이름이 '제품', 권고 라벨이 '제품 - 구성 요소'인 경우. 한 단어('Idira')는 브랜드명이라 묶지 않는다.
        parts = sorted({r["product"] for r in rows if r["product"].lower().startswith(prod.lower() + " - ")})
        if parts and len(prod.split()) > 1:
            res = [judge_asset({**asset, "product": p}, rows, conds, text) for p in parts]
            st, why = max(res, key=lambda r: _RANK[r[0]])
            return st, why + (" (구성 요소 사용 여부 확인 필요)" if st == AFF else "")
        if re.search(rf"(?<!\w){re.escape(prod)}(?!\w)", text or "", re.I):  # 본문에만 언급된 제품은 단정하지 않는다
            return UNK, f"{prod}는 영향 제품 목록에 없으나 권고 본문/영향 조건에서 언급됨 — 확인 필요"
        return NOT, f"{prod}는 이 권고의 영향 제품 목록에 없음"
    branched = [r for r in prows if r["branch"] not in ("", "0")]  # 'X 0' 라벨은 브랜치가 아니다
    ver = asset["version"]
    if prod.lower() == "prisma access" and branched:
        ver = attrs.get("dataplane_panos")
        if not ver:
            return UNK, "Prisma Access 판정에 필요한 속성 dataplane_panos(데이터플레인 PAN-OS 버전)가 없음"
    use = prows
    if branched:
        pv = parse_version(ver)
        if pv is None:
            return UNK, f"버전 '{ver}' 형식을 해석할 수 없음"
        br = f"{pv[0]}.{pv[1]}"
        use = [r for r in prows if r["branch"] == br]
        if not use:
            return UNK, f"{prod} {br} 브랜치가 권고에 나열되지 않음"
    st, why = version_status(ver, use[0]["affected_raw"], attrs)
    why = f"{prod} {ver}: {why}"
    if st != AFF:
        return st, why
    if not conds:
        return AFF, why + " (구성 조건 미검증: 규칙 없음)"
    miss = [c["attr"] for c in conds if not attrs.get(c["attr"].lower())]
    bad = [c for c in conds if c["attr"].lower() not in miss and not _match(c, attrs[c["attr"].lower()])]
    if bad:
        return NOT, why + f"; 구성 조건 불일치: {bad[0]['attr']}={attrs[bad[0]['attr'].lower()]}"
    if miss:
        return UNK, why + f"; 구성 조건 판단에 필요한 속성 없음: {', '.join(miss)}"
    return AFF, why + "; 구성 조건 충족: " + ", ".join(f"{c['attr']}={attrs[c['attr'].lower()]}" for c in conds)


_RANK = {AFF: 2, UNK: 1, NOT: 0}


def judge_customer(assets, rows, conds, text=""):
    """자산별 판정 중 가장 심각한 것이 고객 판정. (결과, 근거 문자열)"""
    res = [judge_asset(a, rows, conds, text) for a in assets]
    if not res:
        return UNK, "등록된 자산 없음"
    return max((r for r, _ in res), key=_RANK.get), " | ".join(w for _, w in res)
