"""결정론적 판정 (LLM 없음). 버전 범위 → 구성 조건. 결과: affected / not_affected / under_investigation."""
import re

AFF, NOT, UNK = "affected", "not_affected", "under_investigation"
_VER = re.compile(r"^(\d+(?:\.\d+)*)(?:-[hc](\d+))?$")  # 10.2.7-h42, 6.3.3-c1199
_CLAUSE = re.compile(r"^(<=|>=|<|>)\s*([0-9][^\s*]*)\*?(?:\s+on\s+(.+))?$")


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


def _fix_note(ts, fixed_raw):
    """임계값 ts에 대응하는 수정 버전이 ETA(미출시)로 표시돼 있으면 안내 문구, 아니면 ''."""
    for part in (fixed_raw or "").split(","):
        m = re.match(r"^>=\s*([0-9][^\s*]*)\*?\s*(?:\((ETA[^)]*)\))?", part.strip())
        if m and m.group(1) == ts and m.group(2):
            return f"; 수정 버전 {ts} 미출시({m.group(2)})"
    return ""


def version_status(ver, affected_raw, attrs, fixed_raw=""):
    """(상태, 근거). 상태: AFF/NOT/UNK. fixed_raw는 ETA 등 안내 문구에만 쓰인다."""
    st, why = _version_status(ver, affected_raw, attrs, fixed_raw)
    if "*" in affected_raw and st != UNK:
        why += " [별표(*) 각주 있음: 포털 본문 Product Status 주석 참조]"
    return st, why


def _version_status(ver, affected_raw, attrs, fixed_raw):
    a = affected_raw.strip().rstrip("*").strip()
    if a == "":
        return UNK, "권고에 영향 버전 정보가 없음 — 본문 확인 필요"
    if a == "None":
        return NOT, "권고상 영향 없음(None)"
    if a == "All":
        return AFF, "권고상 전 버전 영향(All)" + ("; 포털 fixed 필드가 None(수정 버전 미기재)" if (fixed_raw or "").strip().startswith("None") else "")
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
    clauses = [c for c in clauses if not c[3] or c[3].lower() == plat]
    v = parse_version(ver)
    if v is None:
        return UNK, f"버전 '{ver}' 형식을 해석할 수 없음"
    lows = [c for c in clauses if c[0] in (">", ">=")]
    highs = [c for c in clauses if c[0] in ("<", "<=")]
    if not all(_cmp(op, v, t) for op, t, _, _ in lows):
        return NOT, f"{ver}는 하한({', '.join(c[0] + c[2] for c in lows)}) 밖"
    if not highs:
        return (AFF, f"{ver} ∈ {affected_raw}") if clauses else (NOT, "플랫폼 한정 조건에 해당하지 않음")
    if len(highs) == 1:  # 상한이 하나면 단순 비교 (브랜치 없는 제품 포함)
        cand = highs
    else:
        # 같은 브랜치(X.Y)에서 패치 번호가 같거나 큰 가장 가까운 임계값 하나와만 비교
        same = [c for c in highs if c[1][:2] == v[:2]]
        cand = [c for c in same if c[1][2] >= v[2]]
        if not cand:
            if same or v >= max(c[1] for c in highs):
                return NOT, f"{ver}는 이 브랜치의 모든 수정 버전보다 높음"
            return UNK, f"{ver}의 브랜치({v[0]}.{v[1]}) 임계값이 권고에 나열되지 않음"
    op, t, ts, _ = min(cand, key=lambda c: c[1])
    if _cmp(op, v, t):
        return AFF, f"{ver} {op} {ts} (수정 전)" + _fix_note(ts, fixed_raw)
    return NOT, f"{ver} ≥ {ts} (수정 버전 이상)"


_YES, _NO = {"yes", "true", "y", "on", "enabled", "1"}, {"no", "false", "n", "off", "disabled", "0"}


def _check(rule, attrs):
    """규칙 하나 평가 → (True/False/None, 설명, 없거나 해석 못한 속성 목록). None = 판단 불가.
    leaf: attr + equals | contains | enabled(true=켜져 있어야 함). any: [leaf…] 중 하나라도 충족."""
    if "any" in rule:
        rs = [_check(x, attrs) for x in rule["any"]]
        hit = [r for r in rs if r[0] is True]
        if hit:
            return True, hit[0][1], []
        miss = [a for r in rs for a in r[2]]
        if miss:
            return None, "", miss
        return False, " / ".join(r[1] for r in rs), []
    val = (attrs.get(rule["attr"].lower()) or "").strip()
    if not val:
        return None, "", [rule["attr"]]
    low = val.lower()
    if "enabled" in rule:
        if low not in _YES | _NO:  # 'yes/no'류가 아닌 값은 추측하지 않고 판단 불가
            return None, "", [f"{rule['attr']}(값 '{val}' 해석 불가)"]
        ok = (low in _YES) == bool(rule["enabled"])
    elif "equals" in rule:
        ok = str(rule["equals"]).lower() == low
    else:
        ok = str(rule["contains"]).lower() in low
    return ok, f"{rule['attr']}={val}", []


def _pano_target(prod, attrs):
    return prod == "panorama" or (prod == "pan-os" and (attrs.get("platform") or "").lower() == "panorama")


def judge_asset(asset, rows, conds, title=None):
    """asset: {product, version, attrs{}} / rows: advisory_affected dict 목록 / conds: 이 권고의 조건 규칙 목록
    (conditions.yaml: 구성 규칙 + 선택적 {panorama: true|false}) / title: 권고 제목(제품 목록 밖 언급 감지용)"""
    prod, attrs = asset["product"], {k.lower(): v for k, v in asset["attrs"].items()}
    pano = next((c["panorama"] for c in conds if "panorama" in c), None)
    rules = [c for c in conds if "panorama" not in c]
    plow = prod.lower()
    prows = [r for r in rows if r["product"].lower() == plow]
    pan_rows = [r for r in rows if r["product"].lower() == "pan-os"]
    if _pano_target(plow, attrs) and pan_rows:
        # Panorama는 PAN-OS 소프트웨어: 권고의 PAN-OS 행으로 비교하되, 'on Panorama' 한정이 없으면 본문 명시(panorama 규칙)가 있어야 한다
        prows, attrs = pan_rows, {**attrs, "platform": "panorama"}
        if not any(re.search(r"\bon\s+Panorama\b", r["affected_raw"], re.I) for r in pan_rows):
            if pano is False:
                return NOT, f"{prod}: 권고 본문이 Panorama 영향 없음을 명시(conditions.yaml panorama: false)"
            if pano is None:
                return UNK, f"{prod}: Panorama가 권고 제품 목록에 없고 PAN-OS 행에도 Panorama 한정이 없음 — 본문에서 Panorama 적용 여부 확인 필요"
    if not prows:
        if title and plow in title.lower():
            return UNK, f"{prod}는 영향 제품 목록에 없으나 권고 제목에 언급됨 — 본문 확인 필요"
        return NOT, f"{prod}는 이 권고의 영향 제품 목록에 없음"
    branched = [r for r in prows if r["branch"]]
    ver = asset["version"]
    if plow == "prisma access" and branched:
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
    st, why = version_status(ver, use[0]["affected_raw"], attrs, use[0].get("fixed_raw", ""))
    why = f"{prod} {ver}: {why}"
    if st != AFF:
        return st, why
    if not rules:
        return AFF, why + " (구성 조건 미검증: 규칙 없음)"
    res = [_check(c, attrs) for c in rules]
    bad = [r for r in res if r[0] is False]
    miss = [a for r in res for a in r[2]]
    if bad:
        return NOT, why + f"; 구성 조건 불일치: {bad[0][1]}"
    if miss:
        return UNK, why + f"; 구성 조건 판단에 필요한 속성 없음: {', '.join(miss)}"
    return AFF, why + "; 구성 조건 충족: " + ", ".join(r[1] for r in res)


_RANK = {AFF: 2, UNK: 1, NOT: 0}


def judge_customer(assets, rows, conds, title=None):
    """자산별 판정 중 가장 심각한 것이 고객 판정. (결과, 근거 문자열)"""
    res = [judge_asset(a, rows, conds, title) for a in assets]
    if not res:
        return UNK, "등록된 자산 없음"
    return max((r for r, _ in res), key=_RANK.get), " | ".join(w for _, w in res)
