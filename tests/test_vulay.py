import json
import sqlite3
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))
import advisories, catalog, draft, mapping, portal, seed  # noqa: E402
from db import connect  # noqa: E402

FX = Path(__file__).parent / "fixtures"
PORTAL = portal.load_portals()[0]
ITEM = json.loads((FX / "list_item.json").read_text())
DETAIL = json.loads((FX / "detail.json").read_text())
CONDS = {"CVE-2026-0342": [{"attr": "auth_method", "contains": "SAML"}]}


@pytest.fixture
def db(tmp_path):
    d = connect(str(tmp_path / "t.db"))
    adv, rows = advisories.normalize(ITEM, DETAIL, PORTAL["name"], "https://security.paloaltonetworks.com/json",
                                     "https://security.paloaltonetworks.com/json/CVE-2026-0342", "2026-12-11T00:00:00+00:00")
    advisories._save(d, adv, rows)
    seed.seed(d)
    return d


def run_customers(db):
    rows = [dict(r) for r in db.execute("SELECT * FROM advisory_affected WHERE advisory_id='CVE-2026-0342'")]
    out = {}
    for c in db.execute("SELECT * FROM customer ORDER BY id"):
        assets = [{"product": a["product"], "version": a["version"],
                   "attrs": {k: v for k, v in db.execute("SELECT key,value FROM asset_attr WHERE asset_id=?", (a["id"],))}}
                  for a in db.execute("SELECT * FROM asset WHERE customer_id=?", (c["id"],))]
        out[c["name"][:3]] = (*mapping.judge_customer(assets, rows, CONDS["CVE-2026-0342"]), assets, c)
    return out


# --- 매핑 ---
def test_sample_verdicts(db):
    r = run_customers(db)
    assert r["샘플A"][0] == "affected"
    assert r["샘플B"][0] == "not_affected"
    assert r["샘플C"][0] == "under_investigation"
    assert "dataplane_panos" in r["샘플C"][1] and "11.2.7-h26" in r["샘플A"][1]


@pytest.mark.parametrize("ver,aff,exp", [
    ("12.1.8", "< 12.1.4-h16, < 12.1.7-h16, < 12.1.10-h7, < 12.1.11-h1", "affected"),
    ("12.1.10-h6", "< 12.1.4-h16, < 12.1.7-h16, < 12.1.10-h7, < 12.1.11-h1", "affected"),
    ("12.1.10-h8", "< 12.1.4-h16, < 12.1.7-h16, < 12.1.10-h7, < 12.1.11-h1", "not_affected"),
    ("12.1.11", "< 12.1.4-h16, < 12.1.7-h16, < 12.1.10-h7, < 12.1.11-h1", "affected"),
    ("12.1.12", "< 12.1.11-h1", "not_affected"),
    ("12.2.5", "< 12.2.4-h5", "not_affected"),
    ("11.0.1", "None", "not_affected"),
    ("11.0.1", "All*", "affected"),
    ("6.3.2", "< 6.3.3 on Windows", "under_investigation"),
    ("5.0.0", ">= 6.0.0, < 6.3.4", "not_affected"),
    ("abc", "< 1.0.0", "under_investigation"),
    ("1.0", "문장", "under_investigation"),
])
def test_version_status(ver, aff, exp):
    assert mapping.version_status(ver, aff, {})[0] == exp


def test_platform_qualifier():
    assert mapping.version_status("6.3.2", "< 6.3.3 on Windows", {"platform": "windows"})[0] == "affected"
    assert mapping.version_status("6.3.2", "< 6.3.3 on Windows", {"platform": "macos"})[0] == "not_affected"


@pytest.mark.parametrize("plat,qual,exp", [
    ("Windows Server 2022", "Windows", "affected"), ("Panorama virtual", "Panorama", "affected"), ("M-Series", "Panorama", "affected"),
    ("M-600", "Panorama", "affected"), ("PA-5450", "Panorama", "not_affected"), ("firewall managed by Panorama", "Panorama", "not_affected"),
    ("Linux", "Windows", "not_affected"), ("appliance", "Panorama", "under_investigation"), ("Server 2022", "Windows", "under_investigation"),
])
def test_platform_families(plat, qual, exp):
    assert mapping.version_status("6.3.2", f"< 6.3.3 on {qual}", {"platform": plat})[0] == exp


def test_condition_mismatch_and_missing():
    rows = [dict(product="PAN-OS", branch="11.2", affected_raw="< 11.2.10-h20")]
    a = lambda attrs: {"product": "PAN-OS", "version": "11.2.9", "attrs": attrs}
    c = CONDS["CVE-2026-0342"]
    assert mapping.judge_asset(a({"auth_method": "LDAP"}), rows, c)[0] == "not_affected"
    assert mapping.judge_asset(a({}), rows, c)[0] == "under_investigation"
    assert "미검증" in mapping.judge_asset(a({}), rows, [])[1]


def test_product_only_in_text_is_unknown():
    rows = [dict(product="PAN-OS", branch="11.2", affected_raw="< 11.2.10-h20")]
    pano = {"product": "Panorama", "version": "11.2.1", "attrs": {}}
    assert mapping.judge_asset(pano, rows, [])[0] == "not_affected"
    st, why = mapping.judge_asset(pano, rows, [], "affects PAN-OS firewalls and Panorama appliances")
    assert st == "under_investigation" and "Panorama" in why
    assert mapping.judge_asset(pano, rows, [], "Panoramas")[0] == "not_affected"  # 단어 경계
    assert mapping.judge_customer([pano], rows, [], "Panorama")[0] == "under_investigation"


def test_load_conditions_multi_cve_and_validation(tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text("CVE-A:\n  - {attr: auth_method, contains: SAML}\nCVE-B:\n  - {attr: mgmt_exposed, equals: 'yes'}\n")
    c = mapping.load_conditions(f)
    assert set(c) == {"CVE-A", "CVE-B"} and c.get("CVE-C", []) == []  # 규칙 없는 권고는 [] → "구성 조건 미검증"
    for bad in ("CVE-X:\n  - {attr: a}\n", "CVE-X:\n  - {attr: a, equals: b, contains: c}\n", "CVE-X: []\n"):
        f.write_text(bad)
        with pytest.raises(ValueError):
            mapping.load_conditions(f)
    assert "CVE-2026-0342" in mapping.load_conditions(portal.HERE / "conditions.yaml")


# --- 포털 검증 ---
class FakeSession:
    def __init__(self, responses):
        self.responses, self.calls = responses, []

    def get(self, url, **kw):
        self.calls.append(url)
        return self.responses[url]


class R:
    def __init__(self, status=200, loc=None, data=None):
        self.status_code, self.headers, self._d = status, ({"Location": loc} if loc else {}), data

    def raise_for_status(self): pass
    def json(self): return self._d


DOM = "security.paloaltonetworks.com"


@pytest.mark.parametrize("url", [
    "https://evil.example.com/json", "http://security.paloaltonetworks.com/json",
    "https://security.paloaltonetworks.com.evil.com/json", "https://sub.security.paloaltonetworks.com/json",
    "https://user@security.paloaltonetworks.com/json", "https://security.paloaltonetworks.com:8443/json"])
def test_rejects_bad_urls(url):
    with pytest.raises(portal.PortalError):
        portal.get(url, DOM, FakeSession({}))


def test_rejects_redirect_to_other_domain_and_http():
    for loc in ("https://evil.example.com/x", "http://security.paloaltonetworks.com/x"):
        s = FakeSession({f"https://{DOM}/json": R(302, loc)})
        with pytest.raises(portal.PortalError):
            portal.get(f"https://{DOM}/json", DOM, s)
        assert s.calls == [f"https://{DOM}/json"]  # 리다이렉트 목적지로는 요청하지 않음


def test_same_domain_redirect_ok():
    s = FakeSession({f"https://{DOM}/a": R(301, "/b"), f"https://{DOM}/b": R(200, data=[1])})
    assert portal.get(f"https://{DOM}/a", DOM, s)[0] == f"https://{DOM}/b"


def test_collect_aborts_and_logs_on_redirect(db):
    s = FakeSession({f"https://{DOM}/json": R(302, "https://evil.example.com/json")})
    with pytest.raises(portal.PortalError):
        advisories.collect(db, PORTAL, portal.make_fetcher(PORTAL, s))
    from db import get_meta
    assert "허용 도메인" in get_meta(db, "last_collect_error")


def test_collect_holds_no_write_lock_while_fetching(tmp_path):
    path = str(tmp_path / "l.db")
    d = connect(path)
    other = sqlite3.connect(path, timeout=0)  # 수집 중에 들어온 다른 실행

    def fetch(p):
        if p == "/json":
            return "u", [{"ID": "CVE-2026-1"}, {"ID": "CVE-2026-2"}]
        with other:
            other.execute("INSERT OR REPLACE INTO meta VALUES('other',?)", (p,))
        return "u", None

    assert advisories.collect(d, PORTAL, fetch)[0] == 2
    assert other.execute("SELECT COUNT(*) FROM advisory").fetchone()[0] == 2


# --- 카탈로그 ---
def fake_fetch(table):
    def f(path):
        return path, table[path]
    return f


def test_catalog_cleans_and_dedups(tmp_path):
    d = connect(str(tmp_path / "c.db"))
    t = {"/api/v1/products": {"success": True, "data": ["Cloud NGFW", "Cloud NGFW ", "  PAN-OS", "Cortex  XDR", "Cortex XDR"]},
         "/api/v1/products/Cloud%20NGFW": {"success": True, "data": []},
         "/api/v1/products/Cloud%20NGFW%20": {"success": True, "data": []},
         "/api/v1/products/%20%20PAN-OS": {"success": True, "data": ["11.2.1", "11.2.0"]}}
    n, vs = catalog.sync(d, PORTAL, fake_fetch(t))
    assert n == 3 and vs == {"Cloud NGFW": 0, "PAN-OS": 2}
    assert [r[0] for r in d.execute("SELECT name FROM catalog_product ORDER BY name")] == ["Cloud NGFW", "Cortex XDR", "PAN-OS"]


def test_catalog_preserved_on_structure_change_and_marks_missing(tmp_path):
    d = connect(str(tmp_path / "c.db"))
    good = {"/api/v1/products": {"success": True, "data": ["PAN-OS", "Old"]},
            "/api/v1/products/PAN-OS": {"success": True, "data": ["1.0.0", "1.0.1"]}}
    catalog.sync(d, PORTAL, fake_fetch(good))
    before = [tuple(r) for r in d.execute("SELECT * FROM catalog_product")]
    bad = {"/api/v1/products": {"success": True, "data": ["PAN-OS"]},
           "/api/v1/products/PAN-OS": {"ok": True, "items": []}}  # 버전 API 구조 변경
    with pytest.raises(catalog.CatalogError):
        catalog.sync(d, PORTAL, fake_fetch(bad))
    assert [tuple(r) for r in d.execute("SELECT * FROM catalog_product")] == before
    with pytest.raises(catalog.CatalogError):
        catalog.sync(d, PORTAL, fake_fetch({"/api/v1/products": {"success": True, "data": "x"}}))
    # 사라진 항목은 삭제하지 않고 표시
    catalog.sync(d, PORTAL, fake_fetch({"/api/v1/products": {"success": True, "data": ["PAN-OS"]},
                                        "/api/v1/products/PAN-OS": {"success": True, "data": ["1.0.1"]}}))
    assert d.execute("SELECT missing FROM catalog_product WHERE name='Old'").fetchone()[0] == 1
    assert d.execute("SELECT missing FROM catalog_version WHERE version='1.0.0'").fetchone()[0] == 1


# --- 정규화 ---
def test_normalize_fields(db):
    a = dict(db.execute("SELECT * FROM advisory").fetchone())
    assert a["cwe"] == "CWE-347" and a["exploited"] == 1 and a["cvss_vector"].startswith("CVSS:4.0/")
    assert a["cvss_score"] == 8.3 and len(a["sha256"]) == 64 and "SAML" in a["conditions_text"]
    assert db.execute("SELECT count(*) FROM advisory_affected WHERE product='Prisma Access'").fetchone()[0] == 3


# --- 초안 ---
GOOD = "\n".join(["■ 취약점 개요\n- 11.2.7-h26 이전 버전 문제입니다.", "■ 영향받는 범위\n- x", "■ 귀사 영향 여부\n- x",
                  "■ 현재 조치 상태\n- [확인 필요: 적용 여부]", "■ 요청 사항\n- x"])


class FakeClient:
    def __init__(self, text):
        self.text, self.sent = text, None
        self.messages = self

    def create(self, **kw):
        self.sent = kw
        b = type("B", (), {"type": "text", "text": self.text})
        return type("M", (), {"content": [b]})


def test_draft_pipeline(db):
    r = run_customers(db)
    res, why, assets, cust = r["샘플A"]
    adv = dict(db.execute("SELECT * FROM advisory").fetchone())
    rows = [dict(x) for x in db.execute("SELECT * FROM advisory_affected")]
    inp = draft.build_input(adv, rows, dict(cust), assets, res, why)
    assert "garam@example.com" not in json.dumps(inp)  # 이메일은 LLM에 보내지 않음
    cl = FakeClient(GOOD + "\n\n참고 URL: https://evil.example.com/")  # LLM이 쓴 URL은 버려진다
    body = draft.finalize(draft.generate(inp, cl, "m"), adv["url"])
    assert "garam@example.com" not in json.dumps(cl.sent) and "<advisory>" in cl.sent["messages"][0]["content"]
    assert draft.check(body, inp, adv["url"]) == []
    assert body.endswith("참고 URL: " + adv["url"]) and "evil.example.com" not in body
    bad = draft.finalize(GOOD.replace("11.2.7-h26", "99.9.9-h1").replace("■ 요청 사항", "■ 기타"), adv["url"])
    p = draft.check(bad, inp, adv["url"])
    assert any("99.9.9-h1" in x for x in p) and any("요청 사항" in x for x in p)
    assert any("참고 URL" in x for x in draft.check(GOOD + "\n\n참고 URL: https://x", inp, adv["url"]))


def test_check_cve_severity_url(db):
    r = run_customers(db)
    res, why, assets, cust = r["샘플A"]
    adv = dict(db.execute("SELECT * FROM advisory").fetchone())
    inp = draft.build_input(adv, [], dict(cust), assets, res, why)
    ok = draft.finalize(GOOD + f"\n- {adv['id']} 심각도 {adv['cvss_severity']}", adv["url"])
    assert draft.check(ok, inp, adv["url"]) == []
    bad = draft.finalize(GOOD + "\n- CVE-1999-0001 LOW https://evil.example.com/x.", adv["url"])
    p = " ".join(draft.check(bad, inp, adv["url"]))
    assert "CVE-1999-0001" in p and "LOW" in p and "https://evil.example.com/x" in p


# --- 한/영 ---
GOOD_EN = "\n".join(["■ Vulnerability Overview\n- Affects 11.2.7-h26 and earlier.", "■ Affected Scope\n- x", "■ Impact on Your Environment\n- x",
                     "■ Current Status\n- [Confirmation needed: threat signature]", "■ Requested Actions\n- x"])


def test_english_draft(db):
    res, why, assets, cust = run_customers(db)["샘플A"]
    adv = dict(db.execute("SELECT * FROM advisory").fetchone())
    inp = draft.build_input(adv, [], dict(cust), assets, res, why)
    cl = FakeClient(GOOD_EN + "\n\nReference URL: https://evil.example.com/")
    body = draft.finalize(draft.generate(inp, cl, "m", lang="en"), adv["url"], "en")
    assert "Vulnerability = 취약점" in cl.sent["system"] and "English" in cl.sent["system"]  # 보안 용어집 주입
    assert body.endswith("Reference URL: " + adv["url"]) and "evil.example.com" not in body
    assert draft.check(body, inp, adv["url"], "en") == [] and draft.lang_of(body) == "en"
    assert draft.check(body, inp, adv["url"])  # 한국어 기준으로는 섹션 누락
    assert draft.lang_of(GOOD) == "ko"


def test_translate_uses_glossary():
    cl = FakeClient("서비스 거부")
    assert draft.translate("Denial of Service", "ko", cl, "m") == "서비스 거부"
    assert "Korean" in cl.sent["system"] and "Denial of Service (DoS) = 서비스 거부" in cl.sent["system"]


def test_ui_strings_translated():
    import re
    import i18n
    src = (Path(__file__).parent.parent / "app.py").read_text()
    keys = set(re.findall(r'\bt\(\s*"([^"]*[가-힣][^"]*)"', src)) | {"직접 입력", "초안", "승인", "반려", "저장(초안)"}
    assert [k for k in keys if k not in i18n.EN] == []
    t = i18n.translator("en")
    assert t("{cnt}건 수집", cnt=3) == "3 collected" and i18n.translator("ko")("{cnt}건 수집", cnt=3) == "3건 수집"


def test_menu_desc_and_warning_translation():
    import i18n
    for k, v in i18n.MENU_DESC.items():
        assert len(v) <= 20 and len(i18n.EN[v]) <= 20, k
    ws = ["섹션 누락: ■ 요청 사항", "입력에 없는 버전/숫자: 99.9", "입력에 없는 CVE ID: CVE-1-1", "입력의 심각도(HIGH)와 다른 심각도: LOW",
          "입력에 없는 URL: https://x", "참고 URL이 출처 기록과 다름"]
    en = [i18n.warning(w, "en") for w in ws]
    assert not any("입력" in w or "섹션" in w or "참고" in w for w in en)
    assert en[3] == "Severity differs from input (HIGH): LOW" and i18n.warning(ws[0], "ko") == ws[0]
    assert i18n.warning("알 수 없음", "en") == "알 수 없음"


def test_kst_format():
    from i18n import kst
    assert kst("2026-12-09T22:20:00.000Z") == "2026-12-10 07:20"
    assert kst("2026-12-12T01:22:06+00:00") == "2026-12-12 10:22"
    assert kst("") == "" and kst(None) is None and kst("?") == "?"


def test_faq_has_english():
    import i18n
    assert i18n.FAQ and all(s in i18n.EN for item in i18n.FAQ for s in item)


# --- 확인 필요: 차단과 추가 조사 ---
@pytest.mark.parametrize("body,exp", [("[확인 필요: x]", True), ("[ 확인필요 ]", True), ("[Confirmation needed: x]", True),
                                      ("적용 여부 확인이 필요합니다.", False), ("", False)])
def test_unresolved(body, exp):
    assert draft.unresolved(body) is exp


def test_research_uses_vendor_domain_and_keeps_original_on_bad_output():
    from types import SimpleNamespace as NS

    class C:
        def __init__(self, *replies):
            self.replies, self.sent, self.messages = list(replies), [], self

        def create(self, **kw):
            self.sent.append(kw)
            return self.replies.pop(0)

    hit = NS(type="web_search_tool_result", content=[NS(url="https://docs.paloaltonetworks.com/x")] * 2)
    cl = C(NS(content=[hit], stop_reason="pause_turn"),
           NS(content=[NS(type="text", text="찾았습니다\n<email>새 본문</email><sources>https://docs.paloaltonetworks.com/x\nhttps://invented.example</sources>")], stop_reason="end_turn"))
    body, urls = draft.research("원본 [확인 필요: x]", {"customer": {"name": "비밀고객"}}, "u", cl, "m")
    assert "비밀고객" not in cl.sent[0]["messages"][0]["content"]  # 고객 정보는 조사에 넘기지 않음
    assert body == "새 본문" and urls == ["https://docs.paloaltonetworks.com/x"]
    assert cl.sent[0]["tools"][0]["allowed_domains"] == ["paloaltonetworks.com"] and len(cl.sent) == 2
    bad = C(NS(content=[NS(type="text", text="형식 없음")], stop_reason="end_turn"))
    assert draft.research("원본", {}, "u", bad, "m") == ("원본", [])


def test_research_warnings_translated():
    import i18n
    assert i18n.warning("추가 조사 출처(내용 확인 필요): https://x", "en").startswith("Researched source")
    assert i18n.warning("추가 조사 실패: APIError", "en") == "Additional research failed: APIError"


# --- CISA KEV ---
def kev_session(data):
    from types import SimpleNamespace as NS
    resp = NS(status_code=200, raise_for_status=lambda: None, json=lambda: data)
    return NS(get=lambda url, **kw: resp)


def test_kev_sync_joins_advisory_and_keeps_data_on_bad_response(db):
    import kev
    good = json.loads((FX / "kev.json").read_text())
    ref = portal.load_reference("CISA KEV")
    assert ref["allowed_domain"] == "www.cisa.gov"
    assert kev.sync(db, ref, kev_session(good)) == 1
    q = "SELECT k.due_date FROM kev k JOIN advisory a ON a.cve_id=k.cve_id"
    assert [r[0] for r in db.execute(q)] == ["2026-12-14"]
    item = good["vulnerabilities"][0]
    notes = db.execute("SELECT notes FROM kev").fetchone()[0]
    assert kev.links(notes) == ["https://example.com/a", "https://nvd.nist.gov/vuln/detail/CVE-2026-0342"]
    assert kev.links(None) == []
    assert kev.catalog_url("CVE-2026-0342").endswith("/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-0342")
    for bad in ([], {**good, "count": 2}, {"count": 0, "vulnerabilities": []},
                {"count": 1, "vulnerabilities": [{**item, "dueDate": None}]},
                {"count": 1, "vulnerabilities": [{**item, "cveID": "x"}]},
                {"count": 2, "vulnerabilities": [item, item]}):
        with pytest.raises(kev.KevError):
            kev.sync(db, ref, kev_session(bad))
        assert [r[0] for r in db.execute(q)] == ["2026-12-14"]
    with pytest.raises(portal.PortalError):
        kev.sync(db, {**ref, "url": "https://example.com/kev.json"}, kev_session(good))


def test_connect_adds_notes_column_to_old_kev_table(tmp_path):
    import sqlite3
    p = str(tmp_path / "old.db")
    with sqlite3.connect(p) as old:
        old.execute("CREATE TABLE kev(cve_id TEXT PRIMARY KEY, date_added TEXT, due_date TEXT, ransomware TEXT, "
                    "required_action TEXT, name TEXT, vendor_project TEXT, product TEXT)")
    assert [r[1] for r in connect(p).execute("PRAGMA table_info(kev)")][-1] == "notes"


def test_column_help_has_english():
    import i18n
    assert [k for k, v in i18n.COL_HELP.items() if v not in i18n.EN] == []
    assert list(i18n.COL_HELP) == ["ID", "제목", "CVSS", "등급", "악용", "KEV", "KEV 기한", "KEV 원문", "발견일(KST)", "수정일(KST)", "출처"]


def test_free_plan_limit_and_refund(db):
    from db import give_back, take_use, uses_left
    assert [take_use(db, "a@x.com") for _ in range(4)] == [True, True, True, False]
    assert uses_left(db, "a@x.com") == 0 and uses_left(db, "b@x.com") == 3
    give_back(db, "a@x.com")
    assert uses_left(db, "a@x.com") == 1
    give_back(db, "b@x.com")
    assert uses_left(db, "b@x.com") == 3


def test_translation_cache_skips_api(db):
    assert draft.cached_translation(db, "SAML bypass", "en") == "SAML bypass"
    assert draft.cached_translation(db, "SAML bypass", "ko") is None
    draft.save_translation(db, "SAML bypass", "ko", "SAML 우회")
    assert draft.cached_translation(db, "SAML bypass", "ko") == "SAML 우회"
    assert draft.cached_translation(db, "수정 전", "en") is None


# --- 앱 화면: 로그인·필수 표시 (st.user는 가짜) ---
def run_app(tmp_path, monkeypatch, user=None):
    import streamlit as st
    from streamlit.testing.v1 import AppTest
    monkeypatch.setenv("VULAY_DB", str(tmp_path / "app.db"))
    at = AppTest.from_file(str(Path(__file__).parent.parent / "app.py"), default_timeout=30)
    if user is not None:
        class User(dict):
            is_logged_in = bool(user)
        monkeypatch.setattr(st, "user", User(user))
        at.secrets["auth"] = {"cookie_secret": "x"}
    return at.run()


def test_app_login_gate_and_free_plan(tmp_path, monkeypatch):
    at = run_app(tmp_path, monkeypatch, user={})
    assert [b.label for b in at.button] == ["Microsoft로 로그인"] and not at.header
    at = run_app(tmp_path, monkeypatch, user={"preferred_username": "A@x.com"})
    assert not at.exception
    assert [c.value for c in at.sidebar.caption][:2] == ["a@x.com", "무료 플랜: AI 기능 3회 남음"]


def test_app_without_auth_marks_required_fields(tmp_path, monkeypatch):
    at = run_app(tmp_path, monkeypatch)
    assert not at.exception and at.header
    at.sidebar.radio[1].set_value("고객사 등록").run()
    assert [b.label for b in at.main.button][:2] == ["새 고객사 등록", "자산 등록"] and not at.text_input  # 평소엔 버튼만
    at.main.button[0].click().run()
    assert [x.label for x in at.text_input] == ["고객사명 :red[*]", "담당자 이름", "담당자 이메일"]


def test_app_asset_popup(tmp_path, monkeypatch):
    at = run_app(tmp_path, monkeypatch)
    at.sidebar.radio[1].set_value("고객사 등록").run()
    at.main.button[1].click().run()
    assert not at.exception
    assert [x.label for x in at.selectbox][:1] == ["고객사 :red[*]"]


def test_add_customer_and_asset(db):
    from db import add_asset, add_customer
    cid = add_customer(db, "새고객", "", "")
    assert cid and add_customer(db, "새고객", "", "") is None
    aid = add_asset(db, cid, "Palo Alto Networks", "PAN-OS", "11.2.8", False, {"platform": "M-Series"})
    assert [tuple(r) for r in db.execute("SELECT key,value FROM asset_attr WHERE asset_id=?", (aid,))] == [("platform", "M-Series")]


def test_language_change_keeps_menu(tmp_path, monkeypatch):
    at = run_app(tmp_path, monkeypatch)
    for menu, lang, title in (("고객사 등록", "en", "Customers"), ("자주 묻는 질문", "ko", "자주 묻는 질문")):
        at.sidebar.radio[1].set_value(menu).run()
        at.sidebar.radio[0].set_value(lang).run()
        assert at.sidebar.radio[1].value == menu and at.header[0].value == title


def test_app_edit_contact(tmp_path, monkeypatch):
    from db import add_customer, connect
    at = run_app(tmp_path, monkeypatch)
    db = connect()
    cid = add_customer(db, "수정고객", "옛이름", "old@example.com")
    at.sidebar.radio[1].set_value("고객사 등록").run()
    at.button(key=f"edit{cid}").click().run()
    assert [x.value for x in at.text_input] == ["옛이름", "old@example.com"]
    at.text_input(key=f"cn{cid}").set_value("새이름")
    next(b for b in at.button if b.label == "저장").click()
    at.button(key=f"edit{cid}").click()  # AppTest는 팝업 내부 재실행을 흉내내지 못해 함께 누른다
    at.run()
    row = db.execute("SELECT contact_name, contact_email FROM customer WHERE id=?", (cid,)).fetchone()
    assert tuple(row) == ("새이름", "old@example.com")


def test_questions_cover_rules_and_keep_values():
    import i18n
    import mapping
    import questions
    conds = mapping.load_conditions(Path(__file__).parent.parent / "conditions.yaml")
    rules = [r for rs in conds.values() for r in rs]
    assert {r["attr"] for r in rules} <= set(questions.ASKED)  # 새 조건에는 질문이 있어야 한다
    assert all("contains" in r for r in rules if r["attr"] == "auth_method")  # 여러 개를 고르면 "SAML, LDAP"로 저장
    labels = list(questions.AUTH_METHODS.values()) + list(questions.DEVICES.values())
    assert [x for x in labels if x not in i18n.EN and x != "Panorama"] == []
    assert questions.asks_auth("PAN-OS") and not questions.asks_auth("Prisma Access Agent")
    assert questions.platform_kind("GlobalProtect App", False) == "os" and questions.platform_kind("Cloud NGFW", None) is None
    answers, rest = questions.split_attrs({"Auth_Method": "SAML", "note": "x"}, ["auth_method"])
    assert answers == {"auth_method": "SAML"} and rest == {"note": "x"}


def test_app_edit_asset_keeps_and_changes_values(tmp_path, monkeypatch):
    from db import add_asset, add_customer, connect
    at = run_app(tmp_path, monkeypatch)
    db = connect()
    cid = add_customer(db, "수정고객", "", "")
    aid = add_asset(db, cid, "Palo Alto Networks", "PAN-OS", "11.2.8", True,
                    {"platform": "M-Series", "auth_method": "saml, ldap", "idp": "Entra ID", "note": "keep"})
    at.sidebar.radio[1].set_value("고객사 등록").run()
    at.button(key=f"asset{aid}").click().run()
    assert not at.exception
    assert at.multiselect[0].value == ["SAML", "LDAP"]
    at.multiselect[0].set_value(["SAML", "RADIUS"])
    next(b for b in at.button if b.label == "저장").click()
    at.button(key=f"asset{aid}").click()  # AppTest는 팝업 내부 재실행을 흉내내지 못해 함께 누른다
    at.run()
    got = dict(tuple(r) for r in db.execute("SELECT key,value FROM asset_attr WHERE asset_id=?", (aid,)))
    assert got == {"platform": "M-Series", "auth_method": "SAML, RADIUS", "idp": "Entra ID", "note": "keep"}


# --- 잘린 응답·누락 섹션 ---
class CutClient:
    def __init__(self, text="잘린 문장 9183-"):
        self.text, self.messages = text, self

    def create(self, **kw):
        from types import SimpleNamespace as NS
        return NS(content=[NS(type="text", text=self.text)], stop_reason="max_tokens")


@pytest.mark.parametrize("call", [
    lambda: draft.generate({"advisory": {}, "customer": {}}, CutClient(), "m"),
    lambda: draft.research("원본 [확인 필요: x]", {}, "u", CutClient("<email>반쯤"), "m"),
    lambda: draft.translate("Denial of Service", "ko", CutClient("서비스"), "m")])
def test_truncated_response_is_rejected(call):
    with pytest.raises(draft.Truncated):
        call()


def test_missing_sections():
    full = draft.finalize(GOOD, "https://u")
    assert draft.missing_sections(full) == [] and draft.missing_sections(draft.finalize(GOOD_EN, "https://u", "en")) == []
    cut = draft.finalize(GOOD.split("■ 요청 사항")[0], "https://u")
    assert draft.missing_sections(cut) == ["■ 요청 사항"]
    assert draft.missing_sections(draft.finalize(GOOD.split("■ 요청 사항")[0] + "■ 요청 사항", "https://u")) == ["■ 요청 사항"]


@pytest.mark.parametrize("body,status", [("cut", "초안"), ("cut", "승인"), ("full", "초안")])
def test_app_blocks_incomplete_draft(tmp_path, monkeypatch, body, status):
    from db import connect
    at = run_app(tmp_path, monkeypatch)
    db = connect()
    text = draft.finalize(GOOD.replace("[확인 필요: 적용 여부]", "x"), "https://u")
    if body == "cut":
        text = draft.finalize(text.split("■ 요청 사항")[0], "https://u")
    with db:
        db.execute("INSERT INTO advisory(id,title,url) VALUES('CVE-T','t','https://u')")
        db.execute("INSERT INTO draft VALUES('CVE-T',1,?,?,'[]','2026-01-01T00:00:00+00:00')", (text, status))
    at.sidebar.radio[1].set_value("초안 검토").run()
    next(b for b in at.button if b.label == "승인").click().run()
    now = db.execute("SELECT status FROM draft").fetchone()[0]
    exported = [s.value for s in at.subheader if "내보내기" in s.value]
    assert not at.exception
    if body == "full":
        assert now == "승인" and exported
    else:
        assert now == status and not exported


# --- 브랜치 없는 임계값·구성 요소 라벨 ---
@pytest.mark.parametrize("ver,aff,exp", [
    ("1.1.1000000", "< 1.1.1002202", "affected"), ("1.1.1002202", "< 1.1.1002202", "not_affected"),
    ("1.0.5", "< 1.1.3701", "affected"), ("150.0.0.1", "< 157.19.5.51", "affected"), ("158.0.0.1", "< 157.19.5.51", "not_affected"),
    ("14.0", "< 15.0.3.21, < 15.2.2.17", "affected"), ("15.1.0", "< 15.0.3.21, < 15.2.2.17", "under_investigation"),
    ("15.3.0", "< 15.0.3.21, < 15.2.2.17", "not_affected")])
def test_version_status_without_branch(ver, aff, exp):
    assert mapping.version_status(ver, aff, {})[0] == exp


def test_component_labels_and_zero_branch():
    r = lambda product, branch, aff: {"product": product, "branch": branch, "affected_raw": aff}
    rows = [r("Idira PAM - PVWA", "15.2", "< 15.2.4"), r("Idira PAM - Digital Vault", "15.2", "< 15.2.6"),
            r("Idira - Connector", "0", "< 1.1.1002202")]
    judge = lambda product, ver: mapping.judge_asset({"product": product, "version": ver, "attrs": {}}, rows, [])
    st, why = judge("Idira PAM", "15.2.5")  # 한 구성 요소라도 영향이면 영향
    assert st == "affected" and "Digital Vault" in why and "구성 요소" in why
    assert judge("Idira PAM", "15.2.6")[0] == "not_affected"
    assert judge("Idira - Connector", "1.1.1000000")[0] == "affected"
    assert judge("Idira", "1.0")[0] != "affected"  # 브랜드명만으로는 묶지 않는다
