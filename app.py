import json
from datetime import datetime, timedelta, timezone

import streamlit as st
from dotenv import load_dotenv

import advisories, catalog, draft, mapping, portal
from db import connect, get_meta
from seed import seed

load_dotenv()
st.set_page_config(page_title="Vulay", layout="wide")
db = connect()
seed(db)
PORTAL = portal.load_portals()[0]
CONDS = mapping.load_conditions(portal.HERE / "conditions.yaml")
LABEL = {"affected": "🔴 affected", "not_affected": "🟢 not_affected", "under_investigation": "🟡 under_investigation"}

page = st.sidebar.radio("메뉴", ["취약점·판정", "초안 검토", "고객사 등록", "카탈로그"])
st.sidebar.caption(f"포털: {PORTAL['name']}\n\n허용 도메인: {PORTAL['allowed_domain']}")


def kst(iso):
    """포털의 UTC ISO 시각 → 'YYYY-MM-DD HH:mm'(KST). 해석 불가하면 원문 그대로."""
    try:
        return (datetime.fromisoformat(iso.replace("Z", "+00:00")).astimezone(timezone(timedelta(hours=9)))).strftime("%Y-%m-%d %H:%M")
    except (AttributeError, ValueError):
        return iso


def attrs_of(asset_id):
    return {r["key"]: r["value"] for r in db.execute("SELECT key,value FROM asset_attr WHERE asset_id=?", (asset_id,))}


def assets_of(cid):
    return [{"id": a["id"], "product": a["product"], "version": a["version"], "attrs": attrs_of(a["id"])}
            for a in db.execute("SELECT * FROM asset WHERE customer_id=?", (cid,))]


# ───────── 카탈로그
if page == "카탈로그":
    st.header("제품 카탈로그")
    st.caption(f"마지막 동기화: {get_meta(db, 'catalog_synced_at') or '없음'}")
    if st.button("카탈로그 동기화"):
        try:
            n, vs = catalog.sync(db, PORTAL, portal.make_fetcher(PORTAL))
            st.success(f"제품 {n}개 동기화, 버전까지 받은 제품: {vs}")
        except Exception as e:  # 구조 변경·도메인 위반 등: 기존 카탈로그는 그대로
            st.error(f"동기화 실패 — 기존 카탈로그 유지: {e}")
    rows = db.execute("SELECT p.name, p.has_versions, p.missing, (SELECT count(*) FROM catalog_version v WHERE v.product_id=p.id AND v.missing=0) AS versions "
                      "FROM catalog_product p ORDER BY p.name").fetchall()
    st.dataframe([{"제품": r["name"], "버전 동기화 대상": bool(r["has_versions"]), "버전 수": r["versions"],
                   "상태": "목록에서 사라짐" if r["missing"] else ""} for r in rows], width='stretch')

# ───────── 고객사 등록
elif page == "고객사 등록":
    st.header("고객사 등록")
    existing = [r["name"] for r in db.execute("SELECT name FROM customer ORDER BY id")]
    target = st.selectbox("고객사", ["(새 고객사)"] + existing)
    if target == "(새 고객사)":
        name = st.text_input("고객사명")
        c1, c2 = st.columns(2)
        cn, ce = c1.text_input("담당자 이름"), c2.text_input("담당자 이메일")
    st.subheader("자산 추가")
    vendor = st.selectbox("벤더", [PORTAL["vendor"]])
    prods = [r["name"] for r in db.execute("SELECT name FROM catalog_product WHERE missing=0 ORDER BY name")]
    if not prods:
        st.warning("카탈로그가 비어 있습니다. '카탈로그' 메뉴에서 먼저 동기화하세요.")
    product = st.selectbox("제품", prods)
    vers = [r["version"] for r in db.execute(
        "SELECT v.version FROM catalog_version v JOIN catalog_product p ON p.id=v.product_id WHERE p.name=? AND v.missing=0", (product,))]
    pick = st.selectbox("버전", vers + ["직접 입력"])
    custom = pick == "직접 입력"
    version = st.text_input("버전 직접 입력") if custom else pick
    st.caption("구성 속성(key=value, 한 줄에 하나). Prisma Access는 dataplane_panos=11.2.7-h20 처럼 데이터플레인 PAN-OS 버전 필요.")
    attr_text = st.text_area("구성 속성", placeholder="auth_method=SAML\nidp=Entra ID")
    if st.button("저장"):
        attrs = dict(l.split("=", 1) for l in attr_text.splitlines() if "=" in l)
        attrs = {k.strip(): v.strip() for k, v in attrs.items()}
        if target == "(새 고객사)":
            if not name.strip() or not version.strip():
                st.error("고객사명과 버전은 필수입니다.")
                st.stop()
            cid = db.execute("INSERT INTO customer(name,contact_name,contact_email) VALUES(?,?,?)", (name.strip(), cn, ce)).lastrowid
        else:
            cid = db.execute("SELECT id FROM customer WHERE name=?", (target,)).fetchone()[0]
        aid = db.execute("INSERT INTO asset(customer_id,vendor,product,version,custom) VALUES(?,?,?,?,?)",
                         (cid, vendor, product, version.strip(), int(custom))).lastrowid
        db.executemany("INSERT INTO asset_attr VALUES(?,?,?)", [(aid, k, v) for k, v in attrs.items()])
        db.commit()
        st.success("저장했습니다.")
    st.subheader("등록된 고객사")
    for c in db.execute("SELECT * FROM customer ORDER BY id"):
        with st.expander(f"{c['name']} — {c['contact_name']} <{c['contact_email']}>"):
            for a in db.execute("SELECT * FROM asset WHERE customer_id=?", (c["id"],)):
                missing = db.execute("SELECT 1 FROM catalog_product p LEFT JOIN catalog_version v ON v.product_id=p.id AND v.version=? "
                                     "WHERE p.name=? AND (p.missing=1 OR v.missing=1)", (a["version"], a["product"])).fetchone()
                st.write(f"{a['product']} {a['version']}" + (" ✏️직접 입력" if a["custom"] else "") + (" ⚠️목록에서 사라짐" if missing else ""),
                         attrs_of(a["id"]))

# ───────── 취약점·판정
elif page == "취약점·판정":
    st.header("취약점 목록")
    c1, c2 = st.columns([1, 3])
    n = c1.number_input("최근 N건", 1, 25, 10)
    if c2.button("권고 수집 (수동)"):
        try:
            cnt, errs = advisories.collect(db, PORTAL, portal.make_fetcher(PORTAL), int(n))
            st.success(f"{cnt}건 수집")
            for e in errs:
                st.warning(e)
        except Exception as e:
            st.error(f"수집 중단: {e}")
    st.caption(f"마지막 수집: {get_meta(db, 'last_collect_at') or '없음'}  {('· 오류: ' + get_meta(db, 'last_collect_error')) if get_meta(db, 'last_collect_error') else ''}")
    advs = db.execute("SELECT * FROM advisory ORDER BY modified DESC").fetchall()
    st.dataframe([{"ID": a["id"], "제목": a["title"], "CVSS": a["cvss_score"], "등급": a["cvss_severity"],
                   "악용": {1: "확인됨", 0: "미확인", None: "-"}[a["exploited"]], "발견일(KST)": kst(a["published"]), "수정일(KST)": kst(a["modified"]),
                   "출처": a["url"]} for a in advs],  # a["url"]은 해당 권고 상세 페이지
                 column_config={"출처": st.column_config.LinkColumn("출처", display_text="Palo Alto Networks Security Advisories")},
                 width='stretch')
    if advs:
        sel = st.selectbox("권고 선택", [a["id"] for a in advs])
        a = db.execute("SELECT * FROM advisory WHERE id=?", (sel,)).fetchone()
        st.markdown(f"**{a['title']}** — [{a['url']}]({a['url']})")
        st.caption(f"CWE {a['cwe']} · {a['cvss_vector']} · 출처 요청 URL: {a['request_url']} / {a['detail_url']} · 수집 {a['fetched_at']} · sha256 {a['sha256']}")
        st.write(a["summary"])
        if a["conditions_text"]:
            with st.expander("영향 조건(원문)"):
                st.text(a["conditions_text"])
        if sel not in CONDS:
            st.info("이 권고에는 conditions.yaml 규칙이 없습니다. 구성 조건은 검증되지 않습니다.")
        rows = [dict(r) for r in db.execute("SELECT * FROM advisory_affected WHERE advisory_id=?", (sel,))]
        if st.button("판정 실행"):
            for c in db.execute("SELECT * FROM customer"):
                res, why = mapping.judge_customer(assets_of(c["id"]), rows, CONDS.get(sel, []),
                                                   " ".join(filter(None, (a["title"], a["summary"], a["conditions_text"]))))
                db.execute("INSERT OR REPLACE INTO verdict VALUES(?,?,?,?,?)", (sel, c["id"], res, why, draft.now()))
            db.commit()
        for v in db.execute("SELECT v.*, c.name FROM verdict v JOIN customer c ON c.id=v.customer_id WHERE advisory_id=?", (sel,)):
            st.markdown(f"**{v['name']}** {LABEL[v['result']]}")
            st.caption(v["reason"])
            if v["result"] != "not_affected" and st.button("초안 생성", key=f"d{v['customer_id']}"):
                cust = dict(db.execute("SELECT * FROM customer WHERE id=?", (v["customer_id"],)).fetchone())
                assets = [{k: x[k] for k in ("product", "version", "attrs")} for x in assets_of(cust["id"])]
                inp = draft.build_input(dict(a), rows, cust, assets, v["result"], v["reason"])
                try:
                    body = draft.finalize(draft.generate(inp), a["url"])
                except Exception as e:
                    st.error(f"초안 생성 실패: {type(e).__name__}: {e}")
                    st.stop()
                db.execute("INSERT OR REPLACE INTO draft VALUES(?,?,?,?,?,?)",
                           (sel, cust["id"], body, "초안", json.dumps(draft.check(body, inp, a["url"]), ensure_ascii=False), draft.now()))
                db.commit()
                st.success("초안을 만들었습니다. '초안 검토' 메뉴에서 확인하세요.")

# ───────── 초안 검토
else:
    st.header("초안 검토")
    ds = db.execute("SELECT d.*, c.name, c.contact_email, a.title FROM draft d JOIN customer c ON c.id=d.customer_id "
                    "JOIN advisory a ON a.id=d.advisory_id ORDER BY d.updated_at DESC").fetchall()
    if not ds:
        st.info("초안이 없습니다.")
    else:
        i = st.selectbox("초안", range(len(ds)), format_func=lambda i: f"[{ds[i]['status']}] {ds[i]['advisory_id']} → {ds[i]['name']}")
        d = ds[i]
        for w in json.loads(d["warnings"] or "[]"):
            st.warning(w)
        body = st.text_area("본문 (수정 가능)", d["body"], height=420, key=f"b{i}{d['updated_at']}")
        k = (d["advisory_id"], d["customer_id"])
        c1, c2, c3 = st.columns(3)
        for col, status in zip((c1, c2, c3), ("저장(초안)", "승인", "반려")):
            if col.button(status):
                db.execute("UPDATE draft SET body=?, status=?, updated_at=? WHERE advisory_id=? AND customer_id=?",
                           (body, "초안" if status.startswith("저장") else status, draft.now(), *k))
                db.commit()
                st.rerun()
        if d["status"] == "승인":
            st.subheader("내보내기 (실제 발송은 하지 않음)")
            st.code(body, language=None)  # 우측 상단 복사 버튼
            st.download_button(".eml 저장", draft.to_eml(f"[보안 공지] {d['advisory_id']} {d['title']}", d["contact_email"], body),
                               file_name=f"{d['advisory_id']}_{d['name']}.eml", mime="message/rfc822")
