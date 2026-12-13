import json
import os

import streamlit as st
from dotenv import load_dotenv

import advisories, catalog, draft, i18n, kev, mapping, portal, questions
from db import add_asset, add_customer, connect, get_meta, give_back, set_contact, take_use, update_asset, uses_left
from seed import seed
from i18n import kst

load_dotenv()
st.set_page_config(page_title="Vulay", layout="wide")
db = connect()
seed(db)
PORTAL = portal.load_portals()[0]
KEV = portal.load_reference("CISA KEV")
CONDS = mapping.load_conditions(portal.HERE / "conditions.yaml")
EMOJI = {"affected": "🔴", "not_affected": "🟢", "under_investigation": "🟡"}

LANGS = {"ko": "한국어", "en": "English"}
lang = st.sidebar.radio("언어 / Language", list(LANGS), format_func=LANGS.get, horizontal=True)
t = i18n.translator(lang)
TR = st.session_state.setdefault("tr", {})  # (언어, 원문) → 번역문. 버튼을 눌러야 Claude를 호출한다
shown = lambda text: TR.get((lang, text), text)
required = lambda label: f"{t(label)} :red[*]"  # 필수 입력 표시
try:
    AUTH = "auth" in st.secrets  # .streamlit/secrets.toml에 [auth]가 있을 때만 로그인 요구
except FileNotFoundError:  # secrets 파일 자체가 없음
    AUTH = False
ACCOUNT, FREE = None, False  # FREE: 횟수 제한 대상
if AUTH:
    if not st.user.is_logged_in:
        st.title("Vulay")
        if st.button(t("Microsoft로 로그인")):
            st.login("microsoft")
        st.stop()
    ACCOUNT = str(st.user.get("email") or st.user.get("preferred_username") or st.user.get("sub") or "").lower()
    if not ACCOUNT:
        st.error(t("계정 정보를 읽을 수 없어 사용할 수 없습니다."))
        st.stop()
    paid = {x.strip().lower() for x in os.environ.get("VULAY_PAID_ACCOUNTS", "").split(",") if x.strip()}
    FREE = ACCOUNT not in paid
    st.sidebar.caption(ACCOUNT)
    if FREE:
        st.sidebar.caption(t("무료 플랜: AI 기능 {n}회 남음", n=uses_left(db, ACCOUNT)))
    st.sidebar.button(t("로그아웃"), on_click=st.logout)


def spend():
    """AI 호출 전 1회 차감. 남은 횟수가 없으면 안내하고 False."""
    if not FREE or take_use(db, ACCOUNT):
        return True
    st.error(t("무료 플랜의 AI 기능 3회를 모두 사용했습니다."))
    return False


MENUS = list(i18n.MENU_DESC)
# 언어를 바꾸면 라벨이 달라져 위젯이 새로 만들어지므로, 고른 메뉴를 다시 넣어 유지한다
if "page" in st.session_state:
    st.session_state["page"] = st.session_state["page"]
page = st.sidebar.radio(t("메뉴"), MENUS, format_func=t, captions=[t(i18n.MENU_DESC[m]) for m in MENUS], key="page")
st.sidebar.caption(f"{t('포털')}: {PORTAL['name']}\n\n{t('허용 도메인')}: {PORTAL['allowed_domain']}")


def attrs_of(asset_id):
    return {r["key"]: r["value"] for r in db.execute("SELECT key,value FROM asset_attr WHERE asset_id=?", (asset_id,))}


def assets_of(cid):
    return [{"id": a["id"], "product": a["product"], "version": a["version"], "attrs": attrs_of(a["id"])}
            for a in db.execute("SELECT * FROM asset WHERE customer_id=?", (cid,))]


# ───────── 카탈로그
if page == "카탈로그":
    st.header(t("제품 카탈로그"))
    st.caption(f"{t('마지막 동기화')}: {kst(get_meta(db, 'catalog_synced_at')) or t('없음')}")
    if st.button(t("카탈로그 동기화")):
        try:
            n, vs = catalog.sync(db, PORTAL, portal.make_fetcher(PORTAL))
            st.success(t("제품 {n}개 동기화, 버전까지 받은 제품: {vs}", n=n, vs=vs))
        except Exception as e:  # 구조 변경·도메인 위반 등: 기존 카탈로그는 그대로
            st.error(f"{t('동기화 실패 — 기존 카탈로그 유지')}: {e}")
    rows = db.execute("SELECT p.name, p.has_versions, p.missing, (SELECT count(*) FROM catalog_version v WHERE v.product_id=p.id AND v.missing=0) AS versions "
                      "FROM catalog_product p ORDER BY p.name").fetchall()
    st.dataframe([{t("제품"): r["name"], t("버전 동기화 대상"): bool(r["has_versions"]), t("버전 수"): r["versions"],
                   t("상태"): t("목록에서 사라짐") if r["missing"] else ""} for r in rows], width='stretch')

# ───────── 고객사 등록
elif page == "고객사 등록":
    st.header(t("고객사 등록"))

    def customer_form():  # 팝업 내용
        name = st.text_input(required("고객사명"))
        c1, c2 = st.columns(2)
        cn, ce = c1.text_input(t("담당자 이름")), c2.text_input(t("담당자 이메일"))
        st.caption(f":red[*] {t('필수 입력')}")
        if st.button(t("저장"), type="primary"):
            if not name.strip():
                st.error(t("고객사명은 필수입니다."))
            elif add_customer(db, name.strip(), cn, ce) is None:
                st.error(t("이미 등록된 고객사명입니다."))
            else:
                st.session_state["flash"] = "고객사를 등록했습니다. 이어서 자산을 등록하세요."
                st.rerun()  # 팝업 닫기

    def asset_fields(product, key, version="", attrs=None):
        """버전과 구성 속성 질문. (버전, 직접 입력 여부, 속성)을 돌려준다."""
        attrs = attrs or {}
        vers = [r["version"] for r in db.execute(
            "SELECT v.version FROM catalog_version v JOIN catalog_product p ON p.id=v.product_id WHERE p.name=? AND v.missing=0", (product,))]
        opts = vers + ["직접 입력"]
        at = 0 if not version else opts.index(version) if version in vers else len(vers)
        pick = st.selectbox(required("버전"), opts, index=at, format_func=t, key=f"{key}ver")
        custom = pick == "직접 입력"
        if custom:
            version = st.text_input(required("버전 직접 입력"), "" if version in vers else version, key=f"{key}custom")
        else:
            version = pick

        qualified = db.execute("SELECT 1 FROM advisory_affected WHERE (product=? OR product LIKE ? || ' - %') AND affected_raw LIKE '% on %'",
                              (product, product)).fetchone()
        kind = questions.platform_kind(product or "", qualified)
        auth = questions.asks_auth(product or "")
        shown_keys = (["platform"] if kind else []) + (["dataplane_panos"] if product == "Prisma Access" else []) \
            + (["auth_method", "idp"] if auth else [])
        have, rest = questions.split_attrs(attrs, shown_keys)

        def choose(label, options, current, **kw):  # 고르지 않으면 None(모름). 목록에 없는 값도 보존·입력 가능
            options = list(options) + ([current] if current and current not in options else [])
            return st.selectbox(t(label), options, index=options.index(current) if current else None,
                                placeholder=t("모름 (비워 두기)"), accept_new_options=True, **kw)

        answers = {}
        if shown_keys:
            st.markdown(f"**{t('구성 정보')}**")
            st.caption(t("아는 것만 고르세요. 확실하지 않으면 비워 두세요. 추측해서 고르면 판정이 틀릴 수 있습니다."))
        if kind == "device":
            answers["platform"] = choose(
                "장비 종류가 무엇인가요?", questions.DEVICES, have.get("platform"), key=f"{key}platform",
                format_func=lambda x: t(questions.DEVICES.get(x, x)),
                help=t("장비 화면 Dashboard의 모델명이 PA-, VM-으로 시작하면 방화벽, M-으로 시작하거나 Panorama면 Panorama입니다."))
        elif kind == "os":
            answers["platform"] = choose("어떤 운영체제에 설치되어 있나요?", questions.SYSTEMS, have.get("platform"), key=f"{key}os")
        if "dataplane_panos" in shown_keys:
            panos = [r["version"] for r in db.execute(
                "SELECT v.version FROM catalog_version v JOIN catalog_product p ON p.id=v.product_id WHERE p.name='PAN-OS' AND v.missing=0")]
            answers["dataplane_panos"] = choose(
                "데이터플레인 PAN-OS 버전", panos, have.get("dataplane_panos"), key=f"{key}dp",
                help=t("Prisma Access 관리 화면에서 확인한 데이터플레인 버전입니다. 예: 11.2.7-h20. 목록에 없으면 직접 입력하세요."))
        if auth:
            known = {m.lower(): m for m in questions.AUTH_METHODS}
            current = [known.get(x.strip().lower(), x.strip()) for x in have.get("auth_method", "").split(",") if x.strip()]
            options = list(questions.AUTH_METHODS) + [x for x in current if x not in questions.AUTH_METHODS]
            methods = st.multiselect(
                t("로그인할 때 쓰는 방식 (모두 선택)"), options, current, key=f"{key}auth", placeholder=t("모름 (비워 두기)"),
                format_func=lambda x: t(questions.AUTH_METHODS.get(x, x)),
                help=t("장비 관리화면 Device > Authentication Profile의 Type에서 확인합니다. 하나라도 빠뜨리면 '영향 없음'으로 잘못 나올 수 있습니다."))
            answers["auth_method"] = ", ".join(methods)
            if "SAML" in methods:
                answers["idp"] = choose("통합 로그인 서비스", questions.IDPS, have.get("idp"), key=f"{key}idp")

        with st.expander(t("직접 입력 (전문가용)")):
            text = st.text_area(t("구성 속성 (key=value, 한 줄에 하나)"), "\n".join(f"{k}={v}" for k, v in rest.items()), key=f"{key}extra")
        out = {k.strip(): v.strip() for k, v in (l.split("=", 1) for l in text.splitlines() if "=" in l)}
        for k, v in answers.items():
            if v:  # 비워 둔 질문은 직접 입력 값을 덮지 않는다
                out = {o: x for o, x in out.items() if o.lower() != k}
                out[k] = v.strip()
        return (version or "").strip(), custom, out

    def asset_form():
        ids = {r["name"]: r["id"] for r in db.execute("SELECT id,name FROM customer ORDER BY id")}
        target = st.selectbox(required("고객사"), list(ids), index=len(ids) - 1)  # 방금 등록한 고객사가 기본
        vendor = st.selectbox(t("벤더"), [PORTAL["vendor"]])
        prods = [r["name"] for r in db.execute("SELECT name FROM catalog_product WHERE missing=0 ORDER BY name")]
        if not prods:
            st.warning(t("카탈로그가 비어 있습니다. '카탈로그' 메뉴에서 먼저 동기화하세요."))
        product = st.selectbox(required("제품"), prods)
        version, custom, attrs = asset_fields(product, f"new_{product}_")
        st.caption(f":red[*] {t('필수 입력')}")
        if st.button(t("저장"), type="primary"):
            if not product or not version:
                st.error(t("제품과 버전은 필수입니다."))
            else:
                add_asset(db, ids[target], vendor, product, version, custom, attrs)
                st.session_state["flash"] = "자산을 등록했습니다."
                st.rerun()

    def asset_edit_form(a):
        st.write(f"**{a['product']}**")
        version, custom, attrs = asset_fields(a["product"], f"a{a['id']}_", a["version"], attrs_of(a["id"]))
        st.caption(f":red[*] {t('필수 입력')}")
        if st.button(t("저장"), type="primary"):
            if not version:
                st.error(t("제품과 버전은 필수입니다."))
            else:
                update_asset(db, a["id"], version, custom, attrs)
                st.session_state["flash"] = "자산을 수정했습니다. 판정을 다시 실행하세요."
                st.rerun()

    def contact_form(c):
        cn = st.text_input(t("담당자 이름"), c["contact_name"], key=f"cn{c['id']}")
        ce = st.text_input(t("담당자 이메일"), c["contact_email"], key=f"ce{c['id']}")
        if st.button(t("저장"), type="primary"):
            set_contact(db, c["id"], cn.strip(), ce.strip())
            st.session_state["flash"] = "담당자 정보를 수정했습니다."
            st.rerun()

    c1, c2, _ = st.columns([2, 2, 3])
    if c1.button(t("새 고객사 등록"), icon=":material/person_add:", width="stretch"):
        st.dialog(t("새 고객사 등록"))(customer_form)()
    has_customer = db.execute("SELECT 1 FROM customer").fetchone() is not None
    if c2.button(t("자산 등록"), icon=":material/add:", width="stretch", disabled=not has_customer):
        st.dialog(t("자산 등록"))(asset_form)()
    if "flash" in st.session_state:
        st.success(t(st.session_state.pop("flash")))
    st.subheader(t("등록된 고객사"))
    for c in db.execute("SELECT * FROM customer ORDER BY id"):
        with st.expander(f"{c['name']} — {c['contact_name']} <{c['contact_email']}>"):
            if not db.execute("SELECT 1 FROM asset WHERE customer_id=?", (c["id"],)).fetchone():
                st.write(t("등록된 자산 없음"))
            for a in db.execute("SELECT * FROM asset WHERE customer_id=?", (c["id"],)):
                missing = db.execute("SELECT 1 FROM catalog_product p LEFT JOIN catalog_version v ON v.product_id=p.id AND v.version=? "
                                     "WHERE p.name=? AND (p.missing=1 OR v.missing=1)", (a["version"], a["product"])).fetchone()
                st.write(f"{a['product']} {a['version']}" + (t(" ✏️직접 입력") if a["custom"] else "") + (t(" ⚠️목록에서 사라짐") if missing else ""),
                         attrs_of(a["id"]))
                if st.button(t("자산 수정"), key=f"asset{a['id']}", icon=":material/tune:"):
                    st.dialog(t("자산 수정"))(asset_edit_form)(a)
            if st.button(t("담당자 수정"), key=f"edit{c['id']}", icon=":material/edit:"):
                st.dialog(t("담당자 수정"))(contact_form)(c)

# ───────── 취약점·판정
elif page == "취약점·판정":
    st.header(t("취약점 목록"))
    c1, c2 = st.columns([1, 3])
    n = c1.number_input(t("최근 N건"), 1, 25, 10)
    if c2.button(t("권고 수집 (수동)")):
        try:
            cnt, errs = advisories.collect(db, PORTAL, portal.make_fetcher(PORTAL), int(n))
            st.success(t("{cnt}건 수집", cnt=cnt))
            for e in errs:
                st.warning(e)
        except Exception as e:
            st.error(f"{t('수집 중단')}: {e}")
        if KEV:  # 권고 수집 결과와 무관하게 별도 처리
            try:
                kev.sync(db, KEV)
            except Exception as e:
                st.warning(f"{t('KEV 갱신 실패 — 기존 데이터 유지')}: {e}")
    err_at, _, err = (get_meta(db, "last_collect_error") or "").partition(" ")  # "ISO시각 메시지"
    status = [f"🕒 {t('마지막 수집')}: {kst(get_meta(db, 'last_collect_at')) or t('없음')}",
              f"🕒 {t('KEV 갱신')}: {kst(get_meta(db, 'kev_synced_at')) or t('없음')}"]
    if err:
        status.append(f"⚠️ {t('오류')}: {kst(err_at)} {err}")
    status.append(f"ℹ️ {t('각 컬럼 제목에 마우스를 올리면 설명이 보입니다.')}")
    st.caption("  \n".join(status))  # 공백 두 칸 + 줄바꿈 = 마크다운 줄바꿈
    advs = db.execute("SELECT * FROM advisory ORDER BY modified DESC").fetchall()
    kevs = {r["cve_id"]: r for r in db.execute("SELECT k.* FROM kev k JOIN advisory a ON a.cve_id=k.cve_id")}

    def kev_cells(cve):
        k = kevs.get(cve)
        return {"KEV": t("등재") + (f" · {t('랜섬웨어')}" if k and k["ransomware"] == "Known" else "") if k else "-",
                t("KEV 기한"): k["due_date"][2:] if k else "-",  # 26-12-24
                t("KEV 원문"): kev.catalog_url(cve) if k else ""}

    picked = st.dataframe([{"ID": a["id"], t("제목"): a["title"], "CVSS": a["cvss_score"], t("등급"): a["cvss_severity"],
                   t("악용"): {1: t("확인됨"), 0: t("미확인"), None: "-"}[a["exploited"]], **kev_cells(a["cve_id"]), t("발견일(KST)"): kst(a["published"]), t("수정일(KST)"): kst(a["modified"]),
                   t("출처"): a["url"]} for a in advs],  # a["url"]은 해당 권고 상세 페이지
                 column_config={t(c): kind(t(c), help=t(i18n.COL_HELP[c]), **opt) for c, kind, opt in (
                     ("ID", st.column_config.TextColumn, {}), ("제목", st.column_config.TextColumn, {"width": "medium"}),
                     ("CVSS", st.column_config.NumberColumn, {}), ("등급", st.column_config.TextColumn, {}),
                     ("악용", st.column_config.TextColumn, {}), ("KEV", st.column_config.TextColumn, {}),
                     ("KEV 기한", st.column_config.TextColumn, {}),
                     ("KEV 원문", st.column_config.LinkColumn, {"display_text": t("KEV 확인")}),
                     ("발견일(KST)", st.column_config.TextColumn, {}), ("수정일(KST)", st.column_config.TextColumn, {}),
                     ("출처", st.column_config.LinkColumn, {"display_text": t("원문 확인")}))},
                 on_select="rerun", selection_mode="single-cell", key="advisories",
                 width='stretch')
    cells = picked.selection.cells  # [(행 번호, 컬럼명)] — 행 번호는 advs 순서
    if advs and not cells:
        st.info(t("위 목록에서 취약점을 선택하면 권고 내용이 표시됩니다."))
    elif advs:
        sel = advs[cells[0][0]]["id"]
        a = db.execute("SELECT * FROM advisory WHERE id=?", (sel,)).fetchone()
        st.markdown(f"**{a['title']}**  \n🔗 [{a['url']}]({a['url']})")
        st.caption("\n".join((
            f"- CWE: {a['cwe']}",
            f"- CVSS: `{a['cvss_vector']}`",
            f"- {t('수집')}: {kst(a['fetched_at'])}",
            f"- {t('출처 요청 URL')}:",
            f"    - {a['request_url']}",
            f"    - {a['detail_url']}",
            f"- sha256: `{a['sha256']}`")))
        k = kevs.get(a["cve_id"])
        if k:  # requiredAction은 CISA 원문 그대로
            urls = kev.links(k["notes"])
            box = [f"**⚠️ CISA KEV {t('등재')}**",
                   "\n".join((f"- {t('등재일')}: {k['date_added']}",
                              f"- {t('CISA 조치 기한(미 연방기관)')}: **{k['due_date']}**",
                              f"- {t('랜섬웨어 사용')}: {t('확인됨') if k['ransomware'] == 'Known' else t('미확인')}")),
                   f"**📋 {t('조치 요구 (CISA 원문)')}**", k["required_action"]]
            box.insert(2, f"🔗 [{t('CISA KEV 원문 보기')}]({kev.catalog_url(a['cve_id'])})")
            if urls:
                box += [f"**🔗 {t('참고 링크')}**", "\n".join(f"- <{u}>" for u in urls)]
            st.warning("\n\n".join(box))
        if st.button(t("번역 (보안 용어집 적용)")):  # 권고 요약·영향 조건·판정 근거를 화면 언어로 번역
            texts = [x for x in (a["summary"], a["conditions_text"]) if x] + [
                r["reason"] for r in db.execute("SELECT reason FROM verdict WHERE advisory_id=?", (sel,))]
            todo = []
            for x in texts:
                hit = draft.cached_translation(db, x, lang)
                if hit is None:
                    todo.append(x)
                else:
                    TR[(lang, x)] = hit
            if todo and spend():  # 새로 번역할 것이 있을 때만 API 호출·횟수 차감
                done = 0
                try:
                    for x in todo:
                        TR[(lang, x)] = draft.translate(x, lang)
                        draft.save_translation(db, x, lang, TR[(lang, x)])
                        done += 1
                except Exception as e:
                    if FREE and not done:
                        give_back(db, ACCOUNT)
                    st.error(f"{t('번역 실패')}: {type(e).__name__}: {t(str(e))}")
        if any((lang, a[k]) in TR for k in ("summary", "conditions_text") if a[k]):
            st.caption(f"🌐 {t('번역본')} — {t('번역 (보안 용어집 적용)')}")
        st.write(shown(a["summary"]))
        if a["conditions_text"]:
            with st.expander(t("영향 조건(원문)")):
                st.text(shown(a["conditions_text"]))
        if sel not in CONDS:
            st.info(t("이 권고에는 conditions.yaml 규칙이 없습니다. 구성 조건은 검증되지 않습니다."))
        rows = [dict(r) for r in db.execute("SELECT * FROM advisory_affected WHERE advisory_id=?", (sel,))]
        if st.button(t("판정 실행")):
            for c in db.execute("SELECT * FROM customer"):
                res, why = mapping.judge_customer(assets_of(c["id"]), rows, CONDS.get(sel, []),
                                                   " ".join(filter(None, (a["title"], a["summary"], a["conditions_text"]))))
                db.execute("INSERT OR REPLACE INTO verdict VALUES(?,?,?,?,?)", (sel, c["id"], res, why, draft.now()))
            db.commit()
        mail_lang = st.selectbox(t("메일 언어"), list(LANGS), index=list(LANGS).index(lang), format_func=LANGS.get)
        for v in db.execute("SELECT v.*, c.name FROM verdict v JOIN customer c ON c.id=v.customer_id WHERE advisory_id=?", (sel,)):
            st.markdown(f"**{v['name']}** {EMOJI[v['result']]} {t(v['result'])}")
            # 자산(" | ")은 항목으로, 자산 안의 근거("; ")는 줄바꿈으로
            st.caption("\n".join("- " + x.replace("; ", "  \n  ↳ ") for x in shown(v["reason"]).split(" | ")))
            if v["result"] != "not_affected" and st.button(t("초안 생성"), key=f"d{v['customer_id']}") and spend():
                cust = dict(db.execute("SELECT * FROM customer WHERE id=?", (v["customer_id"],)).fetchone())
                assets = [{k: x[k] for k in ("product", "version", "attrs")} for x in assets_of(cust["id"])]
                inp = draft.build_input(dict(a), rows, cust, assets, v["result"], v["reason"])
                try:
                    body = draft.generate(inp, lang=mail_lang)
                except Exception as e:
                    if FREE:
                        give_back(db, ACCOUNT)
                    st.error(f"{t('초안 생성 실패')}: {type(e).__name__}: {t(str(e))}")
                    st.stop()
                notes = []
                if draft.unresolved(body):  # '확인 필요'가 남으면 벤더 자료를 추가 조사
                    try:
                        body, sources = draft.research(body, inp, a["url"], lang=mail_lang)
                        notes = [f"추가 조사 출처(내용 확인 필요): {u}" for u in sources]
                    except Exception as e:
                        notes = [f"추가 조사 실패: {type(e).__name__}"]
                body = draft.finalize(body, a["url"], mail_lang)
                db.execute("INSERT OR REPLACE INTO draft VALUES(?,?,?,?,?,?)",
                           (sel, cust["id"], body, "초안", json.dumps(draft.check(body, inp, a["url"], mail_lang) + notes, ensure_ascii=False), draft.now()))
                db.commit()
                st.success(t("초안을 만들었습니다. '초안 검토' 메뉴에서 확인하세요."))

# ───────── 자주 묻는 질문
elif page == "자주 묻는 질문":
    st.header(t("자주 묻는 질문"))
    for q, ans in i18n.FAQ:
        with st.expander(f"Q. {t(q)}"):
            st.write(f"A. {t(ans)}")

# ───────── 초안 검토
else:
    st.header(t("초안 검토"))
    ds = db.execute("SELECT d.*, c.name, c.contact_email, a.title FROM draft d JOIN customer c ON c.id=d.customer_id "
                    "JOIN advisory a ON a.id=d.advisory_id ORDER BY d.updated_at DESC").fetchall()
    if not ds:
        st.info(t("초안이 없습니다."))
    else:
        i = st.selectbox(t("초안"), range(len(ds)), format_func=lambda i: f"[{t(ds[i]['status'])}] {ds[i]['advisory_id']} → {ds[i]['name']}")
        d = ds[i]
        for w in json.loads(d["warnings"] or "[]"):
            st.warning(i18n.warning(w, lang))
        body = st.text_area(t("본문 (수정 가능)"), d["body"], height=420, key=f"b{i}{d['updated_at']}")
        missing = draft.missing_sections(body)
        if missing:
            st.error(f"{t('빠지거나 빈 섹션이 있어 승인·내보내기를 할 수 없습니다. 본문을 채우거나 초안을 다시 생성하세요.')} ({', '.join(missing)})")
        k = (d["advisory_id"], d["customer_id"])
        c1, c2, c3 = st.columns(3)
        for col, status in zip((c1, c2, c3), ("저장(초안)", "승인", "반려")):
            if col.button(t(status)):
                if status == "승인" and draft.unresolved(body):
                    st.error(t("'확인 필요' 항목이 남아 있어 승인할 수 없습니다. 본문을 채우거나 지워 주세요."))
                    continue
                if status == "승인" and missing:
                    continue
                db.execute("UPDATE draft SET body=?, status=?, updated_at=? WHERE advisory_id=? AND customer_id=?",
                           (body, "초안" if status.startswith("저장") else status, draft.now(), *k))
                db.commit()
                st.rerun()
        if d["status"] == "승인" and not draft.unresolved(body) and not missing:  # 승인 뒤 고친 본문도 검사
            st.subheader(t("내보내기 (실제 발송은 하지 않음)"))
            st.code(body, language=None)  # 우측 상단 복사 버튼
            st.download_button(t(".eml 저장"), draft.to_eml(f"{draft.SUBJECT[draft.lang_of(body)]} {d['advisory_id']} {d['title']}", d["contact_email"], body),
                               file_name=f"{d['advisory_id']}_{d['name']}.eml", mime="message/rfc822")
