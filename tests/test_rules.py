"""판정 규칙 확대 테스트 — 2026-12-11 포털 /json 25건 발췌(tests/fixtures/portal_25.json) 기준. 네트워크 불필요."""
import json
import re
import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).parent.parent))
import advisories, mapping  # noqa: E402

FX = json.loads((Path(__file__).parent / "fixtures" / "portal_25.json").read_text())["advisories"]
CONDS = yaml.safe_load((Path(__file__).parent.parent / "conditions.yaml").read_text())
AFF, NOT, UNK = mapping.AFF, mapping.NOT, mapping.UNK
TITLE = {a["list"]["ID"]: a["list"]["title"] for a in FX}


def rows_of(adv_id):
    a = next(x for x in FX if x["list"]["ID"] == adv_id)
    return advisories.normalize(a["list"], a["detail"], "p", "l", "d", "2026-12-11T00:00:00+00:00")[1]


def judge(adv_id, product, version, attrs=None, conds="file"):
    c = CONDS.get(adv_id, []) if conds == "file" else conds
    return mapping.judge_asset({"product": product, "version": version, "attrs": attrs or {}}, rows_of(adv_id), c, TITLE[adv_id])


# --- 25건 전체에 대한 구조 검증 ---
def test_fixture_has_25_and_all_products_have_rows():
    assert len(FX) == 25
    for a in FX:
        rows = rows_of(a["list"]["ID"])
        names = {r["product"] for r in rows}
        assert names == set(a["list"]["product"]), a["list"]["ID"]  # 어떤 권고 제품도 행 없이 빠지지 않고, 목록에 없는 제품명도 생기지 않음


def test_all_affected_values_are_understood():
    """모든 affected 값이 None/All/빈 값 또는 해석 가능한 '<,<=,>,>= 버전[ on 플랫폼]' 절이어야 한다(해석 못 하면 판정이 전부 UNK가 됨)."""
    for a in FX:
        for r in rows_of(a["list"]["ID"]):
            raw = r["affected_raw"].strip().rstrip("*").strip()
            if raw in ("", "None", "All"):
                continue
            for part in r["affected_raw"].split(","):
                m = mapping._CLAUSE.match(part.strip())
                assert m and mapping.parse_version(m.group(2)), (a["list"]["ID"], part)


def test_every_branch_is_two_part_or_empty():
    for a in FX:
        for r in rows_of(a["list"]["ID"]):
            assert re.fullmatch(r"(\d+\.\d+)?", r["branch"]), (a["list"]["ID"], r)


def test_conditions_yaml_shape_and_evidence():
    """conditions.yaml의 규칙은 알려진 키만 쓰고, 근거 문장이 해당 권고 응답에 실제로 있어야 한다."""
    leaf = {"attr", "contains", "equals", "enabled"}
    ids = {a["list"]["ID"] for a in FX}
    for adv, rules in CONDS.items():
        assert adv in ids, adv
        for r in rules:
            if "panorama" in r:
                assert isinstance(r["panorama"], bool)
            elif "any" in r:
                assert all(set(x) <= leaf and "attr" in x for x in r["any"])
            else:
                assert set(r) <= leaf and "attr" in r and len(set(r) & {"contains", "equals", "enabled"}) == 1, r
    evidence = {  # 권고 → (필드, 근거 문구)
        "CVE-2026-0342": ("conf", "SAML Authentication Profile"), "CVE-2026-0343": ("desc", "and on Panorama"),
        "CVE-2026-123633": ("conf", "PAN-OS and Panorama"), "CVE-2026-0331": ("desc", "Panorama is not affected"),
        "CVE-2026-0329": ("conf", "DNS Proxy object is configured and enabled"), "CVE-2026-0328": ("conf", "third-party VPN clients"),
        "CVE-2026-0327": ("conf", "RADIUS"), "CVE-2026-0326": ("conf", "OSPFv3"), "CVE-2026-0325": ("conf", "GlobalProtect gateway enabled"),
        "CVE-2026-0339": ("conf", "FIDO"), "CVE-2026-0334": ("conf", "PKI"), "CVE-2026-0332": ("conf", "SAML"),
        "CVE-2026-0338": ("conf", "deployment automation"), "CVE-2026-0337": ("conf", "deployment automation"),
        "CVE-2026-0336": ("conf", "deployment automation")}
    assert set(evidence) == set(CONDS)  # 근거를 적지 않은 규칙은 허용하지 않는다
    for adv, (field, phrase) in evidence.items():
        c = next(x for x in FX if x["list"]["ID"] == adv)["detail"]["containers"]["cna"]
        text = c["descriptions"][0]["value"] if field == "desc" else c["configurations"][0]["value"]
        assert phrase in text, (adv, phrase)
    for adv in [a for a, r in CONDS.items() if {"panorama": False} in r]:
        d = next(x for x in FX if x["list"]["ID"] == adv)["detail"]["containers"]["cna"]["descriptions"][0]["value"]
        assert re.search(r"Panorama[^.]*not affected", d), adv


# --- 라벨 분리 ---
@pytest.mark.parametrize("label,products,exp", [
    ("PAN-OS 12.1", ["PAN-OS"], ("PAN-OS", "12.1")),
    ("Cloud NGFW", ["Cloud NGFW"], ("Cloud NGFW", "")),
    ("Idira PAM Self-Hosted - Digital Vault 15.2", ["Idira PAM Self-Hosted"], ("Idira PAM Self-Hosted", "15.2")),
    ("Idira Secrets Manager - Central Credential Provider, Credential Provider 14.2", ["Idira Secrets Manager"], ("Idira Secrets Manager", "14.2")),
    ("Idira - Remote Access Connector CLI 0", ["Idira - Remote Access Connector", "Idira - Remote Access Connector CLI"], ("Idira - Remote Access Connector CLI", "")),
    ("Checkov by Prisma Cloud 0", ["Checkov by Prisma Cloud"], ("Checkov by Prisma Cloud", "")),
    ("MetaDefender Endpoint Security SDK 4.3.0", ["MetaDefender Endpoint Security SDK"], ("MetaDefender Endpoint Security SDK", "4.3")),
    ("Prisma Browser", ["Prisma Browser"], ("Prisma Browser", "")),
    ("PAN-OS 12.1", [], ("PAN-OS", "12.1")),  # product[] 없이도 기존 동작
])
def test_split_branch(label, products, exp):
    assert advisories.split_branch(label, products) == exp


# --- 유형 1: version[]이 없는 권고(PAN-SA류) ---
def test_advisory_without_versions_is_under_investigation():
    for p, v in [("PAN-OS", "11.2.9"), ("PAN-OS", "99.0.0")]:
        st, why = judge("PAN-SA-2026-0015", p, v)
        assert st == UNK and "영향 버전 정보가 없음" in why
    assert judge("PAN-SA-2026-0015", "Prisma Access", "1.0", {"dataplane_panos": "11.2.9"})[0] == NOT  # 다른 제품은 제외


# --- 유형 2: 구성요소 접미사(Idira) ---
@pytest.mark.parametrize("ver,exp", [("14.6.5", AFF), ("14.6.10", NOT), ("15.0.1", AFF), ("15.2.4", AFF), ("15.2.5", NOT), ("13.0.0", UNK)])
def test_idira_component_labels_match_product(ver, exp):
    assert judge("CVE-2026-0340", "Idira PAM Self-Hosted", ver)[0] == exp


def test_idira_all_with_fixed_none():
    st, why = judge("CVE-2026-0340", "Idira PAM Self-Hosted", "15.0.2")
    assert st == AFF and "전 버전 영향(All)" in why and "fixed 필드가 None" in why


# --- 유형 3: 브랜치 '0'(= 브랜치 없음) / 단일 상한 ---
@pytest.mark.parametrize("ver,exp", [("150.0.0", AFF), ("157.19.5.50", AFF), ("157.19.5.51", NOT), ("158.0.0", NOT)])
def test_prisma_browser_single_upper_bound(ver, exp):
    assert judge("PAN-SA-2026-0016", "Prisma Browser", ver)[0] == exp  # 150.x는 이전 구현에서 not_affected(오판)였다


@pytest.mark.parametrize("ver,exp", [("3.0.0", AFF), ("3.4.1", AFF), ("3.4.2", NOT), ("4.0.0", NOT)])
def test_checkov_branch_zero(ver, exp):
    assert judge("CVE-2026-0323", "Checkov by Prisma Cloud", ver)[0] == exp


@pytest.mark.parametrize("ver,exp", [("15.0.3.20", AFF), ("15.0.3.21", NOT), ("15.2.2.16", AFF), ("15.2.2.17", NOT),
                                     ("15.1.0", UNK), ("14.0.0", UNK), ("16.0.0", NOT)])
def test_unbranched_multi_threshold(ver, exp):
    assert judge("CVE-2026-114938", "Idira - Secure Access with an HTML5 Gateway (On-Prem)", ver)[0] == exp


def test_idira_pta_all_star_and_branches():
    assert judge("CVE-2026-114938", "Idira - Privilege Threat Analytics", "15.0.9")[0] == AFF  # All*
    assert judge("CVE-2026-114938", "Idira - Privilege Threat Analytics", "15.2.3")[0] == NOT
    assert judge("CVE-2026-114938", "Idira - Privilege Threat Analytics", "13.0.0")[0] == UNK  # 13.0 브랜치 미나열


# --- 유형 4: platform 한정(on Windows / on Panorama) ---
@pytest.mark.parametrize("attrs,exp", [({}, UNK), ({"platform": "Windows"}, AFF), ({"platform": "Linux"}, NOT)])
def test_on_windows(attrs, exp):
    assert judge("CVE-2026-0333", "Idira Secrets Manager", "14.2.7", attrs)[0] == exp


def test_metadefender_branch_from_three_part_label():
    w = {"platform": "Windows"}
    assert judge("CVE-2026-0324", "MetaDefender Endpoint Security SDK", "4.3.100", w)[0] == AFF
    assert judge("CVE-2026-0324", "MetaDefender Endpoint Security SDK", "4.3.4822", w)[0] == NOT
    assert judge("CVE-2026-0324", "MetaDefender Endpoint Security SDK", "4.2.0", w)[0] == UNK
    assert judge("CVE-2026-0324", "MetaDefender Endpoint Security SDK", "4.3.100", {})[0] == UNK


def test_panorama_qualified_advisory():
    """CVE-2026-0330: 모든 PAN-OS 임계값이 'on Panorama' (descriptions: standalone PAN-OS firewalls are not affected)."""
    assert judge("CVE-2026-0330", "Panorama", "11.2.9")[0] == AFF
    assert judge("CVE-2026-0330", "Panorama", "11.2.10-h18")[0] == NOT
    assert judge("CVE-2026-0330", "PAN-OS", "11.2.9", {"platform": "Panorama"})[0] == AFF
    assert judge("CVE-2026-0330", "PAN-OS", "11.2.9", {"platform": "firewall"})[0] == NOT
    assert judge("CVE-2026-0330", "PAN-OS", "11.2.9")[0] == UNK


# --- 유형 5: Panorama가 product[]에 없는 권고 ---
def test_panorama_asset_follows_advisory_statement():
    assert judge("CVE-2026-0331", "Panorama", "11.2.9")[0] == NOT          # panorama: false (본문 "Panorama is not affected")
    assert judge("CVE-2026-0343", "Panorama", "11.2.9")[0] == AFF          # panorama: true (본문 "on Panorama")
    assert judge("CVE-2026-0343", "Panorama", "11.2.10-h20")[0] == NOT
    assert judge("CVE-2026-0325", "Panorama", "11.2.9")[0] == UNK          # 본문에 Panorama 언급 없음 → 추측하지 않음
    assert judge("CVE-2026-0325", "PAN-OS", "11.2.9", {"platform": "panorama", "globalprotect_gateway": "yes"})[0] == UNK
    assert judge("CVE-2026-0331", "PAN-OS", "11.2.9", {"platform": "panorama"})[0] == NOT


# --- 유형 6: 제목에만 있는 제품 ---
def test_product_only_in_title_is_not_ruled_out():
    st, why = judge("CVE-2026-0324", "GlobalProtect App", "6.3.2", {"platform": "Windows"})
    assert st == UNK and "제목에 언급" in why
    assert judge("CVE-2026-0324", "Cortex XDR", "1.0")[0] == NOT
    rows = rows_of("CVE-2026-0324")
    assert mapping.judge_asset({"product": "GlobalProtect App", "version": "6.3.2", "attrs": {}}, rows, [])[0] == NOT  # title 미전달 시 기존 동작


# --- 유형 7: ETA / 별표 ---
def test_eta_noted_only_for_unreleased_fix():
    st, why = judge("CVE-2026-0343", "PAN-OS", "12.1.3", {"platform": "firewall"})
    assert st == AFF and "12.1.4-h16 미출시(ETA: 12/16)" in why
    st, why = judge("CVE-2026-0343", "PAN-OS", "12.1.10-h6", {"platform": "firewall"})
    assert st == AFF and "ETA" not in why  # 12.1.10-h7은 이미 출시
    assert judge("CVE-2026-0343", "PAN-OS", "12.1.4-h15", {"platform": "firewall"})[0] == AFF
    assert judge("CVE-2026-0343", "PAN-OS", "12.1.4-h16", {"platform": "firewall"})[0] == NOT  # 12.1.4 트레인의 수정 버전(ETA) 자체


def test_star_footnote_is_reported_not_used_for_decision():
    st, why = judge("CVE-2026-0327", "Prisma Access", "3.1", {"dataplane_panos": "11.2.9"}, conds=[])
    assert st == AFF and "별표(*)" in why  # 'Prisma Access 11.2' = All*
    assert judge("CVE-2026-0327", "Prisma Access", "3.1", {"dataplane_panos": "11.2.9"})[0] == UNK  # 같은 권고의 RADIUS 규칙(gp_gateway_auth)이 필요
    assert judge("CVE-2026-0327", "Prisma Access", "3.1", {"dataplane_panos": "10.2.1"})[0] == UNK  # 10.2 미나열
    assert judge("CVE-2026-0331", "Prisma Access", "3.1", {"dataplane_panos": "11.2.7-h23"})[0] == AFF
    assert judge("CVE-2026-0331", "Prisma Access", "3.1", {"dataplane_panos": "11.2.7-h24"})[0] == NOT


def test_cloud_ngfw_all_vs_none():
    assert judge("CVE-2026-0331", "Cloud NGFW", "1.0")[0] == AFF   # All*
    assert judge("CVE-2026-0329", "Cloud NGFW", "1.0")[0] == NOT   # None


# --- 유형 8: 하한이 있는 다중 상한 (CVE-2026-123633) ---
@pytest.mark.parametrize("ver,exp", [("12.1.4", NOT), ("12.1.5", AFF), ("12.1.7-h14", AFF), ("12.1.7-h15", NOT), ("12.1.8", AFF),
                                     ("12.1.10-h5", AFF), ("12.1.10-h6", NOT), ("11.1.2", NOT), ("10.2.9", NOT), ("12.2.4-h2", AFF), ("12.2.4-h3", NOT)])
def test_nginx_advisory_lower_bound_with_multiple_upper(ver, exp):
    assert judge("CVE-2026-123633", "PAN-OS", ver, {"http2": "yes", "platform": "firewall"})[0] == exp


# --- 구성 조건 규칙 ---
def test_enabled_any_and_unknown_values():
    f = "CVE-2026-0329"
    base = {"platform": "firewall"}
    assert judge(f, "PAN-OS", "11.2.9", {**base, "dns_proxy": "yes"})[0] == AFF
    assert judge(f, "PAN-OS", "11.2.9", {**base, "dns_proxy": "no", "ike_cert_revocation_check": "no"})[0] == NOT
    assert judge(f, "PAN-OS", "11.2.9", {**base, "dns_proxy": "no"})[0] == UNK             # 다른 leaf 속성 없음
    assert judge(f, "PAN-OS", "11.2.9", {**base, "dns_proxy": "no", "ike_cert_revocation_check": "yes"})[0] == AFF
    st, why = judge(f, "PAN-OS", "11.2.9", {**base, "dns_proxy": "maybe", "ike_cert_revocation_check": "no"})
    assert st == UNK and "해석 불가" in why                                                # 'yes/no'가 아닌 값은 NOT으로 단정하지 않음
    assert judge(f, "PAN-OS", "11.2.9", {})[0] == UNK
    assert judge(f, "PAN-OS", "11.2.10-h18", {"dns_proxy": "yes"})[0] == NOT              # 버전이 먼저 걸러냄


def test_three_way_any_and_enabled_false_values():
    attrs = {"sctp": "No", "dns_proxy": "disabled", "ospfv3_ipv6": "0"}
    assert judge("CVE-2026-0326", "PAN-OS", "11.2.9", attrs)[0] == NOT
    assert judge("CVE-2026-0326", "PAN-OS", "11.2.9", {**attrs, "ospfv3_ipv6": "ON"})[0] == AFF


def test_idira_auth_method_rules():
    adv = "CVE-2026-0339"
    assert judge(adv, "Idira PAM Self-Hosted", "14.6.5", {"auth_method": "SAML, FIDO"})[0] == AFF
    assert judge(adv, "Idira PAM Self-Hosted", "14.6.5", {"auth_method": "SAML"})[0] == NOT
    assert judge(adv, "Idira PAM Self-Hosted", "14.6.5")[0] == UNK
    assert judge("CVE-2026-0334", "Idira PAM Self-Hosted", "15.2.5", {"auth_method": "pki"})[0] == AFF


def test_deployment_automation_and_other_enabled_rules():
    assert judge("CVE-2026-0338", "Idira PAM Self-Hosted", "14.6.6", {"deployment_automation": "yes"})[0] == AFF
    assert judge("CVE-2026-0338", "Idira PAM Self-Hosted", "14.6.6", {"deployment_automation": "no"})[0] == NOT
    assert judge("CVE-2026-0325", "PAN-OS", "11.2.9", {"globalprotect_gateway": "no"})[0] == NOT
    assert judge("CVE-2026-0328", "PAN-OS", "11.2.9", {"third_party_vpn": "true"})[0] == AFF
    assert judge("CVE-2026-0327", "PAN-OS", "11.2.9", {"gp_gateway_auth": "LDAP"})[0] == NOT
    assert judge("CVE-2026-0327", "PAN-OS", "11.2.9", {"gp_gateway_auth": "RADIUS"})[0] == AFF
    assert judge("CVE-2026-123633", "PAN-OS", "11.2.9", {"http2": "off"})[0] == NOT


def test_existing_saml_rule_unchanged_and_panorama_included():
    assert judge("CVE-2026-0342", "PAN-OS", "11.2.9", {"auth_method": "SAML"})[0] == AFF
    assert judge("CVE-2026-0342", "PAN-OS", "11.2.9", {"auth_method": "LDAP"})[0] == NOT
    assert judge("CVE-2026-0342", "Panorama", "11.2.9", {"auth_method": "SAML"})[0] == AFF
    assert judge("CVE-2026-0342", "Panorama", "11.2.9")[0] == UNK


def test_customer_level_uses_worst_verdict_with_title():
    assets = [{"product": "GlobalProtect App", "version": "6.3.2", "attrs": {}}, {"product": "Cortex XDR", "version": "1", "attrs": {}}]
    st, why = mapping.judge_customer(assets, rows_of("CVE-2026-0324"), [], TITLE["CVE-2026-0324"])
    assert st == UNK and "제목에 언급" in why and "목록에 없음" in why
