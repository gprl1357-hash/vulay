"""샘플 고객 3곳 (CVE-2026-0342 기준, 수집된 실제 권고의 임계값에서 도출).
Prisma Access 10.2/11.2/12.1 행 임계값: < 11.2.7-h26* → 11.2.7-h20은 수정 전.
PAN-OS 11.2 행 임계값: < 11.2.10-h20 → 11.2.10-h25는 수정 후."""
SAMPLES = [
    ("샘플A (영향 있음 예상)", "김가람", "garam@example.com",
     [("Prisma Access", "3.1", {"dataplane_panos": "11.2.7-h20", "auth_method": "SAML", "idp": "Entra ID"}, 0)]),
    ("샘플B (영향 없음 예상)", "이나래", "narae@example.com",
     [("PAN-OS", "11.2.10-h25", {"auth_method": "SAML", "platform": "firewall"}, 1)]),  # 카탈로그에 없는 버전 → 직접 입력
    ("샘플C (판정 불가 예상)", "박다온", "daon@example.com",
     [("Prisma Access", "3.0", {"auth_method": "SAML"}, 0)]),  # dataplane_panos 없음
]


def seed(db):
    for name, cn, ce, assets in SAMPLES:
        if db.execute("SELECT 1 FROM customer WHERE name=?", (name,)).fetchone():
            continue
        cid = db.execute("INSERT INTO customer(name,contact_name,contact_email) VALUES(?,?,?)", (name, cn, ce)).lastrowid
        for prod, ver, attrs, custom in assets:
            aid = db.execute("INSERT INTO asset(customer_id,vendor,product,version,custom) VALUES(?,?,?,?,?)",
                             (cid, "Palo Alto Networks", prod, ver, custom)).lastrowid
            db.executemany("INSERT INTO asset_attr VALUES(?,?,?)", [(aid, k, v) for k, v in attrs.items()])
    db.commit()
