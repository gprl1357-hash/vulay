# Vulay (prototype)
Palo Alto Networks 보안권고 수집 → 고객 자산 매핑(코드 판정) → 메일 초안(Claude) → 검토·승인(.eml). 실제 발송 없음.

## 실행
```bash
pip install -r requirements.txt && cp .env.example .env   # .env에 ANTHROPIC_API_KEY, CLAUDE_MODEL 입력
streamlit run app.py
python -m pytest -q tests                                    # 네트워크·API 없이 실행
```
화면 순서: 카탈로그 → "카탈로그 동기화" / 취약점·판정 → "권고 수집" → 권고 선택 → "판정 실행" → "초안 생성" / 초안 검토 → 승인 → .eml.

## 파일
`advisory_portals.yaml` 등록 포털(파일로만 편집) · `conditions.yaml` 권고별 구성 조건 규칙 · `portal.py` 도메인 검증 fetch ·
`advisories.py` 수집/정규화 · `catalog.py` 카탈로그 동기화 · `mapping.py` 판정 · `draft.py` 초안 · `seed.py` 샘플 고객 · `app.py` 화면.

## 확인한 포털 응답 구조 (2026-12-11 실제 호출, https://security.paloaltonetworks.com)
- `GET /json` → 최근 권고 25건의 배열. 키: `ID,title,baseScore,baseSeverity,threatScore,threatSeverity,AV,AC,PR,UI,C,I,A,product[],version[],affected[],fixed[],affected_list[],work_around[],solution[],problem[],date,updated`.
  `version[]·affected[]·fixed[]`는 인덱스 대응 병렬 배열. 값 예: `None`, `All*`, `< 12.1.10-h7*`, `>= 6.0.0, < 6.3.4`, `< 6.3.3 on Windows`, `>= 11.2.4-h26 (ETA: 12/16)`. `*`는 별표 각주(저장만 하고 판정에는 미사용). `version`이 없는 권고(예: PAN-SA-…)도 있다.
- `GET /json/{ID}` → CVE JSON 5.0 (`containers.cna`): CWE(`problemTypes`), CVSS 4.0 벡터·`exploitMaturity`(`metrics`), 영향 조건 원문(`configurations`), `workarounds`, `exploits`.
- `GET /api/v1/products` → `{"success":true,"data":[…94개]}`(공백 중복 있음), `GET /api/v1/products/{제품명}` → `{"success":true,"data":[버전…]}`. Cloud NGFW·Panorama·Strata Cloud Manager는 빈 배열.
- 출처: 포털 응답 자체(공식 문서 페이지는 확인하지 않음 — 위 구조는 실제 응답에서 추출).

## 판정 규칙 (mapping.py)
제품 일치 → 버전 → 구성 조건. 결과 `affected / not_affected / under_investigation`. 근거 없는 것은 추측하지 않고 `under_investigation`.
**제품**: 권고 `version[]` 라벨은 `product[]`의 가장 긴 접두 일치로 분리(`Idira PAM Self-Hosted - Digital Vault 15.2` → 제품 `Idira PAM Self-Hosted`, 브랜치 `15.2`; 구성요소 표기는 버리므로 구성요소 단위 구분은 하지 않음).
`product[]`에 있는데 `version[]` 행이 없는 제품(예: PAN-SA-2026-0015)은 빈 행으로 저장 → `under_investigation`. 제품이 목록에 없어도 권고 **제목**에 그 이름이 있으면(예: 제목 "GlobalProtect App:" ↔ product `MetaDefender Endpoint Security SDK`, CVE-2026-0324) `under_investigation`, 제목에도 없으면 `not_affected`.
**브랜치**: 라벨 끝 버전이 전부 0(`… 0`)이면 브랜치 없음, 3개 이상이면 `X.Y`만 브랜치(`MetaDefender … 4.3.0` → `4.3`).
**버전**: 상한(`<`)이 하나면 단순 비교(브랜치 없는 제품 포함). 여러 개면 같은 `X.Y`에서 패치 번호가 같거나 큰 가장 가까운 임계값 하나와만 비교하고, 같은 `X.Y` 임계값이 없을 때 전 임계값 이상이면 `not_affected`, 아니면 `under_investigation`(브랜치 미나열). 하한(`>=`)은 모두 만족해야 한다.
`None`→not_affected, `All`→affected(`fixed`가 `None`이면 그 사실을 근거에 표기). 해석 불가 버전/형식, 브랜치 미나열, 필요한 속성 없음 → `under_investigation`.
**플랫폼**: `on Windows`/`on Panorama` 한정 임계값은 `platform` 속성으로 비교(없으면 under_investigation, 다르면 not_affected).
**Panorama**: Panorama 자산(제품 `Panorama`, 또는 PAN-OS + `platform=Panorama`)은 권고의 PAN-OS 행으로 비교. PAN-OS 행에 `on Panorama` 한정이 있으면 그것으로 판정, 없으면 `conditions.yaml`의 `panorama: true|false`(본문 명시)가 있을 때만 판정하고 없으면 under_investigation. (Panorama 버전 = 그 PAN-OS 버전이라는 가정을 쓴다.)
**ETA/별표**: `fixed`의 `(ETA: …)`는 판정에 영향이 없고, 해당 임계값의 수정 버전이 ETA면 근거에 "미출시(ETA …)"로 표기. `*`는 포털이 "Product Status 주석(Prisma Access 업그레이드 안내) 참조"라 한 각주로, 판정에는 쓰지 않고 근거에 표기만 한다. Prisma Access는 `dataplane_panos` 속성의 PAN-OS 버전으로 비교.
**구성 조건**(`conditions.yaml`, 권고 ID별 AND 목록; 규칙이 없으면 결과에 "구성 조건 미검증" 표시): `attr`+`contains|equals|enabled`, `any:[…]`(OR), `panorama: true|false`. `enabled`는 yes/no·true/false·on/off·enabled/disabled·1/0만 해석하고 그 밖의 값은 판단 불가. 불일치 → not_affected, 속성 없음/해석 불가 → under_investigation.
규칙 15건의 근거(권고의 `configurations`/`descriptions` 문장)는 `conditions.yaml` 주석과 `tests/test_rules.py::test_conditions_yaml_shape_and_evidence`에 있다.
사용 속성 키(고객 자산 속성, 값은 `yes`/`no` 권장): `platform`, `auth_method`, `dataplane_panos`, `http2`, `dns_proxy`, `ike_cert_revocation_check`, `sctp`, `ospfv3_ipv6`, `third_party_vpn`, `gp_gateway_auth`, `globalprotect_gateway`, `deployment_automation`.

## 알려진 한계
- 규칙 근거 확인 범위는 **2026-12-11 `/json` 최근 25건**뿐이다. 그 밖의 권고에는 구성 규칙이 없고(미검증 표시), 새 형식의 `affected` 문자열이 나오면 해석 못 해 under_investigation이 된다.
- 구성요소 단위(예: Idira PAM의 Digital Vault/PVWA/PSM)는 구분하지 않는다. 자산 제품명 = 권고 `product[]` 이름이어야 하고, 같은 권고 안 구성요소는 버전 비교만 한다.
- `product[]`에 없는 제품은 not_affected(제목에 이름이 있으면 under_investigation). 본문에서만 언급되는 제품은 규칙이 없으면 놓친다(Panorama만 위 규칙으로 처리).
- Panorama 규칙은 "Panorama 버전 = PAN-OS 버전" 가정에 의존한다(권고의 `on Panorama` 표기가 근거, 별도 문서로 확인하지는 않음). 본문에 Panorama 언급이 없는 권고는 under_investigation.
- CVE-2026-0327 규칙은 필요조건(RADIUS)만 검사한다. 원문의 "지원되는 인증 챌린지 발행"은 속성으로 검증하지 않아 충족돼도 잔여 확인이 필요하다.
- 규칙 속성 키(`http2`, `dns_proxy` 등)는 이 프로젝트가 정한 이름이며 포털 용어가 아니다. 고객 자산에 해당 속성이 없으면 under_investigation이 많아진다.
- 첫 수집 이후 포털이 권고를 수정하면 규칙·행이 어긋날 수 있다(수집 시 `sha256`로 변경만 알 수 있음). 기존 DB는 "권고 수집"을 다시 해야 새 행 구조(제품명 분리·빈 행)가 반영된다.
- 초안 검사는 입력에 없는 `숫자.숫자` 문자열을 경고로 표시하며 자동 수정하지 않는다.
