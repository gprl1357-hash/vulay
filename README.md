# Vulay (prototype)
Palo Alto Networks 보안권고 수집 → 고객 자산 매핑(코드 판정) → 메일 초안(Claude) → 검토·승인(.eml). 실제 발송 없음.

## 실행
```bash
pip install -r requirements.txt && cp .env.example .env   # .env에 ANTHROPIC_API_KEY, CLAUDE_MODEL 입력
streamlit run app.py
python -m pytest -q tests                                    # 네트워크·API 없이 실행
```
화면 순서: 카탈로그 → "카탈로그 동기화" / 취약점·판정 → "권고 수집" → 목록에서 취약점 셀 클릭 → "판정 실행" → "초안 생성" / 초안 검토 → 승인 → .eml.

## 파일
`advisory_portals.yaml` 등록 포털(파일로만 편집) · `conditions.yaml` 권고별 구성 조건 규칙 · `portal.py` 도메인 검증 fetch ·
`advisories.py` 수집/정규화 · `catalog.py` 카탈로그 동기화 · `mapping.py` 판정 · `draft.py` 초안 · `seed.py` 샘플 고객 · `i18n.py` 한/영 화면 문구·보안 용어집 · `app.py` 화면.
한/영: 사이드바 언어 전환(화면 문구는 사전, 권고 본문·판정 근거는 "번역" 버튼으로 Claude 번역), 메일 초안은 "메일 언어"로 한/영 선택. 번역·영문 초안에는 `i18n.GLOSSARY` 보안 용어집이 프롬프트에 들어간다.

## 확인한 포털 응답 구조 (2026-12-11 실제 호출, https://security.paloaltonetworks.com)
- `GET /json` → 최근 권고 25건의 배열. 키: `ID,title,baseScore,baseSeverity,threatScore,threatSeverity,AV,AC,PR,UI,C,I,A,product[],version[],affected[],fixed[],affected_list[],work_around[],solution[],problem[],date,updated`.
  `version[]·affected[]·fixed[]`는 인덱스 대응 병렬 배열. 값 예: `None`, `All*`, `< 12.1.10-h7*`, `>= 6.0.0, < 6.3.4`, `< 6.3.3 on Windows`, `>= 11.2.4-h26 (ETA: 12/16)`. `*`는 별표 각주(저장만 하고 판정에는 미사용). `version`이 없는 권고(예: PAN-SA-…)도 있다.
- `GET /json/{ID}` → CVE JSON 5.0 (`containers.cna`): CWE(`problemTypes`), CVSS 4.0 벡터·`exploitMaturity`(`metrics`), 영향 조건 원문(`configurations`), `workarounds`, `exploits`.
- `GET /api/v1/products` → `{"success":true,"data":[…94개]}`(공백 중복 있음), `GET /api/v1/products/{제품명}` → `{"success":true,"data":[버전…]}`. Cloud NGFW·Panorama·Strata Cloud Manager는 빈 배열.
- 출처: 포털 응답 자체(공식 문서 페이지는 확인하지 않음 — 위 구조는 실제 응답에서 추출).

## 판정 규칙 (mapping.py)
제품 일치 → 버전 → 구성 조건. 버전은 같은 `X.Y` 브랜치에서 패치 번호가 같거나 큰 가장 가까운 `<` 임계값 하나와만 비교.
해석 불가 버전, 브랜치 미나열, 필요한 속성 없음 → `under_investigation`. Prisma Access는 `dataplane_panos` 속성의 PAN-OS 버전으로 비교.
자산 등록·수정 팝업은 구성 속성을 쉬운 질문(`questions.py`)으로 받고, 모르는 값은 비워 둔다. `conditions.yaml`에 새 `attr`을 쓰면 질문도 추가한다. `on Windows/Panorama` 한정 임계값은 `platform` 속성으로 비교(`Windows Server 2022`, `Panorama virtual`, `M-Series` 등은 같은 계열로 인식, 계열을 알 수 없는 값은 `under_investigation`). 권고에 규칙이 없으면 결과에 "구성 조건 미검증" 표시.

## 알려진 한계
- 권고의 `product[]`에 없는 제품은 not_affected이나, 제목·요약·영향 조건 본문에 제품명이 나오면 under_investigation (예: 본문에서만 언급되는 Panorama).
- 구성 조건은 `conditions.yaml`에 사람이 쓴 규칙만 검사(현재 CVE-2026-0342 1건).
- 필수 입력 항목은 빨간 `*`로 표시한다.
- Microsoft 로그인: `.streamlit/secrets.toml.example`을 `secrets.toml`로 복사해 채우고 `pip install authlib`. 설정이 없으면 로그인 없이 동작한다. 로그인은 접근 제한일 뿐이며 데이터는 계정별로 분리되지 않는다.
- 무료 플랜: 로그인이 켜져 있으면 계정당 AI 기능(초안 생성·번역 버튼) 3회. `VULAY_PAID_ACCOUNTS=a@x.com,b@y.com` 계정은 제한 없음.
- 토큰 절감: 번역은 DB에 보관해 다시 호출하지 않고, 영어 원문을 영어로 볼 때는 호출하지 않는다.
- CISA KEV는 표시 전용: `권고 수집 (수동)` 때 `www.cisa.gov` 피드를 함께 갱신해 목록 `KEV`·`KEV 기한`(YY-MM-DD)·`KEV 원문`(CISA 카탈로그 링크) 열과 상세에 보여준다(`kev.py`). 판정·초안에는 쓰지 않는다. CVE ID가 없는 묶음 권고(PAN-SA)는 매칭되지 않는다.
- 초안에 "확인 필요" 표시가 남으면 `paloaltonetworks.com` 도메인 웹 검색(Claude web_search)으로 벤더 사실을 보충한다. 고객사만 아는 사항은 고객에게 묻는 문장으로 쓴다. 표시가 남아 있으면 승인·내보내기를 막는다. 조사 내용은 검토자가 출처로 확인해야 한다.
- 길이 제한으로 잘린 Claude 응답(초안·추가 조사·번역)은 저장하지 않는다. 섹션이 빠지거나 빈 초안은 승인·내보내기를 막는다.
- 초안 검사는 입력에 없는 `숫자.숫자` 문자열·CVE ID·URL과 입력과 다른 심각도(CRITICAL/HIGH/MEDIUM/LOW)를 경고로 표시하며 자동 수정하지 않는다.
