"""한/영 화면 문구 + 보안 용어집. 한국어 원문이 키이며, 영문 사전에 없으면 원문을 그대로 쓴다."""
from datetime import datetime, timedelta, timezone

# (영문, 한글) — 번역·영문 메일 작성 시 LLM에 주입해 보안 용어를 일관되게 쓰게 한다.
GLOSSARY = [
    ("Vulnerability", "취약점"), ("Security Advisory", "보안 권고"), ("Affected", "영향받음"),
    ("Not affected", "영향 없음"), ("Under investigation", "조사 중"), ("Patch", "패치"),
    ("Hotfix", "핫픽스"), ("Mitigation", "완화 조치"), ("Workaround", "우회 방법"),
    ("Remote Code Execution (RCE)", "원격 코드 실행"), ("Denial of Service (DoS)", "서비스 거부"),
    ("Authentication", "인증"), ("Authorization", "인가"), ("Authentication bypass", "인증 우회"),
    ("Privilege escalation", "권한 상승"), ("Improper validation", "부적절한 검증"),
    ("Signature validation", "서명 검증"), ("Injection", "인젝션"), ("Cross-Site Scripting (XSS)", "크로스 사이트 스크립팅"),
    ("Information disclosure", "정보 노출"), ("Exploit", "익스플로잇"), ("Exploited in the wild", "실제 공격에 악용됨"),
    ("Zero-day", "제로데이"), ("Severity", "심각도"), ("Threat Prevention", "위협 방지"),
    ("Threat signature", "위협 시그니처"), ("Firewall", "방화벽"), ("Data plane", "데이터 플레인"),
    ("Management interface", "관리 인터페이스"), ("Configuration", "구성"), ("Fixed version", "수정 버전"),
    ("Affected version", "영향받는 버전"), ("Maintenance mode", "유지보수 모드"),
]

MENU_DESC = {  # 메뉴 아래 설명 (한/영 모두 20자 이내)
    "취약점·판정": "권고 수집·고객별 영향 판정", "초안 검토": "메일 초안 검토·승인·내보내기",
    "고객사 등록": "고객사·자산·구성 속성 등록", "카탈로그": "제품·버전 목록 동기화",
    "자주 묻는 질문": "자주 묻는 질문과 답변",
}

FAQ = [  # (질문, 답변). 항목을 늘릴 때는 EN에 두 문장의 영문도 함께 넣는다 (테스트가 확인).
    ("CISA KEV와 Vendor Advisory(벤더 보안권고)는 무엇이 다른가요?",
     "CISA KEV는 실제 악용 증거가 확인된 취약점만 등재하는 목록입니다. Vendor Advisory는 악용 여부와 관계없이 벤더가 취약점을 확인하면 게시하며, 보통 수정 버전이나 임시 조치를 함께 안내합니다. "
     "AI로 공격 도구를 만드는 속도가 빨라진 요즘은 KEV 등재를 기다리면 늦을 수 있으므로, 공개된 취약점은 악용될 수 있다고 보고 대응해야 합니다. "
     "그래서 Vulay는 Vendor Advisory를 기준으로 안내하고, CISA KEV 등재 여부는 우선순위 참고용으로만 표시합니다."),
]

COL_HELP = {  # 취약점 목록 컬럼 설명 (마우스 오버). EN에 영문을 함께 넣는다 (테스트가 확인).
    'ID': '**권고 식별자**\n\n- CVE-… : 개별 취약점\n- PAN-SA-… : 벤더 묶음 권고',
    '제목': '**벤더 권고 제목** (원문)\n\n칸을 선택하면 아래에 상세 내용 표시',
    'CVSS': '**CVSS 기본 점수**\n\n- 범위: 0 ~ 10\n- 높을수록 위험',
    '등급': '**심각도 등급**\n\nCRITICAL → HIGH → MEDIUM → LOW → NONE',
    '악용': '**벤더가 밝힌 실제 악용 여부**\n\n- 확인됨: 공격 확인\n- 미확인: 확인된 공격 없음\n- \\- : 정보 없음',
    'KEV': '**CISA 악용 확인 목록(KEV) 상태**\n\n- 등재: 목록에 있음\n- 랜섬웨어: 랜섬웨어 악용 확인\n- \\- : 미등재 (안전하다는 뜻 아님)',
    'KEV 기한': '**CISA 조치 마감일** (YY-MM-DD)\n\n- 미국 연방기관 기준\n- 고객사의 의무 기한이 아님',
    'KEV 원문': '**CISA KEV 카탈로그 원문**\n\n- KEV 확인: 해당 CVE 페이지로 이동\n- 미등재 권고는 빈칸',
    '발견일(KST)': '**벤더의 권고 최초 게시 시각**\n\n- 기준: 한국시간\n- 실제 취약점 발견일과 다를 수 있음',
    '수정일(KST)': '**권고 마지막 수정 시각**\n\n- 기준: 한국시간\n- 목록 정렬 기준 (최신 순)',
    '출처': "**벤더 권고 원문**\n\n'원문 확인' 선택 시 해당 권고 페이지로 이동",
}

EN = {
    COL_HELP['ID']: '**Advisory ID**\n\n- CVE-… : single vulnerability\n- PAN-SA-… : vendor bulletin',
    COL_HELP['제목']: '**Vendor advisory title** (original)\n\nSelect a cell to see details below',
    COL_HELP['CVSS']: '**CVSS base score**\n\n- Range: 0 to 10\n- Higher is more severe',
    COL_HELP['등급']: '**Severity rating**\n\nCRITICAL → HIGH → MEDIUM → LOW → NONE',
    COL_HELP['악용']: '**Exploitation reported by the vendor**\n\n- Confirmed: attacks observed\n- Not confirmed: none observed\n- \\- : no information',
    COL_HELP['KEV']: '**CISA Known Exploited Vulnerabilities status**\n\n- Listed: in the catalog\n- ransomware: used in ransomware\n- \\- : not listed (does not mean safe)',
    COL_HELP['KEV 기한']: '**CISA due date** (YY-MM-DD)\n\n- Applies to US federal agencies\n- Not a deadline for customers',
    COL_HELP['KEV 원문']: '**CISA KEV catalog entry**\n\n- Open KEV: go to this CVE\n- Blank when not listed',
    COL_HELP['발견일(KST)']: '**When the vendor first published the advisory**\n\n- Time zone: KST\n- May differ from the actual discovery date',
    COL_HELP['수정일(KST)']: '**When the advisory was last updated**\n\n- Time zone: KST\n- List sort order (newest first)',
    COL_HELP['출처']: "**Original vendor advisory**\n\nSelect 'View source' to open the advisory page",
    "자주 묻는 질문": "FAQ", "자주 묻는 질문과 답변": "Common questions",
    FAQ[0][0]: "How does CISA KEV differ from a Vendor Advisory?",
    FAQ[0][1]: "CISA KEV is a catalog that lists only vulnerabilities with confirmed evidence of active exploitation. "
               "A Vendor Advisory is published once the vendor confirms a vulnerability, whether or not it has been exploited, and usually provides a fixed version or a temporary mitigation. "
               "Now that AI has sped up the creation of attack tools, waiting for a KEV listing may be too late, so a disclosed vulnerability should be handled on the assumption that it can be exploited. "
               "So Vulay bases its guidance on Vendor Advisories and shows CISA KEV listing only as a reference for prioritization.",
    "권고 수집·고객별 영향 판정": "Advisories & impact", "메일 초안 검토·승인·내보내기": "Review mail drafts",
    "고객사·자산·구성 속성 등록": "Customers & assets", "제품·버전 목록 동기화": "Product/version list",
    "메뉴": "Menu", "취약점·판정": "Vulnerabilities & Verdicts", "초안 검토": "Draft Review",
    "고객사 등록": "Customers", "카탈로그": "Catalog", "언어": "Language",
    "포털": "Portal", "허용 도메인": "Allowed domain",
    "제품 카탈로그": "Product Catalog", "마지막 동기화": "Last synced", "없음": "none",
    "카탈로그 동기화": "Sync catalog", "제품 {n}개 동기화, 버전까지 받은 제품: {vs}": "{n} products synced; products with versions: {vs}",
    "동기화 실패 — 기존 카탈로그 유지": "Sync failed — existing catalog kept",
    "제품": "Product", "버전 동기화 대상": "Version sync", "버전 수": "Versions", "상태": "Status", "목록에서 사라짐": "Removed from list",
    "고객사": "Customer", "고객사명": "Customer name",
    "담당자 이름": "Contact name", "담당자 이메일": "Contact email", "벤더": "Vendor",
    "카탈로그가 비어 있습니다. '카탈로그' 메뉴에서 먼저 동기화하세요.": "The catalog is empty. Sync it first in the 'Catalog' menu.",
    "버전": "Version", "직접 입력": "Custom", "버전 직접 입력": "Enter version manually",
    
    "저장": "Save", 
    "등록된 고객사": "Registered customers", " ✏️직접 입력": " ✏️custom", " ⚠️목록에서 사라짐": " ⚠️removed from list",
    "취약점 목록": "Vulnerability List", "최근 N건": "Latest N", "권고 수집 (수동)": "Collect advisories (manual)",
    "{cnt}건 수집": "{cnt} collected", "수집 중단": "Collection aborted", "마지막 수집": "Last collected", "오류": "error",
    "제목": "Title", "등급": "Severity", "악용": "Exploited", "확인됨": "Confirmed", "미확인": "Not confirmed",
    "발견일(KST)": "Published (KST)", "수정일(KST)": "Modified (KST)", "출처": "Source",
    "원문 확인": "View source", "위 목록에서 취약점을 선택하면 권고 내용이 표시됩니다.": "Select a vulnerability in the list above to see the advisory.", "출처 요청 URL": "Source request URL", "수집": "Collected", "영향 조건(원문)": "Affected conditions (original)",
    "이 권고에는 conditions.yaml 규칙이 없습니다. 구성 조건은 검증되지 않습니다.":
        "This advisory has no rule in conditions.yaml. Configuration conditions are not verified.",
    "판정 실행": "Run verdict", "초안 생성": "Generate draft", "메일 언어": "Mail language",
    "초안 생성 실패": "Draft generation failed", "초안을 만들었습니다. '초안 검토' 메뉴에서 확인하세요.": "Draft created. Review it in the 'Draft Review' menu.",
    "번역 (보안 용어집 적용)": "Translate (security glossary applied)", "번역 실패": "Translation failed",
    "번역본": "Translation", "원문": "Original",
    "'확인 필요' 항목이 남아 있어 승인할 수 없습니다. 본문을 채우거나 지워 주세요.":
        "Cannot approve: placeholders that need confirmation remain. Fill in or remove them.",
    "KEV 갱신": "KEV synced", "KEV 갱신 실패 — 기존 데이터 유지": "KEV sync failed — existing data kept",
    "KEV 기한은 미국 연방기관 기준입니다. 미등재(-)가 악용 없음을 뜻하지는 않습니다.":
        "KEV due dates apply to US federal agencies. Not listed (-) does not mean not exploited.",
    "등재": "Listed", "KEV 기한": "KEV due", "KEV 원문": "KEV source", "KEV 확인": "Open KEV", "CISA KEV 원문 보기": "View CISA KEV entry", "랜섬웨어": "ransomware", "등재일": "Added",
    "CISA 조치 기한(미 연방기관)": "CISA due date (US federal agencies)", "랜섬웨어 사용": "Ransomware use",
    "각 컬럼 제목에 마우스를 올리면 설명이 보입니다.": "Hover over a column title to see what it means.",
    "조치 요구 (CISA 원문)": "Required action (CISA original)", "참고 링크": "References",
    "필수 입력": "Required", "Microsoft로 로그인": "Sign in with Microsoft", "로그아웃": "Sign out",
    "계정 정보를 읽을 수 없어 사용할 수 없습니다.": "Could not read your account information.",
    "무료 플랜: AI 기능 {n}회 남음": "Free plan: {n} AI uses left",
    "무료 플랜의 AI 기능 3회를 모두 사용했습니다.": "You have used all 3 AI uses of the free plan.",
    "새 고객사 등록": "Add customer", "자산 등록": "Add asset", "등록된 자산 없음": "No assets yet",
    "고객사명은 필수입니다.": "Customer name is required.", "제품과 버전은 필수입니다.": "Product and version are required.",
    "이미 등록된 고객사명입니다.": "This customer name already exists.",
    "고객사를 등록했습니다. 이어서 자산을 등록하세요.": "Customer added. Now add its assets.",
    "자산을 등록했습니다.": "Asset added.",
    "담당자 수정": "Edit contact", "담당자 정보를 수정했습니다.": "Contact updated.",
    "자산 수정": "Edit asset", "자산을 수정했습니다. 판정을 다시 실행하세요.": "Asset updated. Run the verdict again.",
    "구성 정보": "Configuration", "모름 (비워 두기)": "Not sure (leave empty)",
    "아는 것만 고르세요. 확실하지 않으면 비워 두세요. 추측해서 고르면 판정이 틀릴 수 있습니다.":
        "Pick only what you know. Leave it empty if unsure: a guess can produce a wrong verdict.",
    "장비 종류가 무엇인가요?": "What kind of device is it?", "방화벽": "Firewall", "Panorama(중앙 관리 장비)": "Panorama (central management)",
    "장비 화면 Dashboard의 모델명이 PA-, VM-으로 시작하면 방화벽, M-으로 시작하거나 Panorama면 Panorama입니다.":
        "On the device Dashboard: a model starting with PA- or VM- is a firewall; M- or Panorama is Panorama.",
    "어떤 운영체제에 설치되어 있나요?": "Which operating system is it installed on?",
    "데이터플레인 PAN-OS 버전": "Data plane PAN-OS version",
    "Prisma Access 관리 화면에서 확인한 데이터플레인 버전입니다. 예: 11.2.7-h20. 목록에 없으면 직접 입력하세요.":
        "The data plane version shown in Prisma Access management, e.g. 11.2.7-h20. Type it if it is not listed.",
    "로그인할 때 쓰는 방식 (모두 선택)": "Login methods in use (select all)",
    "장비 관리화면 Device > Authentication Profile의 Type에서 확인합니다. 하나라도 빠뜨리면 '영향 없음'으로 잘못 나올 수 있습니다.":
        "Check Type under Device > Authentication Profile. Missing one can wrongly produce 'not affected'.",
    "SAML 통합 로그인": "SAML sign-on", "LDAP": "LDAP", "RADIUS": "RADIUS", "TACACS+": "TACACS+",
    "장비 자체 계정": "Local device accounts", "통합 로그인 서비스": "Single sign-on service",
    "직접 입력 (전문가용)": "Manual entry (advanced)", "구성 속성 (key=value, 한 줄에 하나)": "Attributes (key=value, one per line)",
    "빠지거나 빈 섹션이 있어 승인·내보내기를 할 수 없습니다. 본문을 채우거나 초안을 다시 생성하세요.":
        "A section is missing or empty, so the draft cannot be approved or exported. Complete the body or generate it again.",
    "응답이 길이 제한에서 잘렸습니다 (max_tokens)": "The response was cut off at the length limit (max_tokens)",
    "응답이 길이 제한에서 잘렸습니다 (model_context_window_exceeded)": "The response was cut off at the length limit (model_context_window_exceeded)",
    "초안이 없습니다.": "No drafts.", "초안": "Draft", "본문 (수정 가능)": "Body (editable)",
    "저장(초안)": "Save (draft)", "승인": "Approve", "반려": "Reject",
    "내보내기 (실제 발송은 하지 않음)": "Export (nothing is actually sent)", ".eml 저장": "Save .eml",
    "affected": "affected", "not_affected": "not affected", "under_investigation": "under investigation",
}


# draft.check()가 저장한 한국어 경고 → 영문 표시. (정규식, 영문 서식)
_WARN = [
    (r"섹션 누락: (.*)", "Missing section: {0}"), (r"입력에 없는 버전/숫자: (.*)", "Version/number not in input: {0}"),
    (r"입력에 없는 CVE ID: (.*)", "CVE ID not in input: {0}"), (r"입력의 심각도\((.*)\)와 다른 심각도: (.*)", "Severity differs from input ({0}): {1}"),
    (r"추가 조사 출처\(내용 확인 필요\): (.*)", "Researched source (verify the content): {0}"),
    (r"추가 조사 실패: (.*)", "Additional research failed: {0}"),
    (r"입력에 없는 URL: (.*)", "URL not in input: {0}"), (r"참고 URL이 출처 기록과 다름", "Reference URL differs from the recorded source"),
]


def warning(w, lang):
    import re
    if lang != "en":
        return w
    for pat, tpl in _WARN:
        m = re.fullmatch(pat, w)
        if m:
            return tpl.format(*m.groups())
    return w


def kst(iso):
    """UTC ISO 시각 → 'YYYY-MM-DD HH:mm'(KST). 비었거나 해석 불가하면 원문 그대로."""
    try:
        d = datetime.fromisoformat(iso.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        return iso
    return d.astimezone(timezone(timedelta(hours=9))).strftime("%Y-%m-%d %H:%M")


def translator(lang):
    """t(원문, **서식값): lang이 'en'이면 영문, 아니면 원문 그대로."""
    def t(s, **kw):
        s = EN.get(s, s) if lang == "en" else s
        return s.format(**kw) if kw else s
    return t


def glossary_text():
    return "\n".join(f"- {e} = {k}" for e, k in GLOSSARY)
