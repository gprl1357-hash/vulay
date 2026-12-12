"""자산 구성 속성을 쉬운 질문으로 받기 위한 정의. 저장 값은 mapping.judge_asset이 읽는 key=value 그대로다."""
import re

# 질문이 있는 속성. conditions.yaml에 새 attr을 쓰면 여기에 추가하고 app.py에 질문을 만든다(테스트가 확인).
ASKED = ("platform", "dataplane_panos", "auth_method", "idp")

# 저장 값 → 화면 문구. 판정은 부분 일치라 여러 개는 "SAML, RADIUS"로 저장한다.
AUTH_METHODS = {"SAML": "SAML 통합 로그인", "LDAP": "LDAP", "RADIUS": "RADIUS",
                "TACACS+": "TACACS+", "local": "장비 자체 계정"}
IDPS = ["Entra ID", "Okta", "Google Workspace", "ADFS"]
DEVICES = {"firewall": "방화벽", "Panorama": "Panorama(중앙 관리 장비)"}
SYSTEMS = ["Windows", "macOS", "Linux", "Android", "iOS", "ChromeOS"]


def asks_auth(product):
    return bool(re.search(r"PAN-OS|Prisma Access(?! Agent)|Cloud NGFW|Panorama|PVWA|Password Vault", product))


def platform_kind(product, qualified):
    """'device'(방화벽/Panorama), 'os', 또는 None. qualified: 수집된 권고에 'on X' 한정이 있는 제품."""
    if product == "PAN-OS":
        return "device"
    return "os" if qualified or re.search(r"GlobalProtect|Agent|Browser|Cortex XDR|Client|\bApp\b", product) else None


def split_attrs(attrs, shown):
    """(질문에 채울 값, 직접 입력 칸에 남길 값). 보이지 않는 질문의 값은 버리지 않고 직접 입력에 둔다."""
    low = {k.lower(): (k, v) for k, v in attrs.items()}
    answers = {k: low[k][1] for k in shown if k in low}
    rest = {k: v for k, v in attrs.items() if k.lower() not in answers}
    return answers, rest
