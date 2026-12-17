# Cloudflare WAF · 레이트리밋 · 알림 가이드

Dokkebi 프로젝트의 `dokkebi.config.js`에서 **엣지 방어 규칙(WAF 커스텀 규칙 + 레이트리밋 + 이상징후 알림)** 을 생성하는 방법과 운영 지침.

- 생성기: `src/core/wafRules.js` (`buildWafRules`, `serializeWafRules`, `toRulesetPayloads`, `renderApplyCommands`)
- 예제 산출물: [`templates/waf/dokkebi-waf-rules.json`](../templates/waf/dokkebi-waf-rules.json)
- 관련 보안 문서: `SECURITY.md` §4.4 (Distributed DDoS)

---

## 1. 왜 엣지 규칙이 필요한가

Dokkebi 워커의 요청 제한은 **아이솔레이트(isolate) 단위 인메모리 버킷**이다.

| 제한 | 위치 | 단위 |
|---|---|---|
| handshake 20/분 | `worker/api/_dokkebi/handshake.ts` | IP × 아이솔레이트 |
| DB 1200/분 | `worker/api/_dokkebi/db.ts` (replay ipGate) | IP × 아이솔레이트 |
| 로그 600/분 | `worker/api/_dokkebi/log.ts` | IP × 아이솔레이트 |
| 로그인 실패 10회/5분 | 프로젝트 로그인 워커 | IP × 아이솔레이트 |

서버리스에서는 같은 IP의 요청도 여러 아이솔레이트·리전으로 분산된다. 따라서:

1. **분산 공격**(봇넷, 다수 IP)은 애플리케이션 카운터로 막을 수 없다.
2. 아이솔레이트가 교체되면 카운터가 초기화되어 동일 IP의 한계가 사실상 늘어난다.
3. 콜드 스타트가 잦은 저트래픽 구간에서는 카운터가 거의 누적되지 않는다.

엣지 규칙은 이 세 가지를 보완하는 **방어층(depth)** 이다. 대체재가 아니다.

> **핵심 원칙**
> 엣지 규칙은 권위(source of truth)가 아니다. 최종 권한은 항상 서버측
> **SQL Allowlist · Tenant Policy · Authorization Policy** 가 집행한다.
> 엣지 규칙을 우회해도 데이터 접근 권한은 얻을 수 없어야 정상이다.

---

## 2. 생성되는 산출물

```js
import {
  buildWafRules,
  serializeWafRules,
  toRulesetPayloads,
  renderApplyCommands,
  summarizeWaf,
} from './src/core/wafRules.js';

const waf = buildWafRules(config, {
  projectName: 'my-app',       // deploy 도메인 유도 + meta 기록
  apiRoutes: ['/api/auth/login'], // 선택: 프로젝트 라우트 자동 감지 결과
});

waf.rules;       // Cloudflare http_request_firewall_custom 규칙 배열
waf.rateLimits;  // Cloudflare http_ratelimit 규칙 배열
waf.alerts;      // Logpush · Workers Analytics 알림 정의
waf.meta;        // 허용 Origin, 보안 레벨, notes 등

toRulesetPayloads(waf);   // { customRuleset, rateLimitRuleset, logpush } — API 본문
serializeWafRules(waf);   // 위 + alerts + meta 를 합친 안정적 JSON 문자열
summarizeWaf(waf);        // 사람이 읽는 요약 (CLI 출력용)
```

`buildWafRules`는 **동기·순수 함수**다. 파일 시스템/네트워크/시계에 접근하지 않으므로 같은 입력이면 항상 같은 출력이 나온다.

프로젝트 라우트를 자동 감지하려면 먼저 다음을 호출해 `opts.apiRoutes`로 넘긴다.

```js
import { detectProjectApiRoutes } from './src/core/wafRules.js';
const apiRoutes = await detectProjectApiRoutes(projectRoot);
const waf = buildWafRules(config, { projectName, apiRoutes });
```

`/api/auth/login`이 라우트 목록에 없으면 로그인 레이트리밋은 생성되지 않는다. 강제로 켜려면 `security.waf.loginEnabled: true`.

---

## 3. 규칙 상세

### 3.1 커스텀 규칙 (`http_request_firewall_custom`)

| ref | action | 대상 | 설명 |
|---|---|---|---|
| `dokkebi-block-unknown-origin` | `block` | `/api/_dokkebi/db`, `/api/_dokkebi/log` | `Origin`이 허용 목록에 없으면 차단 |
| `dokkebi-block-invalid-method` | `block` | db/log/handshake | db·log는 POST(+OPTIONS), handshake는 GET/POST(+OPTIONS)만 허용 |
| `dokkebi-challenge-unknown-origin-handshake` | `managed_challenge` | `/api/_dokkebi/handshake` | 허용 목록 밖 Origin은 차단 대신 챌린지 |
| `dokkebi-challenge-sqli-probe` | `managed_challenge` | `/api/_dokkebi/db` | URI/쿼리스트링의 SQLi 탐침 패턴 (휴리스틱) |

#### Origin 규칙

허용 목록은 `security.waf.allowedOrigins` → `opts.allowedOrigins` → `security.cors.allowedOrigins` → 배포 도메인 자동 유도 순으로 결정된다. 실제 워커가 CORS 비교에 쓰는 목록(`src/core/cors.js`)과 같은 해석기를 재사용한다.

- 목록이 **비어 있거나 `*`이면** Origin 규칙을 만들지 않고 `meta.notes`에 경고를 남긴다. 와일드카드는 allowlist로 쓸 수 없기 때문이다.
- 기본값 `requireOrigin: true`는 **Origin 헤더가 없는 요청도 차단**한다. 브라우저가 아닌 클라이언트(네이티브 앱, 서버 간 호출)를 같은 출처에서 의도적으로 허용하려면 `security.waf.requireOrigin: false`로 설정한다. 이 경우 "헤더가 존재하지만 목록에 없는" 요청만 차단한다.
- `Origin` 헤더는 공격자가 임의로 조작할 수 있다. 이 규칙은 **정상 브라우저가 아닌 호출과 단순 스캐너를 걸러내는 용도**이지 신원 인증 수단이 아니다. 실제 인증은 세션/JWT와 서버 정책이 담당한다.

#### 메서드 규칙

- db/log 워커는 `OPTIONS`(CORS 프리플라이트) 후 `POST`만 처리한다. 따라서 기본 설정은 `POST` + `OPTIONS`를 허용한다. `OPTIONS`는 본문/데이터 접근이 없어 공격면이 되지 않는다.
- handshake는 `GET`(임시 공개키 조회)과 `POST`(세션 생성)를 모두 사용한다. `GET`을 막으면 클라이언트 핸드셰이크가 시작조차 못 한다.
- same-origin 전용 배포라 프리플라이트가 필요 없다면 `security.waf.allowPreflight: false`로 `OPTIONS`까지 차단할 수 있다.
- `OPTIONS`를 차단하면 허용 Origin에서 오는 브라우저의 교차 출처 호출이 전부 실패한다. 이 옵션은 CORS를 실제로 쓰지 않을 때만 끈다.

#### SQLi 휴리스틱

- **대체물이 아니다.** Dokkebi DB 요청 본문은 AES-256-GCM으로 암호화되어 엣지에서 SQL 문장을 볼 수 없다. 이 규칙은 URI/쿼리스트링에 실린 탐침만 잡는다.
- 따라서 `dok`의 **SQL Allowlist · Query Registry · Tenant/Authorization Policy**가 항상 실제 방어선이다. 이 규칙이 막지 못하는 인젝션도 서버에서 거부되어야 한다.
- `security.level: 'strict'`에서 기본 활성화되고, `basic`/`standard`에서는 기본 비활성이다. `security.waf.heuristic` 또는 `buildWafRules(config, { includeHeuristic: true })`로 강제할 수 있다.
- 오탐이 나면 규칙만 `enabled: false`로 두지 말고, Cloudflare Security Events에서 `RayID`로 실제 요청을 확인한 뒤 패턴을 조정한다.

### 3.2 레이트리밋 (`http_ratelimit`)

카운팅 키는 모두 `ip.src`이며, 초과 시 JSON 429를 반환한다.

| ref | 기본값 | 기간 | mitigation | 의미 |
|---|---|---|---|---|
| `dokkebi-ratelimit-handshake` | 20회 | 60초 | 600초 | 핸드셰이크 폭주/세션 생성 남용 |
| `dokkebi-ratelimit-db` | 1200회 | 60초 | 300초 | DB 프록시 총량 폭주 |
| `dokkebi-ratelimit-log` | 600회 | 60초 | 300초 | 로그 수집 폭주 |
| `dokkebi-ratelimit-login` | 10회 | 300초 | 600초 | 로그인 시도(성공/실패 무관) |

- `login`은 워커의 "실패 10회/5분"과 같은 축이다. 엣지는 성공/실패를 구분하지 않으므로 **정상 로그인도 10회/5분을 넘으면 429**가 될 수 있다. 공용 IP/NAT 환경에서 오탐이 잦으면 값을 올린다.
- Cloudflare 레이트리밋의 `period`는 플랜별 허용 값(10, 60, 120, 300, 600, …)으로 반올림된다. 생성기는 10~3600초 범위로 정규화한다.
- 레이트리밋은 **엣지에서 요청을 세는 것**이지 D1 쿼리 수를 세는 것이 아니다. 요청 1건이 여러 쿼리를 만들 수 있으므로 D1 볼륨 알림과 함께 본다.

### 3.3 알림

| id | 신호 | 기본 임계값 | 목적 |
|---|---|---|---|
| `dokkebi-403-spike` | Logpush `http_requests` | 5분 내 403 ≥ 60 | 정책 거부 폭주(권한 오설정 또는 무차별 대입) |
| `dokkebi-429-spike` | Logpush `http_requests` | 5분 내 429 ≥ 200 | 엣지 레이트리밋 적중(공격 또는 사용량 폭주) |
| `dokkebi-d1-volume` | Logpush + D1 Analytics | 5분 내 DB 프록시 ≥ 5000 | D1 rows read/written 급증 |

각 알림에는 다음 스니펫이 포함된다.

- `logpush`: 수집할 필드와 주기 (R2 `ndjson`)
- `notify.snippet`: Cron Worker가 R2 로그를 집계해 Slack/웹훅으로 보내는 예제
- `analytics.query`: Cloudflare GraphQL(Workers Analytics) 조회 예제 — `httpRequestsAdaptiveGroups` / `d1AnalyticsAdaptiveGroups`

Logpush는 Pro 이상 플랜이 필요하다. 없으면 GraphQL 집계와 대시보드 Security Events로 대체한다. GraphQL 필드명은 플랜/데이터셋 버전에 따라 다를 수 있으므로 적용 전에 스키마를 확인한다.

---

## 4. 설정

```js
// dokkebi.config.js
export default {
  security: {
    level: 'strict', // basic | standard | strict

    cors: {
      allowedOrigins: ['https://app.example.com'],
    },

    waf: {
      enabled: true,            // false면 규칙을 아예 만들지 않음
      // allowedOrigins: [...], // CORS보다 좁은 WAF 전용 목록 (선택)
      requireOrigin: true,      // false면 Origin 없는 요청 허용 (의도적일 때만)
      allowPreflight: true,     // false면 OPTIONS까지 차단 (same-origin 전용)
      heuristic: true,          // SQLi 휴리스틱 강제 on/off
      loginEnabled: true,       // /api/auth/login 라우트가 감지되지 않아도 로그인 제한 생성
      loginPath: '/api/auth/login',
      // apiRoutes: ['/api/auth/login'], // 라우트 감지 보조
      rateLimits: {
        handshake: { requestsPerPeriod: 20, periodSeconds: 60, mitigationTimeout: 600 },
        db:        { requestsPerPeriod: 1200, periodSeconds: 60, mitigationTimeout: 300 },
        log:       { requestsPerPeriod: 600, periodSeconds: 60, mitigationTimeout: 300 },
        login:     { requestsPerPeriod: 10, periodSeconds: 300, mitigationTimeout: 600 },
      },
    },
  },
};
```

### 보안 레벨별 기본 포스트ure

| level | Origin 규칙 | 메서드 규칙 | 핸드셰이크 챌린지 | SQLi 휴리스틱 | 레이트리밋 |
|---|---|---|---|---|---|
| `basic` | ✗ | ✓ | ✗ | ✗ | ✓ |
| `standard` (기본) | ✓ | ✓ | ✓ | ✗ | ✓ |
| `strict` | ✓ | ✓ | ✓ | ✓ | ✓ |

레이트리밋은 레벨과 무관하게 항상 생성된다. 무차별 대입·폭주 방지는 최소 방어선이므로 `basic`에서도 끄지 않는다.

`security.preset: 'production'`은 레벨 미지정 시 `strict`로 해석된다. 명시적 `security.waf.*` 값이 항상 프리셋보다 우선한다.

---

## 5. 적용 방법

### 5.1 Cloudflare 대시보드

1. **보안 → WAF → 커스텀 규칙**에서 규칙을 하나씩 만든다. `ref`를 이름으로, `expression`을 편집기에 붙여넣고 `description`을 메모로 남긴다.
2. **보안 → WAF → 레이트리밋 규칙**에서 경로별 규칙을 만든다. 카운팅 키 `IP`, 기간/횟수/차단 시간은 3.2 표를 따른다.
3. **보안 → 이벤트**에서 `RayID`로 차단/챌린지/429 동작을 확인한다.
4. 알림은 **Logpush**(R2) + Cron Worker 또는 GraphQL 폴링으로 구성한다.

대시보드는 규칙 순서를 자동으로 관리하지 않는다. `dokkebi-block-*`를 챌린지 규칙보다 위에 두고, 레이트리밋은 커스텀 WAF와 별도 단계임을 기억한다.

### 5.2 API (권장 — 재현 가능)

```js
import { toRulesetPayloads, renderApplyCommands, serializeWafRules } from './src/core/wafRules.js';
import fs from 'node:fs';

const payloads = toRulesetPayloads(waf);
fs.writeFileSync('dokkebi-custom-ruleset.json', JSON.stringify(payloads.customRuleset, null, 2));
fs.writeFileSync('dokkebi-ratelimit-ruleset.json', JSON.stringify(payloads.rateLimitRuleset, null, 2));
fs.writeFileSync('dokkebi-logpush.json', JSON.stringify(payloads.logpush, null, 2));
fs.writeFileSync('dokkebi-waf-rules.json', serializeWafRules(waf));

console.log(renderApplyCommands(payloads, { zoneId, accountId }).join('\n'));
```

`toRulesetPayloads`는 내부 메타데이터(`dokkebi` 키)를 제거한 Cloudflare API 스키마 본문을 만든다. `renderApplyCommands`는 규칙 세트 생성 · Logpush 생성 · 확인용 `curl` 명령을 출력한다.

이미 규칙 세트가 있으면 `POST /zones/{zone}/rulesets` 대신 `PUT /zones/{zone}/rulesets/{ruleset_id}`로 전체를 교체한다. 먼저 `GET`으로 기존 규칙을 백업한다.

### 5.3 순서

1. Origin 목록 확정 (`security.cors.allowedOrigins`).
2. 레이트리밋만 먼저 `log` 액션 또는 높은 임계값으로 관찰한다.
3. 오탐이 없으면 `block`으로 전환한다.
4. 마지막으로 챌린지/휴리스틱을 켠다.

한 번에 전부 `block`으로 켜면 정상 트래픽이 차단될 수 있다. 특히 로그인과 핸드셰이크는 사용자 체감이 크다.

---

## 6. 방어 심층(defense-in-depth)의 한계

| 한계 | 내용 | 대응 |
|---|---|---|
| 아이솔레이트 카운터 초기화 | 워커 메모리 버킷은 아이솔레이트가 바뀌면 사라진다 | 엣지 레이트리밋(IP 기준, Cloudflare 네트워크 전역) |
| 분산 공격 | 다수 IP/리전에서 오면 IP당 제한이 각각 적용된다 | Bot Management, WAF 관리형 규칙, 챌린지 |
| Origin 스푸핑 | 비브라우저 클라이언트는 `Origin`을 위조할 수 있다 | 세션/JWT, 서버 정책, 레이트리밋 |
| 암호화된 본문 | DB 요청 본문은 엣지에서 복호화되지 않는다 | SQL Allowlist, Query Registry, Tenant/Authorization |
| 휴리스틱 오탐/미탐 | 정규식은 탐침만 잡고 정상 쿼리를 놓칠 수 있다 | 규칙은 보조, 서버 검증이 최종 |
| 플랜 제약 | Logpush/고급 레이트리밋은 유료 플랜 | GraphQL + Security Events로 대체 |

**엣지 규칙을 "인증"이나 "권한"으로 착각하면 안 된다.** 엣지 규칙을 모두 우회해도 서버 정책이 데이터를 지켜야 한다.

---

## 7. 튜닝 가이드

### 7.1 429가 정상 사용자에게 발생할 때

1. Security Events에서 `ClientIP` 분포를 본다.
   - 한 IP/NAT 대역에 집중 → 임계값 상향 또는 `login` 완화.
   - 여러 IP에 넓게 분포 → 공격 가능성. 값을 올리지 말고 챌린지/Bot Management를 검토.
2. `requestPath`별로 실제 사용량을 본다. SPA가 페이지 로드마다 handshake를 반복하면 handshake 20/분이 부족할 수 있다.
3. `mitigation_timeout`이 길면(예: 600초) 한 번의 폭주로 정상 사용자가 10분간 차단된다. 오탐이 잦으면 60~120초로 줄인다.

### 7.2 레이트리밋 값 조정 원칙

- **프레임워크 제한보다 엣지가 같거나 느슨해야** 정상 트래픽이 먼저 죽지 않는다. 엣지는 IP당, 워커는 IP×아이솔레이트라 엣지가 더 엄격해지기 쉽다.
- DB 1200/분은 "요청" 기준이다. 대시보드의 D1 rows read/write와 직접 비교하지 말고, 피크 시간대의 실제 요청 수를 기준으로 잡는다.
- 로그인은 무차별 대입 방어가 목적이므로 성공 로그인까지 묶인다는 점을 감안한다. 필요하면 Cloudflare의 별도 Bot Fight Mode/관리형 규칙을 함께 쓴다.
- 값은 `dokkebi.config.js`에 남겨 리뷰 가능하게 한다. 대시보드에서만 바꾸면 재현/롤백이 어렵다.

### 7.3 Origin 규칙 튜닝

- 허용 Origin이 여러 개면 **정확한 스킴+호스트**로 적는다. `https://app.example.com/`처럼 끝 슬래시를 붙이면 브라우저의 `Origin`(`https://app.example.com`)과 일치하지 않는다.
- 프리뷰 배포(`*.pages.dev`)를 허용해야 하면 목록에 명시한다. 와일드카드 서브도메인은 Cloudflare 표현식의 `in` 목록으로 표현할 수 없으므로, 필요하면 별도 `matches` 규칙을 수동으로 만든다.
- `requireOrigin: false`는 **의도적 예외**다. 설정 이유를 커밋/문서에 남긴다. 이 값을 끄면 비브라우저 호출이 Origin 없이 통과한다.

### 7.4 챌린지/휴리스틱

- `managed_challenge`는 정상 크롤러·프리뷰·오래된 브라우저에서 실패할 수 있다. 사용자 문의가 늘면 `js_challenge` 또는 `log`로 완화한다.
- SQLi 휴리스틱은 URI/쿼리만 본다. GraphQL/RPC 스타일 경로에 파라미터를 싣는 앱이라면 패턴을 확장하거나 끄고 서버 검증에 집중한다.

### 7.5 알림 튜닝

- 임계값은 **평균이 아니라 피크**를 기준으로 잡는다. 5분 윈도우에서 정상 피크의 2~3배를 시작점으로 둔다.
- 403 급증은 권한 정책 배포 직후 발생하는 정상적인 회귀일 수 있다. 배포 이벤트와 상관관계를 함께 본다.
- 429는 "막았다"는 신호이지 "공격 중"이라는 확정 신호가 아니다. IP 분포와 User-Agent를 함께 본다.
- D1 알림은 엣지 요청 수와 실제 rows read/write를 분리해 본다. 캐시/재시도로 요청 수와 쿼리 수가 어긋날 수 있다.

---

## 8. 검증

```bash
# 규칙 JSON 유효성
node -e "JSON.parse(require('fs').readFileSync('templates/waf/dokkebi-waf-rules.json','utf8'))"

# 생성 결과 요약
node -e "import('./src/core/wafRules.js').then(async m => console.log(m.summarizeWaf(m.buildWafRules({security:{level:'strict',cors:{allowedOrigins:['https://app.example.com']}}},{projectName:'my-app'}))))"

# 배포 후: 허용 Origin / 비허용 Origin 동작 확인
curl -i -X POST https://app.example.com/api/_dokkebi/db \
  -H 'Origin: https://evil.example' -H 'content-type: application/json' -d '{}'
# → 403 (block) 또는 챌린지

curl -i -X GET https://app.example.com/api/_dokkebi/db
# → 403 (method)
```

- 응답 헤더 `cf-ray`로 Cloudflare Security Events에서 동일 요청을 찾는다.
- 429는 본문 `{"ok":false,"error":"rate_limited","code":"EDGE_RATE_LIMIT"}`로 엣지 차단임을 구분한다.
- 규칙이 의도대로 동작하지 않으면 (a) 규칙 순서, (b) `Origin` 헤더 존재, (c) 프리플라이트 `OPTIONS`, (d) 플랜의 레이트리밋 제약을 차례로 확인한다.

---

## 9. 체크리스트

- [ ] `security.cors.allowedOrigins`가 실제 배포 도메인과 정확히 일치한다.
- [ ] `requireOrigin`을 껐다면 이유를 문서화했다.
- [ ] `OPTIONS`를 막았다면 CORS를 쓰지 않는 배포임을 확인했다.
- [ ] 레이트리밋을 먼저 관찰 모드로 돌려 오탐을 확인했다.
- [ ] `security.level`과 `security.waf.*` 값이 `dokkebi.config.js`에 남아 있다.
- [ ] 403/429/D1 알림이 실제 수신되는지 테스트했다.
- [ ] SQL Allowlist · Tenant Policy · Authorization Policy가 여전히 켜져 있다.
- [ ] 엣지 규칙을 우회한 요청도 서버에서 거부되는지 확인했다.

---

## 10. 안티패턴

- ❌ 엣지 Origin 규칙을 인증으로 취급 — Origin은 위조 가능하다.
- ❌ SQLi 휴리스틱이 SQL Allowlist를 대체한다고 가정 — 본문은 암호화되어 엣지가 볼 수 없다.
- ❌ 대시보드에서만 규칙을 수정 — 재현/리뷰/롤백이 불가능해진다.
- ❌ 모든 규칙을 한 번에 `block`으로 배포 — 정상 트래픽이 먼저 차단된다.
- ❌ 429 급증을 무조건 공격으로 간주 — NAT/공용 IP 오탐일 수 있다.
- ❌ `security.waf.requireOrigin: false`를 이유 없이 켜 두기 — 비브라우저 호출이 무제한 통과한다.
