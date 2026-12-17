# dok doctor — 배포 전 상태 진단

`dok doctor` 는 **"이 프로젝트를 지금 배포해도 되는가"** 를 한 번에 판정하는 읽기 전용 진단 명령입니다.

- 파일을 수정하지 않습니다 (`.env` / `dokkebi.config.js` / `worker/` 를 읽기만 함).
- 빌드·배포·git 조작을 하지 않습니다.
- 네트워크를 쓰지 않습니다. Cloudflare/D1 에 실제로 배포된 상태가 아니라 **로컬 작업 트리**를 검사합니다.
- 시크릿 **값은 절대 출력하지 않습니다** — 존재 여부(`present`)와 마스킹(`***`)만 보고합니다.

다섯 가지를 봅니다.

| 체크 ID | 보는 것 | 문제일 때 | 차단? |
|---|---|---|---|
| `STALE_WORKER` | 관리 대상 워커 파일의 `@dokkebi-version` 헤더 | `fail` | **차단** |
| `MISSING_SECRET` | 현재 설정상 반드시 있어야 하는 시크릿 | `fail` | **차단** |
| `CONFIG_DRIFT` | production 권장보다 약한 보안 설정 / 미커밋 `worker/`·config 변경 | `warn` / `fail` | 미커밋 변경만 **차단** |
| `PREVIEW_ORIGIN` | preview 배포 오리진이 CORS allowlist 에 있는지 | `warn` | 경고만 |
| `BUILD_FRESHNESS` | `dist/`·`functions/` 가 소스보다 오래됐는지 | `warn` | 경고만 |

> `checks.<key>.status` 는 `pass` / `warn` / `fail` / `skip` 중 하나입니다.
> `skip` 은 "검사할 대상이 없음"(예: 서버 모드라 워커 파일이 없음, 빌드 산출물이 없음)을 뜻하며 실패가 아닙니다.

---

## 빠른 사용

```bash
dok doctor                    # 현재 디렉토리
dok doctor ../my-app          # 특정 프로젝트
dok doctor --json             # 기계 판독용 (CI 파이프라인용, 기본 종료코드 0)
dok doctor --json --strict    # CI 게이트용 (차단 문제가 있으면 종료코드 1)
```

`node src/cli.js doctor <경로>` 처럼 CLI 를 직접 실행해도 동일하게 동작합니다.

출력 언어는 `DOKKEBI_LANG` 을 따릅니다 (`ko` / `en`). **스크립트에서는 메시지 문자열이 아니라 `id` 를 기준으로 분기하세요** — 문구는 번역됩니다.

---

## 리포트 구조

`--json` 은 아래 형태의 객체 하나를 stdout 에 출력합니다 (`version: 1`, 스키마는 하위 호환을 위해 필드를 추가만 합니다).

```json
{
  "version": 1,
  "generatedAt": "2026-11-25T15:53:10.421Z",
  "sourceRoot": "/path/to/my-app",
  "ok": false,
  "blocking": true,
  "counts": { "error": 2, "warn": 3, "info": 0 },
  "checks": {
    "staleWorker":    { "id": "STALE_WORKER",    "status": "pass", "blocking": false, "summary": "...", "items": [] },
    "missingSecret":  { "id": "MISSING_SECRET",  "status": "fail", "blocking": true,  "summary": "...", "items": [] },
    "configDrift":    { "id": "CONFIG_DRIFT",    "status": "warn", "blocking": false, "summary": "...", "items": [], "git": {} },
    "previewOrigin":  { "id": "PREVIEW_ORIGIN",  "status": "warn", "blocking": false, "summary": "...", "items": [] },
    "buildFreshness": { "id": "BUILD_FRESHNESS", "status": "pass", "blocking": false, "summary": "...", "items": [] }
  },
  "findings": [
    {
      "id": "MISSING_SECRET",
      "check": "MISSING_SECRET",
      "severity": "error",
      "blocking": true,
      "title": "JWT_SECRET — authorization / auth.login is enabled",
      "fix": ".env (또는 Cloudflare Pages Secret) 에 JWT_SECRET 을 설정하세요",
      "data": { "name": "JWT_SECRET", "envNames": ["JWT_SECRET", "DOKKEBI_JWT_SECRET"], "present": false }
    }
  ]
}
```

| 필드 | 의미 |
|---|---|
| `ok` / `blocking` | 차단 문제가 하나도 없으면 `true` / `false` |
| `counts` | `findings` 를 심각도별로 센 값 |
| `checks` | 체크별 상세. `items` 는 체크마다 모양이 다름 |
| `findings` | 사람이 읽는 문제 목록. `id` 는 아래 표의 값 중 하나 (또는 `CONFIG_MISSING`, `UNCOMMITTED_CHANGES`, `STALE_BUILD`) |

`findings[].id` 목록:

| `id` | `severity` | `blocking` | 의미 |
|---|---|---|---|
| `STALE_WORKER` | `error` | true | 오래된 관리 대상 워커 파일 |
| `MISSING_SECRET` | `error` | true | 필수 시크릿 미설정 |
| `UNCOMMITTED_CHANGES` | `error` | true | `worker/` 또는 `dokkebi.config.js` 의 미커밋 변경 |
| `CONFIG_DRIFT` | `warn` | false | production 권장보다 약한 설정 |
| `PREVIEW_ORIGIN` | `warn` | false | preview 오리진 미등록 |
| `STALE_BUILD` | `warn` | false | 오래된 빌드 산출물 |
| `CONFIG_MISSING` | `error` | false | `dokkebi.config.js` 를 찾지 못함 |

---

## 1. `STALE_WORKER` — 오래된 보안 워커

### 무엇을 보나
`dok build` 가 생성하는 관리 대상 워커 파일의 첫 줄 부근에 있는 헤더를 현재 템플릿과 비교합니다.

```ts
// @dokkebi-version: 14
```

| 설치 파일 | 역할 |
|---|---|
| `worker/api/_dokkebi/handshake.ts` | ECDH 핸드셰이크 |
| `worker/api/_dokkebi/db.ts` | DB 프록시 (Allowlist + Query Registry + Tenant/Authz Policy) |
| `worker/api/_dokkebi/log.ts` | 로그 수집 |
| `worker/api/_middleware.ts` | API 요청 로깅 미들웨어 |
| `worker/api/_dokkebi/_panel.ts` | 관제 패널 HTML |
| `worker/api/_dokkebi/_panel/[[path]].ts` | 관제 패널 API |
| `worker/api/_dokkebi/_payloadWire.ts` | 암호화 payload wire |

### 왜 중요한가
설치된 버전이 낮다는 것은 **이미 패치된 보안 게이트를 옛 코드로 계속 배포**하고 있다는 뜻입니다. 예를 들어 오래된 `db.ts` 는 최신 Tenant Policy 주입이나 Query Registry 검사를 하지 않을 수 있습니다. 실제 권한 판정은 이 워커에서 일어나므로, 여기서 뒤처지면 클라이언트 WASM 을 아무리 잘 막아도 의미가 없습니다.

### 고치는 법
```bash
dok update      # 최신 템플릿으로 관리 대상 워커 파일 갱신
dok build       # 함수 번들 재생성
```
커밋 후 다시 `dok doctor`.

> 워커 파일이 하나도 없으면 `skip` 입니다 (server 모드이거나 아직 배포 산출물이 없는 프로젝트).

---

## 2. `MISSING_SECRET` — 필수 시크릿 누락

### 무엇을 보나
**effective config**(`dokkebi.config.js` + `security` preset 적용 결과)를 기준으로, 지금 설정에서 반드시 필요한 시크릿이 있는지 확인합니다. 조회 대상은 `process.env` + 프로젝트 루트의 `.env` 입니다.

| 조건 | 요구되는 시크릿 |
|---|---|
| `authorization` 이 켜져 있음 (`enabled: true` / `rules` 존재 / `auth.login.enabled: true`) | `JWT_SECRET` 또는 `DOKKEBI_JWT_SECRET` (또는 `authorization.jwtSecretEnv` 로 지정한 이름) |
| `security.capabilities.enabled: true` | `security.capabilities.secretEnv` (기본 `DOKKEBI_CAPABILITY_SECRET`) |
| 관제 패널이 노출됨 (`security.panelIpGuard` 가 켜져 있거나 `_panel` 워커 파일이 존재) | `DOKKEBI_ADMIN_PASSWORD` |

### 왜 중요한가
- JWT 시크릿이 없으면 로그인/인가가 서버에서 검증되지 않거나, 배포 후 인증이 통째로 실패합니다 (`JWT setting is missing` 계열 증상).
- Capability 시크릿이 없으면 Signed Unlock Token 을 발급할 수 없어 유료/관리자 라우트가 403 이 됩니다.
- `DOKKEBI_ADMIN_PASSWORD` 가 없으면 관제 패널이 503 으로 비활성화됩니다. (그 자체는 안전한 실패지만, 패널이 필요한 운영에서는 장애입니다.)

### 고치는 법
`.env` 또는 Cloudflare Pages Secret 에 값을 넣습니다.

```env
JWT_SECRET=<32자 이상 랜덤>
DOKKEBI_CAPABILITY_SECRET=<32자 이상 랜덤>
DOKKEBI_ADMIN_PASSWORD=<20자 이상>
```

```bash
# Cloudflare Pages 프로젝트 시크릿 (예시)
npx wrangler pages secret put JWT_SECRET --project-name <project>
```

> **값은 출력되지 않습니다.** 리포트에는 `present: true/false`, `masked: '***'`, 그리고 어떤 환경변수 이름을 찾았는지(`envNames`)만 담깁니다.
> 로컬 `.env` 는 보통 gitignore 대상이므로, CI 에서는 아래 GitHub Actions 예시처럼 `env:` 로 주입해야 합니다.

---

## 3. `CONFIG_DRIFT` — 약한 설정 + 미커밋 변경

두 가지를 함께 봅니다. 성격이 다르므로 심각도도 다릅니다.

### (a) production 권장보다 약한 설정 → `warn` (비차단)

| 키 | 현재 | 권장 |
|---|---|---|
| `security.level` (또는 `security.preset`) | `strict` / `production` 이 아님 | `security: { preset: 'production' }` 또는 `security.level: 'strict'` |
| `security.strictCsp` | `true` 가 아님 | `security: { strictCsp: true }` |
| `security.panelIpGuard` | 꺼져 있음 | `security: { panelIpGuard: true }` + `DOKKEBI_PANEL_ALLOWED_IPS` |
| `security.cors.allowedOrigins` | 비었거나 `*` 포함 | 실제 프론트 오리진만 나열 |

**왜 중요한가**: `strict` preset 하나로 Tenant Policy 주입, Authorization strict, Query Registry strict 가 함께 켜집니다. `allowedOrigins: ['*']` 는 아무 사이트나 API 응답을 읽을 수 있게 합니다. `panelIpGuard` 는 관제 패널을 IP 로 제한합니다.

**고치는 법**: 위 표의 `fix` 문구를 그대로 설정에 반영하고 `dok build`.

> public 데이터만 다루는 정적 사이트 등에서는 `panelIpGuard` 를 일부러 끌 수 있습니다. 이 항목은 **권장값과의 차이**를 알려주는 것이지 강제가 아닙니다.

### (b) 미커밋 `worker/` · config 변경 → `error` (차단)

`git status` 로 `worker/**` 와 `dokkebi.config.js`(`.mjs` / `.ts` 포함) 중 커밋되지 않은 변경을 찾습니다.

**왜 중요한가**: 손으로 고친 `worker/api/_dokkebi/db.ts` 가 배포되면, `dok build` 가 생성한 allowlist/policy 와 어긋나 **로컬에서만 통과하는 보안 상태**가 됩니다. 또 `dok update` 로 되돌릴 수 있는 변경이 커밋되지 않으면 다음 사람이 원인을 알 수 없습니다.

**고치는 법**:
```bash
git add worker dokkebi.config.js && git commit -m "..."   # 또는
git checkout -- worker dokkebi.config.js                  # 로컬 실험 되돌리기
dok build
```

구현 메모:
- git 저장소가 아니면 이 검사는 조용히 건너뜁니다 (`git.available: false`, 텍스트 출력에 안내 한 줄).
- macOS 의 `/var` → `/private/var` 심볼릭 링크 때문에 git 이 알려주는 toplevel 과 프로젝트 루트가 달라질 수 있어, 비교 전에 realpath 로 정규화합니다.
- `git status --porcelain -z --untracked-files=all` 로 읽습니다. 덕분에 **한글/공백 경로**도 이스케이프 없이 정확히 처리되고, 통째로 새로 생긴 `worker/` 디렉토리도 `?? worker/` 로 뭉개지지 않고 파일 단위로 잡힙니다.
- 프로젝트 루트가 상위 git 저장소 안에 있는 경우, 루트 밖 경로는 무시합니다.

### config 가 아예 없으면
`status: 'fail'` 이지만 `blocking: false` 이고 `CONFIG_MISSING` finding 이 하나 붙습니다. dokkebi 프로젝트가 아닌 디렉토리에서 실행했을 가능성이 크므로 "배포 차단"으로 취급하지 않습니다.

---

## 4. `PREVIEW_ORIGIN` — preview 배포 오리진

### 무엇을 보나
Cloudflare Pages 의 preview 배포는 매번 다른 오리진을 받습니다.

```
https://<hash>.<project>.pages.dev
```

`security.cors.allowedOrigins` 가 이 오리진을 커버하는지 확인하고, 아니면 붙여넣을 수 있는 snippet 을 출력합니다.

**커버됨으로 판정하는 경우**
- `allowedOrigins` 가 비어 있음 (`[]`)
- `allowedOrigins` 에 `'*'` 가 있음
- `https://1a2b3c4d.demo-app.pages.dev` 처럼 **실제 preview 오리진**(host 라벨 4개 이상 `.pages.dev`)이 들어 있음

**커버되지 않음으로 판정하는 경우**
- production 오리진(`https://demo-app.pages.dev`)만 있음
- `https://*.demo-app.pages.dev` 같은 와일드카드 문자열만 있음
- `https://<hash>.demo-app.pages.dev` 자리표시자만 있음
- 커스텀 preview 도메인 (이 검사는 `.pages.dev` 패턴만 압니다)

### 왜 중요한가
워커의 CORS 검사는 `Origin` 헤더를 **문자열 정확 일치**로 비교합니다.

```ts
// worker/api/_dokkebi/db.ts (생성 코드)
if (_CORS_ORIGINS.length === 0 || _CORS_ORIGINS.includes('*')) {
  out['Access-Control-Allow-Origin'] = '*';
} else if (origin && _CORS_ORIGINS.includes(origin)) {
  out['Access-Control-Allow-Origin'] = origin;
}
```

따라서 와일드카드나 `<hash>` 자리표시자는 **실제로는 매칭되지 않습니다**. preview 에서만 로그인/DB 요청이 CORS 로 막히는, 재현이 번거로운 장애가 여기서 나옵니다. 그래서 doctor 는 이런 문자열을 "커버됨"으로 치지 않습니다.

### 고치는 법
preview 배포 오리진을 그대로 추가합니다. hash 는 배포마다 바뀌므로 **추가한 값은 다음 preview 배포에서 다시 어긋날 수 있습니다.**

```js
// dokkebi.config.js
security: {
  cors: {
    allowedOrigins: [
      'https://demo-app.pages.dev',
      'https://1a2b3c4d.demo-app.pages.dev',   // 실제 preview 오리진
    ],
  },
},
```

preview 에서 인증 흐름을 자주 검증한다면, preview 전용 프로젝트/도메인을 따로 두거나 배포 후 오리진을 갱신하는 편이 안전합니다. `'*'` 는 편하지만 아무 사이트나 API 응답을 읽을 수 있게 되므로 운영에서는 권장하지 않습니다.

> 이 체크는 `warn` 이며 배포를 차단하지 않습니다. `dokkebi.config.js` 가 없으면 `skip` 입니다.

---

## 5. `BUILD_FRESHNESS` — 오래된 빌드 산출물

### 무엇을 보나
`dist/` 와 `functions/` 안에서 가장 최근 파일의 mtime 을, `worker/` 와 `backend/` 의 가장 최근 mtime 과 비교합니다 (`node_modules`, `.git` 제외, 최대 2만 개 파일 스캔).

산출물이 소스보다 오래됐으면 `STALE_BUILD` 경고를 냅니다.

### 왜 중요한가
`dok update && dok build` 를 하고도 배포를 안 했거나, 반대로 `worker/` 만 고치고 `dok build` 를 잊으면 **로컬 소스와 실제 배포 코드가 다릅니다**. `STALE_WORKER` 가 "설치된 워커가 낡음"을 보고, 이 체크는 "빌드 결과가 낡음"을 봅니다 — 둘은 서로 다른 사고를 잡습니다.

### 고치는 법
```bash
dok build
```

> 산출물 디렉토리가 아예 없으면 `skip` 입니다. `warn` 이며 배포를 차단하지 않습니다.

---

## 종료 코드

| 실행 | 차단 문제 없음 | 차단 문제 있음 | doctor 자체 오류 |
|---|---|---|---|
| `dok doctor` | `0` | `1` | `1` + `[dokkebi] doctor 실패:` |
| `dok doctor --json` | `0` | **`0`** | `1` |
| `dok doctor --json --strict` | `0` | `1` | `1` |

- **차단 문제(blocking)** = `STALE_WORKER`, `MISSING_SECRET`, 미커밋 `worker/`·config 변경.
  `CONFIG_DRIFT`(약한 설정), `PREVIEW_ORIGIN`, `STALE_BUILD` 는 경고이며 종료 코드에 영향을 주지 않습니다.
- `--json` 이 기본적으로 항상 `0` 인 이유: 리포트를 파싱해 이슈 코멘트/아티팩트로 남기는 파이프라인에서, 실패 판정은 별도 스텝이 하도록 분리하기 위해서입니다. **게이트로 쓰려면 반드시 `--json --strict`** 를 쓰세요.
- `--strict` 단독(`dok doctor --strict`)은 텍스트 출력 모드에서는 이미 차단 시 `1` 이므로 동작 차이가 없습니다. `--json` 과 함께 쓸 때 의미가 있습니다.

---

## GitHub Actions 예시

```yaml
name: dokkebi-doctor

on:
  pull_request:
  push:
    branches: [main]

jobs:
  doctor:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-node@v4
        with:
          node-version: 20
          cache: npm

      - run: npm ci

      # 리포트를 아티팩트로 남기고 싶다면 (실패해도 보존)
      - name: dok doctor (report)
        run: npx dok doctor --json > doctor.json
        env:
          JWT_SECRET: ${{ secrets.JWT_SECRET }}
          DOKKEBI_CAPABILITY_SECRET: ${{ secrets.DOKKEBI_CAPABILITY_SECRET }}
          DOKKEBI_ADMIN_PASSWORD: ${{ secrets.DOKKEBI_ADMIN_PASSWORD }}

      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: dok-doctor
          path: doctor.json

      # 게이트 — 차단 문제가 있으면 이 스텝에서 실패
      - name: dok doctor (gate)
        run: npx dok doctor --json --strict > /dev/null
        env:
          JWT_SECRET: ${{ secrets.JWT_SECRET }}
          DOKKEBI_CAPABILITY_SECRET: ${{ secrets.DOKKEBI_CAPABILITY_SECRET }}
          DOKKEBI_ADMIN_PASSWORD: ${{ secrets.DOKKEBI_ADMIN_PASSWORD }}
```

CI 에서의 유의점:

- `.env` 는 보통 저장소에 없습니다. `MISSING_SECRET` 이 오탐이 되지 않도록 필요한 값을 `env:` 로 주입하세요. GitHub Secrets 가 없다면 `--json`(비-strict)로 리포트만 남기고 게이트는 걸지 않는 편이 낫습니다.
- `actions/checkout` 직후의 작업 트리는 깨끗하므로 미커밋 변경 검사는 사실상 no-op 입니다. 그 검사는 **로컬 pre-push 훅**에서 의미가 있습니다.
- `CONFIG_DRIFT` 의 설정 권장 항목은 정책에 따라 의도적으로 다를 수 있습니다. 경고만 남기고 게이트는 `blocking` 기준으로 판단하세요.
- 메시지는 `DOKKEBI_LANG` 에 따라 번역됩니다. 스크립트에서는 `findings[].id` / `checks.<key>.status` 를 사용하세요.

로컬 pre-push 예시:

```bash
# .git/hooks/pre-push
#!/bin/sh
npx dok doctor --json --strict > /dev/null || {
  echo "dok doctor: 차단 문제가 있습니다. 'npx dok doctor' 로 확인하세요."
  exit 1
}
```

---

## 한계와 주의

- **로컬 파일만 봅니다.** 실제 Cloudflare Pages/D1 에 배포된 코드·시크릿·라우팅은 검사하지 않습니다. 배포 후 검증은 `dok security --status`, 실제 요청 테스트로 보완하세요.
- **시크릿은 존재 여부만 봅니다.** 길이/엔트로피/유출 여부는 판단하지 않습니다. 빈 문자열은 미설정으로 봅니다.
- **`.env` 파서는 단순합니다.** `KEY=VALUE` 한 줄 형식만 지원하고, 멀티라인 값·변수 확장·`export` 접두사는 해석하지 않습니다. Cloudflare 에만 설정된 시크릿은 로컬에서 보이지 않으므로, 그 경우 `MISSING_SECRET` 은 오탐일 수 있습니다.
- **`PREVIEW_ORIGIN` 은 `.pages.dev` 패턴만 압니다.** 커스텀 preview 도메인은 직접 판단해야 하며, 실제 preview 오리진도 배포마다 hash 가 바뀌어 다시 어긋날 수 있습니다.
- **`BUILD_FRESHNESS` 는 mtime 비교입니다.** `git checkout`, 파일 복사, 시계 오차로 실제 내용과 무관하게 경고/통과가 갈릴 수 있습니다. 내용 해시 비교가 아닙니다.
- **스캔 상한**: 디렉토리당 최대 2만 개 항목까지만 mtime 을 봅니다. 아주 큰 저장소에서는 최신 파일을 놓칠 수 있습니다.
- **미커밋 검사 범위는 `worker/` 와 `dokkebi.config.js` 뿐입니다.** `backend/`·`frontend/` 변경은 차단하지 않습니다.
- **`security` 권장값은 휴리스틱입니다.** public 데이터만 다루는 사이트 등에서는 일부 항목을 의도적으로 끌 수 있습니다.
- **doctor 자체가 실패하면 종료 코드 1** 입니다 (예: 설정 파일 문법 오류). 이때는 `DEBUG=1 dok doctor` 로 스택을 확인하세요.
