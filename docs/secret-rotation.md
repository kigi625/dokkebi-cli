# 시크릿 회전·최소 권한 런북

이 문서는 Dokkebi 프로젝트에 들어가는 **자격증명 목록**, **안전한 회전 순서**, **유출 사고 대응**,
그리고 **Cloudflare API 토큰 최소 권한**을 정리한다. 스캔은 `dok security --audit` 에 통합되어 있다.

> 핵심 원칙: 시크릿은 **한 번 노출됐다고 가정하고 폐기·회전**한다.
> 저장소에서 파일을 지우는 것만으로는 git 히스토리·CI 로그·포크에 남은 값을 되돌릴 수 없다.

---

## 1. 대상 시크릿

| 이름 | 쓰이는 곳 | 성격 | 회전 시 영향 |
|---|---|---|---|
| `JWT_SECRET` (또는 `DOKKEBI_JWT_SECRET`) | `authorization` / `auth.login` JWT 서명 검증 | HMAC 대칭키, 32+ bytes | **즉시** 기존 로그인 세션 전체 무효 → 재로그인 |
| `DOKKEBI_CAPABILITY_SECRET` | Signed Unlock Token (`security.capabilities`) | HMAC 대칭키, 32+ bytes | 발급된 capability 토큰만 무효 (TTL 이 짧아 영향 작음) |
| `DOKKEBI_ADMIN_PASSWORD` | `/_dokkebi/_panel` 관제 패널 로그인 | 비밀번호, 20+ chars | 패널 세션 토큰 무효 → 재로그인 |
| `D1_API_TOKEN` / `CLOUDFLARE_API_TOKEN` | CLI 의 D1 마이그레이션·배포·도메인 자동화 | Cloudflare API 토큰 | CLI 재실행 전까지 배포/마이그레이션 불가 |
| `R2_ACCESS_KEY_ID` / `R2_SECRET_ACCESS_KEY` | R2 프론트엔드 업로드 | S3 호환 키 | 다음 배포부터 업로드 실패 |
| `OPENAI_API_KEY`, `STRIPE_SECRET_KEY` 등 | Worker/백엔드 외부 호출 | 공급자 키 | 해당 기능 호출 실패 |
| `DOKKEBI_PANEL_ALLOWED_IPS` | 관제 패널 IP allowlist | 비밀은 아니지만 접근 통제 | 해당 없음 |

> Dokkebi 는 JWT 검증에 **하나의 시크릿만** 사용한다
> (`authorization.jwtSecretEnv` 명시 > `JWT_SECRET` > `DOKKEBI_JWT_SECRET`).
> 따라서 JWT 시크릿 회전은 "무중단 이중 키"가 아니라 **전 세션 만료**를 뜻한다.

`dok deploy` 는 `.env` 의 값을 Cloudflare Pages Secret 으로 동기화한다(`VITE_` 접두사 제외).
CLI 전용 토큰도 함께 업로드되므로, **API 토큰은 최소 권한으로 발급**하는 것이 중요하다(§5).

---

## 2. 스캔 사용법

```bash
# 설정 감사 + 시크릿 스캔
dok security --audit

# 시크릿 스캔만 (설정 로드/워커 검사 생략 — CI/pre-commit 용)
dok security --audit --secrets-only

# 기계 판독용 (항상 유효한 JSON)
dok security --audit --secrets-only --json
dok security --audit --json            # 기존 리포트 키 + secrets 섹션
```

**종료 코드**

| 코드 | 의미 |
|---|---|
| `0` | error 급 finding 없음 |
| `1` | 시크릿 노출(error) 또는 설정 감사 error 발견 |

**출력 예 (값은 항상 마스킹된다)**

```text
[dokkebi] 🔑 Secret scan — 2 finding(s) (195 file(s) scanned, 12 skipped) · error 2 / warn 0 / info 0
  ❌ [jwt-secret] src/config.js:12  a1B2***P6
  ❌ [aws-access-key] scripts/seed.js:3  AKIA***OP
```

**탐지 대상**

- PEM 개인키 블록 (`-----BEGIN ... PRIVATE KEY-----`)
- AWS 액세스 키 (`AKIA`/`ASIA` + 16자), GitHub(`ghp_`, `github_pat_`), Slack(`xox[baprs]-`),
  Stripe live(`sk_live_`/`rk_live_`), Google(`AIza...`), npm 토큰, 일반 `sk-...`(숫자 포함 시)
- `JWT_SECRET` / `D1_API_TOKEN` / `DOKKEBI_CAPABILITY_SECRET` / `DOKKEBI_ADMIN_PASSWORD`
  및 공급자 키 이름에 **리터럴 값**을 대입한 경우
- `.gitignore` 로 덮이지 않은 `.env` 파일 (커밋 대상)

**제외/스킵**

- 디렉터리: `node_modules`, `dist`, `functions`, `.git`, 빌드 캐시
- 파일: `*.bak`, 1MB 초과, 바이너리, 심볼릭 링크
- `.gitignore` 로 덮인 경로 (로컬 `.env`, 로컬 개인키는 "노출"이 아님)
- placeholder: `your_...`, `<...>`, `xxx`, 빈 값, `process.env.*`, `${...}`, `$VAR`

---

## 3. 안전한 회전 절차 (공통)

1. **새 값 생성** — `openssl rand -hex 32` (또는 공급자 콘솔에서 새 키 발급)
2. **새 값을 저장소 밖에 배치** — Cloudflare Pages Secret + 로컬 `.env`
   (`.env` 는 반드시 `.gitignore` 에 있어야 한다)
3. **배포** — `dok deploy` (또는 `wrangler pages secret put <NAME> --project-name <project>`)
4. **검증** — 로그인/결제/패널/마이그레이션 등 해당 기능을 실제로 한 번 호출
5. **이전 값 폐기** — 공급자 콘솔에서 revoke/delete, CI/로컬/노트북의 사본 삭제
6. **재확인** — `dok security --audit --secrets-only` 로 잔여 노출 확인

> 회전 중 문제가 생기면 **새 값을 먼저 되돌리지 말고** 롤백 배포로 이전 값 구성을 복원한 뒤,
> 원인(오타/바인딩 이름 불일치/전파 지연)을 확인한다. 이미 노출된 값은 재사용하지 않는다.

### 3.1 JWT 시크릿

```bash
openssl rand -hex 32                        # 새 값
# .env 의 JWT_SECRET 교체 후
dok deploy                                  # .env → Pages Secret 동기화 + 재배포
```

- 배포 즉시 **모든 사용자 세션이 만료**된다. 공지하거나 트래픽이 낮은 시간에 수행한다.
- `JWT_SECRET` 과 `DOKKEBI_JWT_SECRET` 을 동시에 두지 않는다. 검증에 쓰이지 않는 값이 남으면
  다음 회전 때 혼란을 만든다 (`dok security --audit` 가 `jwt.multiple` 로 경고).
- `authorization.jwtSecretEnv` 를 명시했다면 **그 바인딩만** 갱신한다.

### 3.2 `DOKKEBI_CAPABILITY_SECRET`

- 토큰 TTL 이 짧아 회전 영향이 작다. 의심되면 즉시 교체·배포한다.
- 회전 후 클라이언트는 다음 `capability.unlock()` 에서 새 토큰을 받는다.
- `security.capabilities.secretEnv` 를 바꿨다면 `.env` 키 이름도 함께 바꾼다.

### 3.3 `DOKKEBI_ADMIN_PASSWORD`

- 패널 세션 토큰은 비밀번호에서 파생된 HMAC 으로 검증되므로, 교체 시 **기존 패널 세션 무효**.
- 20자 이상 + `security.panelIpGuard: true` + `DOKKEBI_PANEL_ALLOWED_IPS` 를 함께 사용한다.
- 교체 후 `/_dokkebi/_panel` 에서 새 비밀번호로 로그인되는지, 이전 비밀번호가 거부되는지 확인한다.

### 3.4 Cloudflare API 토큰 (`D1_API_TOKEN`)

1. Cloudflare 대시보드에서 **새 토큰을 먼저 발급**한다(기존 토큰 유지 → 무중단).
2. `.env` / CI Secret 의 `D1_API_TOKEN` 을 새 값으로 교체한다.
3. `dok build`(마이그레이션)와 `dok deploy` 를 실행해 권한이 충분한지 검증한다.
4. 대시보드에서 **이전 토큰을 Delete** 한다.
5. `dok deploy` 는 `.env` 값을 Pages Secret 으로도 올리므로, 회전 후 한 번 배포해 동기화한다.

### 3.5 R2 / 공급자 키

- R2: 대시보드에서 새 Access Key 발급 → `.env` 교체 → `dok deploy` 로 업로드 확인 → 이전 키 삭제.
- OpenAI/Stripe 등: 공급자 콘솔에서 새 키 발급 → `.env` 교체 → `dok deploy` → 이전 키 revoke.
- Stripe **live** 키는 테스트 키와 절대 혼용하지 않는다. 스캐너는 `sk_live_`/`rk_live_` 를 error 로 본다.

---

## 4. 유출 사고 대응

1. **폐기 우선** — 노출된 값을 즉시 revoke/rotate 한다. (가용성보다 폐기가 먼저)
2. **범위 확인** — 어떤 키가, 언제부터, 어디까지(공개 저장소/CI 로그/아티팩트) 노출됐는지 기록.
3. **히스토리 정리** — 저장소에 커밋됐다면 `git filter-repo`/BFG 로 제거하고 force-push.
   포크·클론·캐시에는 남으므로 **폐기가 먼저**다.
4. **재배포/무효화** — 새 값으로 `dok deploy`. JWT/패널은 기존 세션 만료, capability 는 TTL 만료.
5. **사후 점검** — 공급자 감사 로그(Cloudflare Audit Log, Stripe Events 등)에서 비정상 호출 확인.
6. **재발 방지** — 아래 CI/pre-commit 게이트를 추가하고 `.gitignore` 를 점검한다.

---

## 5. Cloudflare API 토큰 최소 권한

`dok deploy` / `dok build` 가 실제로 호출하는 API 기준 **최소 구성 예**:

| 범위 | 권한 | 필요한 기능 |
|---|---|---|
| Account → D1 | **Edit** | `dok build` 마이그레이션, `dok db:provision` |
| Account → Cloudflare Pages | **Edit** | `wrangler pages deploy`, Pages Secret 동기화 |
| Account → R2 | **Edit** | R2 버킷 업로드, `r2.dev`/커스텀 도메인 (R2 사용 시) |
| Zone → Zone | **Read** | 커스텀 도메인 연결 시 zone 조회 |
| Zone → DNS | **Edit** | 커스텀 도메인 CNAME 자동 생성 |

- **Account Resources**: 특정 계정만 선택 (전체 계정 금지)
- **Zone Resources**: 특정 zone 만 선택 (전체 zone 금지)
- TTL(만료일)을 설정하고, 가능하면 배포 전용 토큰과 로컬 개발용 토큰을 분리한다.
- `wrangler` 버전/명령에 따라 요구 scope 가 달라질 수 있으므로, 403 발생 시 **필요한 최소 항목만** 추가한다.
- 이 토큰은 `.env` 를 통해 Pages Secret 으로도 동기화된다. 런타임에서 쓰지 않는다면
  배포 후 Pages Secret 에서 제거하거나, 처음부터 배포 전용으로 분리해 노출 면을 줄인다.

---

## 6. CI / pre-commit 게이트

GitHub Actions 예:

```yaml
name: secret-scan
on: [pull_request, push]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: 20 }
      - run: npm ci
      - run: npx dok security --audit --secrets-only
```

- 실패 시 exit code `1`. 리포트가 필요하면 `--json` 출력을 아티팩트로 저장한다.
- `.env` 는 CI 에 두지 않는다. 필요한 값은 CI Secret 으로 주입한다.
- 테스트 픽스처처럼 의도된 가짜 값이 error 로 잡히면, 해당 파일을 스캔 대상에서 분리하거나
  값을 런타임 조립으로 바꿔 **실제 토큰 형태가 소스에 남지 않게** 한다.

pre-commit 훅 예 (`.git/hooks/pre-commit`):

```sh
#!/bin/sh
npx dok security --audit --secrets-only || {
  echo "시크릿이 감지되었습니다. 커밋을 중단합니다." >&2
  exit 1
}
```

> 스캐너는 **작업 트리 전체**를 본다(staged 파일만 보지 않음). 빠른 검사를 원하면
> `--secrets-only` 를 사용한다.

---

## 7. 배포 전 체크리스트

- [ ] `.gitignore` 에 `.env`, `.env.*`(`!.env.example`), `.dokkebi/`, `.dev.vars` 포함
- [ ] `dok security --audit` error 0
- [ ] `dok security --audit --secrets-only` error 0
- [ ] JWT / capability / admin password / API 토큰이 서로 다른 값
- [ ] Cloudflare API 토큰이 특정 계정·zone 으로 제한됨
- [ ] 회전 후 이전 값이 공급자 콘솔에서 revoke 됨
- [ ] `security.preset: 'production'` + `security.level: 'strict'`
