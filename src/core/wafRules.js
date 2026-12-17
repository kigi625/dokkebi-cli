/**
 * Cloudflare WAF / Rate Limit / 이상징후 알림 규칙 생성기.
 *
 * 왜 필요한가
 *   Dokkebi 프레임워크의 요청 제한(handshake 20/분, DB 1200/분, log 600/분 등)은
 *   **아이솔레이트(isolate) 단위 인메모리 버킷**이다. 서버리스는 요청이 여러
 *   아이솔레이트에 분산되므로 (a) 분산 공격(여러 IP · 여러 리전)을 멈출 수 없고,
 *   (b) 동일 IP가 아이솔레이트를 바꿔 뚫으면 한계가 무한정 늘어난다.
 *   → 엣지(Cloudflare) 규칙이 그 보완층이다 (SECURITY.md §4.4 "Distributed DDoS").
 *
 * 무엇을 하는가
 *   buildWafRules(config, opts) → { rules, rateLimits, alerts }
 *     - rules       : Cloudflare `http_request_firewall_custom` 커스텀 규칙
 *     - rateLimits  : Cloudflare `http_ratelimit` 레이트리밋 규칙
 *     - alerts      : Logpush / Workers 기반 이상징후 알림 설정
 *
 * 원칙 (중요)
 *   엣지 규칙은 **방어 레이어 추가(depth)** 일 뿐 권위(source of truth)가 아니다.
 *   최종 권한은 서버측 SQL allowlist · Tenant Policy · Authorization Policy 이다.
 *   Origin 헤더는 공격자가 자유롭게 조작할 수 있으므로, 여기서 만든 origin 규칙은
 *   "정당하지 않은 브라우저 호출"과 "스캐너"를 걸러내는 용도이며 신원 인증 수단은 아니다.
 *
 * 순수 함수 규칙
 *   파일 시스템 · 네트워크 · 시간(clock) 접근 없음. 같은 입력 → 같은 출력(테스트 가능).
 *   라우트 자동 감지가 필요하면 detectProjectApiRoutes() 를 먼저 호출해
 *   opts.apiRoutes 로 넘길 것.
 */

import path from 'path';
import fs from 'fs/promises';

import { resolveCorsConfig } from './cors.js';

/** Dokkebi 내부 엔드포인트 경로 (worker 템플릿과 동일한 값) */
export const WAF_PATHS = Object.freeze({
    db: '/api/_dokkebi/db',
    log: '/api/_dokkebi/log',
    handshake: '/api/_dokkebi/handshake',
    login: '/api/auth/login',
});

/**
 * 기본 레이트리밋 값 — 프레임워크의 isolate 단위 기본값과 1:1 대응한다.
 *   handshake : 20/분 per IP (DOKKEBI_HANDSHAKE_RPM 기본 20)
 *   db       : 1200/분 per IP (replay.ipGate.rpm 기본 1_200)
 *   log      : 600/분 per IP  (로그 수집 워커 상수 600)
 *   login    : 10/5분 — 워커의 로그인 실패 제한(10회/5분)과 같은 축.
 *              엣지는 "성공/실패 무관 시도" 기준이라 실패 카운터보다 항상 같거나 엄격하다.
 */
export const DEFAULT_RATE_LIMITS = Object.freeze({
    handshake: Object.freeze({ requestsPerPeriod: 20, periodSeconds: 60, mitigationTimeout: 600 }),
    db: Object.freeze({ requestsPerPeriod: 1200, periodSeconds: 60, mitigationTimeout: 300 }),
    log: Object.freeze({ requestsPerPeriod: 600, periodSeconds: 60, mitigationTimeout: 300 }),
    login: Object.freeze({ requestsPerPeriod: 10, periodSeconds: 300, mitigationTimeout: 600 }),
});

/** security.level → 엣지 포스트ure. 명시적 설정이 항상 이 값을 덮어쓴다. */
const LEVEL_POSTURE = Object.freeze({
    basic: Object.freeze({
        originRules: false,
        methodRules: true,
        handshakeChallenge: false,
        heuristic: false,
        rateLimits: true,
    }),
    standard: Object.freeze({
        originRules: true,
        methodRules: true,
        handshakeChallenge: true,
        heuristic: false,
        rateLimits: true,
    }),
    strict: Object.freeze({
        originRules: true,
        methodRules: true,
        handshakeChallenge: true,
        heuristic: true,
        rateLimits: true,
    }),
});

const DEFAULT_LEVEL = 'standard';

/**
 * SQLi 탐지 휴리스틱 정규식 (RE2 — Cloudflare `matches` 연산자).
 *
 * 주의 1: 역슬래시를 쓰지 않는다. Cloudflare 표현식 문자열 리터럴의 이스케이프 처리 방식에
 *        따라 `\\s` 가 `\\s`(리터럴 백슬래시)로 전달될 수 있어, POSIX 클래스
 *        `[[:space:]]` 와 문자 클래스 `[(]` `[+]` 로 대체한다 (RE2 지원, 의미 동일).
 * 주의 2: Dokkebi DB 본문은 AES-256-GCM 으로 암호화되어 엣지에서 SQL 을 볼 수 없다.
 *        따라서 이 규칙은 URI/쿼리스트링에 실린 탐침만 잡는다 → **대체물이 아니다**.
 * 주의 3: Cloudflare `matches` 는 RE2 전체 일치(full match)이므로 부분 일치를 위해
 *        양끝에 `.*` 를 둔다. (없으면 "문자열 전체가 정확히 union select" 인 경우만 매치)
 */
const SQLI_PROBE_REGEX = '(?i).*(union([+]|[[:space:]]|%20)+(all([+]|[[:space:]]|%20)+)?select'
    + '|(^|[^a-z0-9_])or([+]|[[:space:]]|%20)+[0-9]{1,10}([+]|[[:space:]]|%20)*=([+]|[[:space:]]|%20)*[0-9]{1,10}'
    + '|sleep[(]|pg_sleep[(]|benchmark[(]|information_schema|xp_cmdshell).*';

/** Cloudflare Set 리터럴: {"a" "b"} (공백 구분, 콤마 없음) */
function _set(values) {
    return `{${values.map((v) => JSON.stringify(String(v))).join(' ')}}`;
}

/** @param {string} p */
function _pathEq(p) {
    return `(http.request.uri.path eq ${JSON.stringify(p)})`;
}

/** @param {string[]} ps */
function _pathIn(ps) {
    return `(http.request.uri.path in ${_set(ps)})`;
}

/** @param {string[]} origins */
function _originAllowed(origins) {
    return `(http.request.headers["origin"] in ${_set(origins)})`;
}

/**
 * 허용 목록에 없는 Origin 판정.
 * @param {string[]} origins
 * @param {boolean} requireOrigin — true(기본): Origin 헤더가 없으면도 차단 대상.
 *        false: 헤더가 "있지만" 목록에 없을 때만 차단 (네이티브 앱 등 비브라우저 클라이언트용)
 */
function _originNotAllowed(origins, requireOrigin) {
    const base = `(not ${_originAllowed(origins)})`;
    if (!requireOrigin) {
        return `((http.request.headers["origin"] ne "") and ${base})`;
    }
    return base;
}

/** @param {unknown} v */
function _bool(v, fallback) {
    if (v === undefined || v === null) return fallback;
    if (typeof v === 'boolean') return v;
    const s = String(v).trim().toLowerCase();
    if (['true', '1', 'yes', 'on'].includes(s)) return true;
    if (['false', '0', 'no', 'off'].includes(s)) return false;
    return fallback;
}

/**
 * @param {unknown} raw
 * @returns {string[]}
 */
function _originList(raw) {
    if (!Array.isArray(raw)) return [];
    const out = [];
    for (const v of raw) {
        const s = String(v ?? '').trim();
        if (s && !out.includes(s)) out.push(s);
    }
    return out;
}

/**
 * @param {unknown} raw
 * @returns {string[]}
 */
function _routeList(raw) {
    if (!Array.isArray(raw)) return [];
    const out = [];
    for (const v of raw) {
        const s = String(v ?? '').trim();
        if (s.startsWith('/') && !out.includes(s)) out.push(s);
    }
    return out;
}

/**
 * 레이트리밋 값 정규화 (plan 제약 반영).
 * @param {unknown} raw
 * @param {{requestsPerPeriod:number, periodSeconds:number, mitigationTimeout:number}} base
 */
function _rateLimitSpec(raw, base) {
    const src = raw && typeof raw === 'object' ? raw : {};
    const num = (v, fallback, min, max) => {
        const n = Number(v);
        if (!Number.isFinite(n)) return fallback;
        return Math.max(min, Math.min(max, Math.round(n)));
    };
    const requestsPerPeriod = num(src.requestsPerPeriod, base.requestsPerPeriod, 1, 1_000_000);
    const periodSeconds = num(src.periodSeconds, base.periodSeconds, 10, 3600);
    const mitigationTimeout = num(src.mitigationTimeout, base.mitigationTimeout, 10, 86400);
    return { requestsPerPeriod, periodSeconds, mitigationTimeout };
}

/**
 * 보안 레벨 해석 (preset: 'production' → strict).
 * @param {object} config
 * @param {string} [override]
 */
function _resolveLevel(config, override) {
    const sec = config?.security && typeof config.security === 'object' ? config.security : {};
    const raw = String(override || sec.level || '').trim().toLowerCase();
    if (raw && LEVEL_POSTURE[raw]) return raw;
    if (!raw && String(sec.preset || '').trim().toLowerCase() === 'production') return 'strict';
    return DEFAULT_LEVEL;
}

/**
 * 허용 Origin 목록 결정.
 * cors.js 의 resolveCorsConfig 를 재사용해 "워커가 실제로 비교하는 목록"과 동일하게 맞춘다.
 *
 * @param {object} config
 * @param {object} opts
 * @returns {{ origins: string[], wildcard: boolean, derived: boolean }}
 */
function _resolveOrigins(config, opts) {
    const sec = config?.security && typeof config.security === 'object' ? config.security : {};
    const wafCfg = sec.waf && typeof sec.waf === 'object' ? sec.waf : {};
    const explicit = _originList(wafCfg.allowedOrigins);
    if (explicit.length > 0) {
        return { origins: explicit, wildcard: explicit.includes('*'), derived: false };
    }
    if (Array.isArray(opts.allowedOrigins)) {
        const list = _originList(opts.allowedOrigins);
        return { origins: list, wildcard: list.includes('*'), derived: false };
    }
    const resolved = resolveCorsConfig(sec, config || {}, { projectName: opts.projectName || '' });
    const list = _originList(resolved.origins);
    return { origins: list, wildcard: list.includes('*'), derived: (resolved.derived || []).length > 0 };
}

/**
 * 프로젝트가 로그인 라우트를 정의했는지 판정.
 * @param {object} config
 * @param {object} opts
 * @param {string[]} origins
 */
function _resolveLoginRoute(config, opts, origins) {
    const sec = config?.security && typeof config.security === 'object' ? config.security : {};
    const wafCfg = sec.waf && typeof sec.waf === 'object' ? sec.waf : {};
    const loginPath = String(wafCfg.loginPath || WAF_PATHS.login).trim() || WAF_PATHS.login;

    const routes = [
        ..._routeList(opts.apiRoutes),
        ..._routeList(wafCfg.apiRoutes),
        ..._routeList(config?.apiRoutes),
    ];
    if (routes.includes(loginPath)) {
        return { loginPath, defined: true, source: 'routes' };
    }
    if (_bool(wafCfg.loginEnabled, false) === true) {
        return { loginPath, defined: true, source: 'config' };
    }
    return { loginPath, defined: false, source: 'none' };
}

/**
 * WAF 규칙 · 레이트리밋 · 알림을 생성한다.
 *
 * @param {object} config  dokkebi.config.js 내용 (loadDokkebiConfigMerged 결과)
 * @param {object} [opts]
 * @param {string} [opts.projectName]      배포 도메인/pages.dev 유도용
 * @param {string[]} [opts.allowedOrigins] CORS 허용 오리진 오버라이드
 * @param {string[]} [opts.apiRoutes]      프로젝트가 정의한 API 라우트 목록 (자동 감지 결과)
 * @param {string} [opts.securityLevel]    'basic' | 'standard' | 'strict' 오버라이드
 * @param {boolean} [opts.includeHeuristic] SQLi 휴리스틱 규칙 on/off 오버라이드
 * @returns {{ rules: object[], rateLimits: object[], alerts: object[], meta: object }}
 */
export function buildWafRules(config, opts = {}) {
    const cfg = config && typeof config === 'object' ? config : {};
    const sec = cfg.security && typeof cfg.security === 'object' ? cfg.security : {};
    const wafCfg = sec.waf && typeof sec.waf === 'object' ? sec.waf : {};
    const options = opts && typeof opts === 'object' ? opts : {};

    const level = _resolveLevel(cfg, options.securityLevel);
    const posture = LEVEL_POSTURE[level] || LEVEL_POSTURE[DEFAULT_LEVEL];
    const enabled = _bool(wafCfg.enabled, true) !== false;

    const { origins, wildcard, derived } = _resolveOrigins(cfg, options);
    const requireOrigin = _bool(wafCfg.requireOrigin, true) !== false;
    // CORS 프리플라이트(OPTIONS)는 본문/데이터 접근이 없고, 허용 Origin 에서 오는
    // 브라우저 호출의 전제 조건이다. 기본은 허용하고, same-origin 전용 배포에서는
    // security.waf.allowPreflight=false 로 OPTIONS 까지 차단할 수 있다.
    const allowPreflight = _bool(wafCfg.allowPreflight, true) !== false;
    const includeHeuristic = _bool(
        options.includeHeuristic !== undefined ? options.includeHeuristic : wafCfg.heuristic,
        posture.heuristic,
    ) !== false;

    const login = _resolveLoginRoute(cfg, options, origins);

    /** @type {object[]} */
    const rules = [];
    /** @type {object[]} */
    const rateLimits = [];
    /** @type {string[]} */
    const notes = [];

    if (!enabled) {
        notes.push('security.waf.enabled=false — 규칙을 생성하지 않았습니다.');
        return {
            rules,
            rateLimits,
            alerts: [],
            meta: {
                enabled: false,
                securityLevel: level,
                projectName: options.projectName ? String(options.projectName) : null,
                allowedOrigins: origins,
                notes,
                rulesetPhases: { custom: 'http_request_firewall_custom', rateLimit: 'http_ratelimit' },
            },
        };
    }

    const originListUsable = origins.length > 0 && !wildcard;
    if (!originListUsable) {
        notes.push(
            wildcard
                ? '허용 Origin 이 "*" 입니다 — origin allowlist 규칙을 만들지 않았습니다 (와일드카드는 목록으로 쓸 수 없음).'
                : '허용 Origin 목록이 비어 있습니다 — security.cors.allowedOrigins 또는 deploy 도메인을 설정하세요.',
        );
    } else if (requireOrigin) {
        notes.push(
            'Origin 헤더가 없는 요청도 차단합니다 (기본값). '
            + '같은 출처(same-origin) 네이티브 앱/서버 호출을 의도적으로 허용하려면 '
            + 'security.waf.requireOrigin=false 로 설정하세요 — docs/waf.md 참고.',
        );
    }

    const dbPaths = [WAF_PATHS.db];
    const logPaths = [WAF_PATHS.log];

    // ── R1. 허용 목록 밖 Origin 차단 (DB / Log 프록시) ───────────────
    if (posture.originRules && originListUsable) {
        rules.push({
            ref: 'dokkebi-block-unknown-origin',
            enabled: true,
            action: 'block',
            expression: `${_pathIn([...dbPaths, ...logPaths])} and ${_originNotAllowed(origins, requireOrigin)}`,
            description: 'Dokkebi: DB/Log 프록시 요청의 Origin 이 허용 목록에 없으면 차단 '
                + '(방어 레이어 — Origin 은 조작 가능하며 최종 권한은 SQL allowlist/Tenant/Authorization 입니다).',
            dokkebi: {
                kind: 'origin-allowlist',
                paths: [...dbPaths, ...logPaths],
                requireOrigin,
                allowedOrigins: origins,
            },
        });
    }

    // ── R2. 잘못된 메서드 차단 ───────────────────────────────────────
    if (posture.methodRules) {
        const dbLogMethods = allowPreflight ? ['POST', 'OPTIONS'] : ['POST'];
        const hsMethods = allowPreflight ? ['GET', 'POST', 'OPTIONS'] : ['GET', 'POST'];
        rules.push({
            ref: 'dokkebi-block-invalid-method',
            enabled: true,
            action: 'block',
            expression: `(${_pathIn([...dbPaths, ...logPaths])} and not (http.request.method in ${_set(dbLogMethods)}))`
                + ` or (${_pathEq(WAF_PATHS.handshake)} and not (http.request.method in ${_set(hsMethods)}))`,
            description: 'Dokkebi 내부 API 메서드 제한: db/log 는 POST 전용'
                + (allowPreflight ? ' (CORS 프리플라이트 OPTIONS 허용)' : '')
                + ', handshake 는 GET(공개키 조회)/POST(세션 생성) 전용.',
            dokkebi: {
                kind: 'method-allowlist',
                paths: [...dbPaths, ...logPaths, WAF_PATHS.handshake],
                allowedMethods: { 'db/log': dbLogMethods, handshake: hsMethods },
                allowPreflight,
            },
        });
    }

    // ── R3. 미상 Origin 핸드셰이크 → 매니지드 챌린지 ─────────────────
    if (posture.handshakeChallenge && originListUsable) {
        rules.push({
            ref: 'dokkebi-challenge-unknown-origin-handshake',
            enabled: true,
            action: 'managed_challenge',
            expression: `${_pathEq(WAF_PATHS.handshake)} and ${_originNotAllowed(origins, requireOrigin)}`,
            description: 'Dokkebi: 허용 목록 밖 Origin 의 핸드셰이크는 매니지드 챌린지 (차단 아님 — '
                + '정상 크롤러/프리뷰는 챌린지를 풀 수 있음).',
            dokkebi: {
                kind: 'handshake-challenge',
                paths: [WAF_PATHS.handshake],
                allowedOrigins: origins,
            },
        });
    }

    // ── R4. SQLi 탐침 휴리스틱 (선택, 명시적으로 "대체물 아님" 표기) ──
    if (includeHeuristic) {
        rules.push({
            ref: 'dokkebi-challenge-sqli-probe',
            enabled: true,
            action: 'managed_challenge',
            expression: `${_pathEq(WAF_PATHS.db)} and (http.request.uri.query matches ${JSON.stringify(SQLI_PROBE_REGEX)})`,
            description: '휴리스틱 — SQL 인젝션 탐침 패턴(URI/쿼리)에 매니지드 챌린지. '
                + '주의: DB 본문은 AES-256-GCM 암호화라 엣지가 SQL 을 볼 수 없고, '
                + '이 규칙은 SQL allowlist 를 대체하지 않습니다.',
            dokkebi: {
                kind: 'heuristic',
                heuristic: true,
                notAReplacementFor: ['sql-allowlist', 'tenant-policy', 'authorization-policy'],
                paths: [WAF_PATHS.db],
            },
        });
    }

    // ── 레이트리밋 (ip.src 카운팅) ─────────────────────────────────
    const rlCfg = wafCfg.rateLimits && typeof wafCfg.rateLimits === 'object' ? wafCfg.rateLimits : {};

    const pushRateLimit = (key, path, spec, extra = {}) => {
        rateLimits.push({
            ref: `dokkebi-ratelimit-${key}`,
            enabled: true,
            action: 'block',
            action_parameters: {
                // Cloudflare rate limiting rules (phase: http_ratelimit) 응답 스키마.
                response: {
                    status_code: 429,
                    content_type: 'application/json',
                    content: '{"ok":false,"error":"rate_limited","code":"EDGE_RATE_LIMIT"}',
                },
            },
            ratelimit: {
                characteristics: ['ip.src'],
                period: spec.periodSeconds,
                requests_per_period: spec.requestsPerPeriod,
                mitigation_timeout: spec.mitigationTimeout,
                counting_expression: extra.countingExpression || _pathEq(path),
            },
            description: `Dokkebi ${path} 레이트리밋 — IP 당 ${spec.requestsPerPeriod} 요청 / ${spec.periodSeconds}초, `
                + `제한 초과 시 ${spec.mitigationTimeout}초 동안 429. (프레임워크의 isolate 단위 제한을 엣지에서 보완)`,
            dokkebi: {
                kind: 'rate-limit',
                target: key,
                path,
                countingKey: 'ip.src',
                ...extra.dokkebi,
            },
        });
    };

    if (posture.rateLimits) {
        const hs = _rateLimitSpec(rlCfg.handshake, DEFAULT_RATE_LIMITS.handshake);
        pushRateLimit('handshake', WAF_PATHS.handshake, hs, {
            dokkebi: { frameworkLimit: '20/min per IP per isolate (DOKKEBI_HANDSHAKE_RPM)' },
        });

        const db = _rateLimitSpec(rlCfg.db, DEFAULT_RATE_LIMITS.db);
        pushRateLimit('db', WAF_PATHS.db, db, {
            dokkebi: { frameworkLimit: '1200/min per IP per isolate (replay.ipGate.rpm)' },
        });

        const lg = _rateLimitSpec(rlCfg.log, DEFAULT_RATE_LIMITS.log);
        pushRateLimit('log', WAF_PATHS.log, lg, {
            dokkebi: { frameworkLimit: '600/min per IP per isolate (로그 수집 워커)' },
        });

        if (login.defined) {
            const lg2 = _rateLimitSpec(rlCfg.login, DEFAULT_RATE_LIMITS.login);
            pushRateLimit('login', login.loginPath, lg2, {
                countingExpression: `${_pathEq(login.loginPath)} and http.request.method eq "POST"`,
                dokkebi: {
                    frameworkLimit: '로그인 실패 10회/5분 per IP + 10분 잠금 (워커 단위)',
                    routeSource: login.source,
                },
            });
        }
    }

    // ── 이상징후 알림 ──────────────────────────────────────────────
    const alerts = buildAlerts({ paths: [...dbPaths, ...logPaths], loginPath: login.loginPath, loginDefined: login.defined });

    return {
        rules,
        rateLimits,
        alerts,
        meta: {
            enabled: true,
            securityLevel: level,
            projectName: options.projectName ? String(options.projectName) : null,
            allowedOrigins: origins,
            originsDerived: derived,
            requireOrigin,
            allowPreflight,
            originPolicy: requireOrigin
                ? 'block-no-origin-and-unknown-origin'
                : 'block-unknown-origin-only (no-Origin 허용 — 의도적 설정)',
            heuristic: includeHeuristic,
            loginRoute: login.defined ? login.loginPath : null,
            frameworkLimits: 'isolate 단위 — 분산 공격은 엣지 규칙이 담당 (docs/waf.md)',
            rulesetPhases: {
                custom: 'http_request_firewall_custom',
                rateLimit: 'http_ratelimit',
            },
            notes,
        },
    };
}

/**
 * 알림 스니펫 (Workers 크론 + R2 로그 집계).
 * @param {{threshold403:number, threshold429:number, thresholdDb:number}} t
 */
function _alertWorkerSnippet(t) {
    return `// Cloudflare Worker — Dokkebi 엣지 이상징후 알림 (R2 Logpush 집계 → 웹훅)
// wrangler.toml:
//   name = "dokkebi-anomaly-alert"
//   main = "dokkebi-anomaly-alert.mjs"
//   compatibility_date = "2025-01-01"
//   [triggers]
//   crons = ["*/5 * * * *"]
//   [[r2_buckets]]
//   binding = "WAF_LOGS"
//   bucket_name = "dokkebi-waf-logs"
//   [vars]
//   ALERT_WEBHOOK_URL = "https://hooks.example.com/services/REPLACE_ME"
export default {
  async scheduled(controller, env, ctx) {
    const stats = await collect(env, 300); // 최근 5분
    const findings = [];
    if (stats.status403 >= ${t.threshold403}) findings.push(\`403 spike: \${stats.status403}\`);
    if (stats.status429 >= ${t.threshold429}) findings.push(\`429 spike: \${stats.status429}\`);
    if (stats.dbRequests >= ${t.thresholdDb}) findings.push(\`D1 proxy volume: \${stats.dbRequests}\`);
    if (findings.length === 0) return;
    await fetch(env.ALERT_WEBHOOK_URL, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ text: '[dokkebi] edge anomaly\\n' + findings.join('\\n') }),
    });
  },
};

async function collect(env, windowSeconds) {
  const stats = { status403: 0, status429: 0, dbRequests: 0 };
  const cutoff = Date.now() - windowSeconds * 1000;
  const list = await env.WAF_LOGS.list({ prefix: 'http' });
  for (const obj of list.objects) {
    if (obj.uploaded && obj.uploaded.getTime() < cutoff) continue;
    const body = await env.WAF_LOGS.get(obj.key);
    if (!body) continue;
    for (const line of body.text().split('\\n')) {
      if (!line.trim()) continue;
      let rec;
      try { rec = JSON.parse(line); } catch { continue; }
      const status = Number(rec.EdgeResponseStatus || 0);
      const path = String(rec.ClientRequestPath || '');
      if (status === 403) stats.status403++;
      if (status === 429) stats.status429++;
      if (path === '/api/_dokkebi/db') stats.dbRequests++;
    }
  }
  return stats;
}`;
}

/**
 * Workers Analytics(Cloudflare GraphQL) 조회 스니펫.
 *
 * 엣지 규칙이 실제로 무엇을 막았는지 사후에 집계한다. Logpush(R2)는 원본 로그 보관,
 * GraphQL 은 임계값 알림/대시보드용 집계라는 역할 차이가 있다.
 *
 * @param {'http'|'d1'} kind
 * @param {number[]} statuses
 * @returns {string}
 */
function _analyticsSnippet(kind, statuses = []) {
    if (kind === 'd1') {
        return `# Workers Analytics (GraphQL) — D1 rows read/written 급증 확인
# POST https://api.cloudflare.com/client/v4/graphql  (Authorization: Bearer <CF_API_TOKEN>)
query DokkebiD1Volume($accountTag: String!, $since: Time!, $until: Time!) {
  viewer {
    accounts(filter: { accountTag: $accountTag }) {
      d1AnalyticsAdaptiveGroups(
        limit: 100
        filter: { date_geq: $since, date_leq: $until }
        orderBy: [sum_rowsRead_DESC]
      ) {
        sum { rowsRead rowsWritten }
        dimensions { databaseId }
      }
    }
  }
}`;
    }
    const statusFilter = statuses.length > 0
        ? `edgeResponseStatus_in: [${statuses.join(', ')}], `
        : '';
    return `# Workers Analytics (GraphQL) — 내부 API 403/429 및 요청량 집계
# POST https://api.cloudflare.com/client/v4/graphql  (Authorization: Bearer <CF_API_TOKEN>)
query DokkebiEdgeAnomalies($zoneTag: String!, $since: Time!, $until: Time!) {
  viewer {
    zones(filter: { zoneTag: $zoneTag }) {
      httpRequestsAdaptiveGroups(
        limit: 100
        filter: {
          datetime_geq: $since, datetime_leq: $until,
          ${statusFilter}clientRequestPath_in: ["/api/_dokkebi/db", "/api/_dokkebi/log", "/api/_dokkebi/handshake"]
        }
        orderBy: [count_DESC]
      ) {
        count
        dimensions { clientIP clientRequestPath edgeResponseStatus }
      }
    }
  }
}`;
}

/**
 * 이상징후 알림 정의.
 * @param {{paths:string[], loginPath:string, loginDefined:boolean}} ctx
 */
export function buildAlerts(ctx = {}) {
    const paths = Array.isArray(ctx.paths) ? ctx.paths : [WAF_PATHS.db, WAF_PATHS.log];
    const loginPath = ctx.loginPath || WAF_PATHS.login;
    const loginDefined = ctx.loginDefined !== false;
    const watched = loginDefined ? [...paths, loginPath] : [...paths];
    const pathSet = _set(watched);

    return [
        {
            id: 'dokkebi-403-spike',
            name: 'Dokkebi 내부 API 403 급증 (정책 거부 폭주)',
            severity: 'high',
            description: 'Tenant Policy / Authorization Policy 가 집중적으로 거부했다는 뜻. '
                + '정상 사용자의 권한 설정 오류일 수도, 무차별 대입일 수도 있다.',
            signal: {
                type: 'logpush',
                dataset: 'http_requests',
                filter: `EdgeResponseStatus eq 403 and ClientRequestPath in ${pathSet}`,
                groupBy: ['ClientIP'],
                threshold: { windowSeconds: 300, count: 60 },
                meaning: '5분 동안 내부 API 경로에서 403 이 60건 이상',
            },
            logpush: {
                fields: ['ClientIP', 'ClientRequestPath', 'ClientRequestMethod', 'EdgeResponseStatus', 'RayID', 'UserAgent'],
                frequency: 'high',
            },
            analytics: {
                dataset: 'httpRequestsAdaptiveGroups',
                query: _analyticsSnippet('http', [403]),
                note: '필드명/데이터셋은 플랜에 따라 다를 수 있음 — Cloudflare GraphQL 스키마에서 확인.',
            },
            notify: {
                channels: ['slack', 'email', 'pagerduty'],
                worker: 'dokkebi-anomaly-alert (R2 Logpush 집계 → 웹훅)',
                snippet: _alertWorkerSnippet({ threshold403: 60, threshold429: 200, thresholdDb: 5000 }),
            },
            references: ['dokkebi-block-unknown-origin', 'dokkebi-ratelimit-db', 'dokkebi-ratelimit-login'],
        },
        {
            id: 'dokkebi-429-spike',
            name: 'Dokkebi 429 급증 (엣지 레이트리밋 적중)',
            severity: 'medium',
            description: '엣지 레이트리밋이 연속으로 동작했다는 신호. 한 IP만 터졌다면 NAT/공용 IP 오탐일 수 있고, '
                + '여러 IP에서 동시에 터지면 분산 공격이거나 사용량 폭주다.',
            signal: {
                type: 'logpush',
                dataset: 'http_requests',
                filter: 'EdgeResponseStatus eq 429',
                groupBy: ['ClientIP'],
                threshold: { windowSeconds: 300, count: 200 },
                meaning: '5분 동안 429 가 200건 이상',
            },
            logpush: {
                fields: ['ClientIP', 'ClientRequestPath', 'EdgeResponseStatus', 'RayID'],
                frequency: 'high',
            },
            analytics: {
                dataset: 'httpRequestsAdaptiveGroups',
                query: _analyticsSnippet('http', [429]),
                note: 'NAT/공용 IP 한 곳만 터지면 오탐 가능 — ClientIP 분포를 함께 본다.',
            },
            notify: {
                channels: ['slack', 'email'],
                worker: 'dokkebi-anomaly-alert',
                snippet: _alertWorkerSnippet({ threshold403: 60, threshold429: 200, thresholdDb: 5000 }),
            },
            references: ['dokkebi-ratelimit-handshake', 'dokkebi-ratelimit-db', 'dokkebi-ratelimit-log', 'dokkebi-ratelimit-login'],
        },
        {
            id: 'dokkebi-d1-volume',
            name: 'D1 쿼리 볼륨 이상 (프록시 요청 급증)',
            severity: 'medium',
            description: 'D1 프록시(/api/_dokkebi/db)로 들어온 요청이 평소보다 급증. '
                + '프레임워크는 세션 단위 예산이 있어 DB 쿼리 수가 제한되지만, 총량 급증 자체는 엣지에서 봐야 한다.',
            signal: {
                type: 'logpush',
                dataset: 'http_requests',
                filter: `ClientRequestPath eq ${JSON.stringify(WAF_PATHS.db)} and ClientRequestMethod eq "POST"`,
                groupBy: ['ClientIP'],
                threshold: { windowSeconds: 300, count: 5000 },
                meaning: '5분 동안 DB 프록시 요청 5000건 이상',
                secondary: 'Cloudflare 대시보드 D1 Analytics 의 Queries Per Minute 를 함께 확인 (엣지 요청 수 ≠ 실제 쿼리 수)',
            },
            logpush: {
                fields: ['ClientIP', 'ClientRequestPath', 'ClientRequestMethod', 'EdgeResponseStatus', 'RayID'],
                frequency: 'high',
            },
            analytics: {
                dataset: 'd1AnalyticsAdaptiveGroups',
                query: _analyticsSnippet('d1'),
                note: '엣지 프록시 요청 수(Logpush)와 실제 D1 rows read/written(GraphQL)은 다르다 — 둘을 같이 본다.',
            },
            notify: {
                channels: ['slack', 'email'],
                worker: 'dokkebi-anomaly-alert',
                snippet: _alertWorkerSnippet({ threshold403: 60, threshold429: 200, thresholdDb: 5000 }),
            },
            references: ['dokkebi-ratelimit-db'],
        },
    ];
}

/**
 * Cloudflare API 로 바로 보낼 수 있는 요청 본문으로 변환.
 * (내부 메타데이터 `dokkebi` 키는 API 스키마에 없으므로 제거)
 *
 * @param {{rules:object[], rateLimits:object[], alerts:object[], meta?:object}} waf
 * @param {object} [opts]
 * @returns {{customRuleset:object, rateLimitRuleset:object, logpush:object}}
 */
export function toRulesetPayloads(waf, opts = {}) {
    const w = waf && typeof waf === 'object' ? waf : { rules: [], rateLimits: [], alerts: [] };
    const strip = (rule) => {
        const out = { ...rule };
        delete out.dokkebi;
        return out;
    };
    return {
        customRuleset: {
            name: opts.customRulesetName || 'dokkebi-waf-custom',
            kind: 'zone',
            phase: 'http_request_firewall_custom',
            rules: (w.rules || []).map(strip),
        },
        rateLimitRuleset: {
            name: opts.rateLimitRulesetName || 'dokkebi-waf-ratelimit',
            kind: 'zone',
            phase: 'http_ratelimit',
            rules: (w.rateLimits || []).map(strip),
        },
        logpush: buildLogpushJob(w, opts),
    };
}

/**
 * 배포/보관용 직렬화 (안정적 키 순서).
 * `toRulesetPayloads`(Cloudflare API 본문) + alerts + meta 를 하나의 JSON 문서로 묶는다.
 * 같은 입력이면 항상 같은 문자열을 반환한다 (테스트/템플릿 재생성용).
 *
 * @param {{rules:object[], rateLimits:object[], alerts:object[], meta?:object}} waf
 * @param {object} [opts] toRulesetPayloads 와 동일한 옵션
 * @returns {string}
 */
export function serializeWafRules(waf, opts = {}) {
    const w = waf && typeof waf === 'object' ? waf : { rules: [], rateLimits: [], alerts: [], meta: {} };
    const payloads = toRulesetPayloads(w, opts);
    return JSON.stringify({
        generatedBy: 'dokkebi-cli/wafRules',
        meta: w.meta || {},
        customRuleset: payloads.customRuleset,
        rateLimitRuleset: payloads.rateLimitRuleset,
        logpush: payloads.logpush,
        alerts: w.alerts || [],
    }, null, 2) + '\n';
}

/**
 * Logpush 작업 정의 (R2 목적지).
 * @param {object} waf
 * @param {object} [opts]
 */
export function buildLogpushJob(waf, opts = {}) {
    const w = waf && typeof waf === 'object' ? waf : {};
    const paths = [
        WAF_PATHS.db,
        WAF_PATHS.log,
        WAF_PATHS.handshake,
        ...(w.meta?.loginRoute ? [w.meta.loginRoute] : []),
    ];
    return {
        name: opts.logpushName || 'dokkebi-waf-http',
        logpull_options: {
            dataset: 'http_requests',
            fields: [
                'ClientIP',
                'ClientRequestHTTPHost',
                'ClientRequestPath',
                'ClientRequestMethod',
                'EdgeResponseStatus',
                'EdgeTimestamp',
                'RayID',
                'UserAgent',
            ],
            frequency: 'high',
            max_upload_bytes: 5_000_000,
            max_upload_records: 1000,
            max_upload_interval_seconds: 30,
        },
        destination_configs: [
            {
                type: 'r2_bucket',
                r2_bucket: {
                    name: opts.logBucket || 'dokkebi-waf-logs',
                    path: opts.logPath || 'http',
                    format: 'ndjson',
                },
            },
        ],
        _dokkebi: {
            watchedPaths: paths,
            note: 'Logpush 는 유료 플랜(Pro 이상) 필요 — 없으면 Workers Logs / 보안 이벤트에서 대체 확인.',
        },
    };
}

/**
 * 적용 명령어(curl) 목록.
 * @param {{customRuleset:object, rateLimitRuleset:object, logpush:object}} payloads
 * @param {object} [opts]
 * @returns {string[]}
 */
export function renderApplyCommands(payloads, opts = {}) {
    const zoneId = opts.zoneId || '<ZONE_ID>';
    const accountId = opts.accountId || '<ACCOUNT_ID>';
    const token = opts.apiToken || '<CF_API_TOKEN>';
    const base = 'https://api.cloudflare.com/client/v4';
    const cmds = [];

    cmds.push('# 1) 커스텀 WAF 룰 세트 (phase: http_request_firewall_custom)');
    cmds.push(`curl -sS -X POST "${base}/zones/${zoneId}/rulesets" \\`);
    cmds.push('  -H "Authorization: Bearer ' + token + '" \\');
    cmds.push('  -H "Content-Type: application/json" \\');
    cmds.push(`  --data @${opts.customRulesetFile || 'dokkebi-custom-ruleset.json'}`);
    cmds.push('');
    cmds.push('# 2) 레이트리밋 룰 세트 (phase: http_ratelimit)');
    cmds.push(`curl -sS -X POST "${base}/zones/${zoneId}/rulesets" \\`);
    cmds.push('  -H "Authorization: Bearer ' + token + '" \\');
    cmds.push('  -H "Content-Type: application/json" \\');
    cmds.push(`  --data @${opts.rateLimitRulesetFile || 'dokkebi-ratelimit-ruleset.json'}`);
    cmds.push('');
    cmds.push('# 3) Logpush (R2) — 알림용 로그 수집');
    cmds.push(`curl -sS -X POST "${base}/accounts/${accountId}/logs/control/pushes" \\`);
    cmds.push('  -H "Authorization: Bearer ' + token + '" \\');
    cmds.push('  -H "Content-Type: application/json" \\');
    cmds.push(`  --data @${opts.logpushFile || 'dokkebi-logpush.json'}`);
    cmds.push('');
    cmds.push('# 4) 확인');
    cmds.push(`curl -sS "${base}/zones/${zoneId}/rulesets" -H "Authorization: Bearer ${token}"`);
    return cmds;
}

/**
 * 컨트롤러 소스에서 API 라우트 경로를 추출한다 (순수 함수).
 * @param {string} source
 * @returns {string[]}
 */
export function scanApiRoutes(source) {
    const text = String(source || '');
    const out = [];
    const re = /router\s*\.\s*(?:get|post|put|patch|delete)\s*\(\s*['"`]([^'"`]+)['"`]/g;
    let m;
    while ((m = re.exec(text)) !== null) {
        const p = m[1].trim();
        if (p.startsWith('/') && !out.includes(p)) out.push(p);
    }
    return out;
}

/**
 * 프로젝트 백엔드에서 API 라우트를 자동 감지한다.
 * buildWafRules 는 동기·순수 함수이므로, 호출 측에서 이 함수를 먼저 돌려
 * opts.apiRoutes 로 넘긴다.
 *
 * @param {string} rootDir
 * @returns {Promise<string[]>}
 */
export async function detectProjectApiRoutes(rootDir) {
    const root = String(rootDir || '');
    if (!root) return [];
    const candidates = [
        path.join(root, 'backend'),
        path.join(root, 'src', 'backend'),
        path.join(root, 'worker', 'api'),
    ];
    /** @type {string[]} */
    const files = [];
    const walk = async (dir) => {
        let entries;
        try {
            entries = await fs.readdir(dir, { withFileTypes: true });
        } catch {
            return;
        }
        for (const e of entries) {
            if (e.name === 'node_modules' || e.name.startsWith('.')) continue;
            const p = path.join(dir, e.name);
            if (e.isDirectory()) await walk(p);
            else if (/\.(ts|js|mjs)$/.test(e.name)) files.push(p);
        }
    };
    for (const c of candidates) await walk(c);

    const routes = new Set();
    for (const f of files) {
        let text = '';
        try {
            text = await fs.readFile(f, 'utf-8');
        } catch {
            continue;
        }
        for (const p of scanApiRoutes(text)) routes.add(p);
    }
    return [...routes].sort();
}

/**
 * 운영자용 요약 (CLI 출력용).
 * @param {{rules:object[], rateLimits:object[], alerts:object[], meta?:object}} waf
 * @returns {string}
 */
export function summarizeWaf(waf) {
    const w = waf && typeof waf === 'object' ? waf : {};
    const meta = w.meta || {};
    const lines = [];
    lines.push(`보안 레벨: ${meta.securityLevel || '-'}`);
    lines.push(`허용 Origin: ${(meta.allowedOrigins || []).join(', ') || '(없음)'}`);
    lines.push(`커스텀 규칙 ${(w.rules || []).length}개 · 레이트리밋 ${(w.rateLimits || []).length}개 · 알림 ${(w.alerts || []).length}개`);
    for (const r of w.rules || []) {
        lines.push(`  - [${r.action}] ${r.ref}`);
    }
    for (const r of w.rateLimits || []) {
        const rl = r.ratelimit || {};
        lines.push(`  - [limit] ${r.ref}: ${rl.requests_per_period}/${rl.period}s per IP (mitigation ${rl.mitigation_timeout}s)`);
    }
    for (const n of meta.notes || []) {
        lines.push(`  ! ${n}`);
    }
    return lines.join('\n');
}
