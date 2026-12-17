import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import url from 'node:url';

import {
    buildWafRules,
    buildAlerts,
    toRulesetPayloads,
    serializeWafRules,
    summarizeWaf,
    scanApiRoutes,
    WAF_PATHS,
    DEFAULT_RATE_LIMITS,
} from '../src/core/wafRules.js';

const __dirname = path.dirname(url.fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

/** @param {object[]} rules @param {string} ref */
function findRule(rules, ref) {
    return rules.find((r) => r.ref === ref);
}

/** @param {object[]} limits @param {string} ref */
function findLimit(limits, ref) {
    return limits.find((r) => r.ref === ref);
}

const CORS_CONFIG = {
    security: {
        level: 'strict',
        cors: { allowedOrigins: ['https://app.example.com', 'https://admin.example.com'] },
        waf: { loginEnabled: true },
    },
};

// ── Origin allowlist ────────────────────────────────────────────────

test('WAF: security.cors.allowedOrigins 로 DB/Log Origin 차단 규칙을 만든다', () => {
    const waf = buildWafRules(CORS_CONFIG);
    const rule = findRule(waf.rules, 'dokkebi-block-unknown-origin');

    assert.ok(rule, 'origin 규칙이 있어야 한다');
    assert.equal(rule.action, 'block');
    assert.ok(rule.expression.includes('http.request.uri.path in'));
    assert.ok(rule.expression.includes(WAF_PATHS.db));
    assert.ok(rule.expression.includes(WAF_PATHS.log));
    assert.ok(rule.expression.includes('http.request.headers["origin"] in'));
    assert.ok(rule.expression.includes('"https://app.example.com"'));
    assert.ok(rule.expression.includes('"https://admin.example.com"'));
    assert.deepEqual(waf.meta.allowedOrigins, [
        'https://app.example.com',
        'https://admin.example.com',
    ]);
    assert.equal(waf.meta.originsDerived, false);
    assert.equal(waf.meta.requireOrigin, true);
});

test('WAF: CORS 목록이 비어 있으면 deploy 도메인에서 유도한다', () => {
    const waf = buildWafRules({
        security: { level: 'standard' },
        deploy: { cloudflarePages: { domain: 'app.example.com' } },
    }, { projectName: 'my-app' });

    assert.deepEqual(waf.meta.allowedOrigins, [
        'https://app.example.com',
        'https://my-app.pages.dev',
    ]);
    assert.equal(waf.meta.originsDerived, true);
    assert.ok(findRule(waf.rules, 'dokkebi-block-unknown-origin'));
    assert.equal(waf.meta.projectName, 'my-app');
});

test('WAF: security.waf.allowedOrigins 는 CORS 목록보다 우선한다', () => {
    const waf = buildWafRules({
        security: {
            level: 'strict',
            cors: { allowedOrigins: ['https://app.example.com', 'https://legacy.example.com'] },
            waf: { allowedOrigins: ['https://app.example.com'] },
        },
    });

    assert.deepEqual(waf.meta.allowedOrigins, ['https://app.example.com']);
    const expr = findRule(waf.rules, 'dokkebi-block-unknown-origin').expression;
    assert.ok(expr.includes('https://app.example.com'));
    assert.ok(!expr.includes('legacy.example.com'));
});

test('WAF: 허용 Origin 이 "*" 이면 Origin 규칙을 만들지 않고 경고를 남긴다', () => {
    const waf = buildWafRules({
        security: { level: 'strict', cors: { allowedOrigins: ['*'] } },
    });

    assert.equal(findRule(waf.rules, 'dokkebi-block-unknown-origin'), undefined);
    assert.equal(findRule(waf.rules, 'dokkebi-challenge-unknown-origin-handshake'), undefined);
    assert.equal(waf.meta.allowedOrigins.includes('*'), true);
    assert.ok(waf.meta.notes.some((n) => n.includes('"*"')));
    // 와일드카드여도 메서드/레이트리밋/알림은 유지된다
    assert.ok(findRule(waf.rules, 'dokkebi-block-invalid-method'));
    assert.ok(waf.rateLimits.length > 0);
});

test('WAF: 허용 Origin 목록이 비어 있으면 Origin 규칙 없이 경고한다', () => {
    const waf = buildWafRules({
        security: { level: 'strict', cors: { auto: false, allowedOrigins: [] } },
    });

    assert.equal(findRule(waf.rules, 'dokkebi-block-unknown-origin'), undefined);
    assert.ok(waf.meta.notes.some((n) => n.includes('비어 있습니다')));
});

test('WAF: requireOrigin 기본값은 Origin 없는 요청도 차단 대상으로 둔다', () => {
    const waf = buildWafRules(CORS_CONFIG);
    const expr = findRule(waf.rules, 'dokkebi-block-unknown-origin').expression;
    assert.ok(expr.includes('(not (http.request.headers["origin"] in'));
    assert.equal(waf.meta.originPolicy, 'block-no-origin-and-unknown-origin');
    assert.ok(waf.meta.notes.some((n) => n.includes('requireOrigin=false')));
});

test('WAF: requireOrigin=false 는 헤더가 있을 때만 차단한다', () => {
    const waf = buildWafRules({
        ...CORS_CONFIG,
        security: { ...CORS_CONFIG.security, waf: { ...CORS_CONFIG.security.waf, requireOrigin: false } },
    });
    const expr = findRule(waf.rules, 'dokkebi-block-unknown-origin').expression;

    assert.ok(expr.includes('http.request.headers["origin"] ne ""'));
    assert.equal(waf.meta.requireOrigin, false);
    assert.equal(waf.meta.originPolicy, 'block-unknown-origin-only (no-Origin 허용 — 의도적 설정)');
});

// ── Method rules ────────────────────────────────────────────────────

test('WAF: db/log 는 POST, handshake 는 GET/POST 만 허용한다 (프리플라이트 포함)', () => {
    const waf = buildWafRules(CORS_CONFIG);
    const rule = findRule(waf.rules, 'dokkebi-block-invalid-method');

    assert.ok(rule);
    assert.equal(rule.action, 'block');
    assert.ok(rule.expression.includes('not (http.request.method in {"POST" "OPTIONS"})'));
    assert.ok(rule.expression.includes('not (http.request.method in {"GET" "POST" "OPTIONS"})'));
    assert.ok(rule.expression.includes(WAF_PATHS.db));
    assert.ok(rule.expression.includes(WAF_PATHS.log));
    assert.ok(rule.expression.includes(WAF_PATHS.handshake));
});

test('WAF: allowPreflight=false 면 OPTIONS 까지 차단한다', () => {
    const waf = buildWafRules({
        ...CORS_CONFIG,
        security: { ...CORS_CONFIG.security, waf: { ...CORS_CONFIG.security.waf, allowPreflight: false } },
    });
    const rule = findRule(waf.rules, 'dokkebi-block-invalid-method');

    assert.equal(waf.meta.allowPreflight, false);
    assert.ok(rule.expression.includes('not (http.request.method in {"POST"})'));
    assert.ok(!rule.expression.includes('"OPTIONS"'));
    assert.deepEqual(rule.dokkebi.allowedMethods['db/log'], ['POST']);
});

// ── Challenge rules ─────────────────────────────────────────────────

test('WAF: 미상 Origin handshake 는 매니지드 챌린지 (차단 아님)', () => {
    const waf = buildWafRules(CORS_CONFIG);
    const rule = findRule(waf.rules, 'dokkebi-challenge-unknown-origin-handshake');

    assert.ok(rule);
    assert.equal(rule.action, 'managed_challenge');
    assert.ok(rule.expression.includes(WAF_PATHS.handshake));
});

test('WAF: SQLi 휴리스틱은 strict 에서만 기본 활성이고 대체물이 아님을 명시한다', () => {
    const strict = buildWafRules(CORS_CONFIG);
    const rule = findRule(strict.rules, 'dokkebi-challenge-sqli-probe');
    assert.ok(rule);
    assert.equal(rule.action, 'managed_challenge');
    assert.ok(rule.expression.includes('http.request.uri.query matches'));
    assert.ok(rule.expression.includes('(?i).*'), 'RE2 full-match — 부분 일치용 .* 필요');
    assert.equal(rule.dokkebi.heuristic, true);
    assert.ok(rule.dokkebi.notAReplacementFor.includes('sql-allowlist'));
    assert.ok(rule.description.includes('대체하지 않습니다'));

    const standard = buildWafRules({
        ...CORS_CONFIG,
        security: { ...CORS_CONFIG.security, level: 'standard' },
    });
    assert.equal(findRule(standard.rules, 'dokkebi-challenge-sqli-probe'), undefined);

    const forced = buildWafRules({
        ...CORS_CONFIG,
        security: { ...CORS_CONFIG.security, level: 'basic' },
    }, { includeHeuristic: true });
    assert.ok(findRule(forced.rules, 'dokkebi-challenge-sqli-probe'));
});

// ── Rate limits ─────────────────────────────────────────────────────

test('WAF: IP 기준 레이트리밋 4종과 기본 수치', () => {
    const waf = buildWafRules(CORS_CONFIG);
    const expected = {
        handshake: [20, 60],
        db: [1200, 60],
        log: [600, 60],
        login: [10, 300],
    };

    assert.equal(waf.rateLimits.length, 4);
    for (const [key, [count, period]] of Object.entries(expected)) {
        const limit = findLimit(waf.rateLimits, `dokkebi-ratelimit-${key}`);
        assert.ok(limit, `${key} 레이트리밋`);
        assert.deepEqual(limit.ratelimit.characteristics, ['ip.src']);
        assert.equal(limit.ratelimit.requests_per_period, count);
        assert.equal(limit.ratelimit.period, period);
        assert.equal(limit.action, 'block');
        assert.equal(limit.action_parameters.response.status_code, 429);
        assert.ok(limit.dokkebi.frameworkLimit.includes('isolate') || key === 'login');
    }

    assert.equal(DEFAULT_RATE_LIMITS.login.requestsPerPeriod, 10);
    assert.equal(DEFAULT_RATE_LIMITS.login.periodSeconds, 300);
});

test('WAF: 로그인 레이트리밋은 POST 만 세고, 라우트 미정의 시 생성하지 않는다', () => {
    const waf = buildWafRules(CORS_CONFIG);
    const login = findLimit(waf.rateLimits, 'dokkebi-ratelimit-login');
    assert.ok(login.ratelimit.counting_expression.includes('http.request.method eq "POST"'));

    const noLogin = buildWafRules({
        security: { level: 'strict', cors: { allowedOrigins: ['https://app.example.com'] } },
    });
    assert.equal(findLimit(noLogin.rateLimits, 'dokkebi-ratelimit-login'), undefined);
    assert.equal(noLogin.meta.loginRoute, null);

    const viaRoutes = buildWafRules({
        security: { level: 'strict', cors: { allowedOrigins: ['https://app.example.com'] } },
    }, { apiRoutes: ['/api/auth/login'] });
    assert.ok(findLimit(viaRoutes.rateLimits, 'dokkebi-ratelimit-login'));
    assert.equal(viaRoutes.meta.loginRoute, '/api/auth/login');
});

test('WAF: 레이트리밋 수치를 설정으로 덮어쓸 수 있다', () => {
    const waf = buildWafRules({
        ...CORS_CONFIG,
        security: {
            ...CORS_CONFIG.security,
            waf: {
                ...CORS_CONFIG.security.waf,
                rateLimits: { handshake: { requestsPerPeriod: 5, periodSeconds: 120 } },
            },
        },
    });
    const hs = findLimit(waf.rateLimits, 'dokkebi-ratelimit-handshake');
    assert.equal(hs.ratelimit.requests_per_period, 5);
    assert.equal(hs.ratelimit.period, 120);
    // 지정하지 않은 값은 기본값 유지
    assert.equal(hs.ratelimit.mitigation_timeout, DEFAULT_RATE_LIMITS.handshake.mitigationTimeout);
});

test('WAF: basic 레벨은 Origin/휴리스틱 없이 메서드/레이트리밋만 만든다', () => {
    const waf = buildWafRules({
        security: { level: 'basic', cors: { allowedOrigins: ['https://app.example.com'] } },
    });
    assert.equal(findRule(waf.rules, 'dokkebi-block-unknown-origin'), undefined);
    assert.equal(findRule(waf.rules, 'dokkebi-challenge-sqli-probe'), undefined);
    assert.ok(findRule(waf.rules, 'dokkebi-block-invalid-method'));
    // 레이트리밋은 최소 방어선이라 basic 에서도 유지된다 (handshake/db/log)
    assert.equal(waf.rateLimits.length, 3);
});

// ── Alerts ──────────────────────────────────────────────────────────

test('WAF: 403/429/D1 볼륨 알림이 Logpush + Analytics 스니펫과 함께 생성된다', () => {
    const waf = buildWafRules(CORS_CONFIG);
    const ids = waf.alerts.map((a) => a.id);

    assert.deepEqual(ids, ['dokkebi-403-spike', 'dokkebi-429-spike', 'dokkebi-d1-volume']);
    for (const alert of waf.alerts) {
        assert.ok(alert.name);
        assert.ok(alert.description);
        assert.equal(alert.signal.type, 'logpush');
        assert.ok(Array.isArray(alert.logpush.fields) && alert.logpush.fields.length > 0);
        assert.ok(alert.analytics.query.startsWith('#') || alert.analytics.query.startsWith('query'));
        assert.ok(alert.notify.channels.length > 0);
        assert.ok(alert.notify.snippet.includes('scheduled'));
    }

    const d1 = waf.alerts.find((a) => a.id === 'dokkebi-d1-volume');
    assert.equal(d1.analytics.dataset, 'd1AnalyticsAdaptiveGroups');
    assert.ok(d1.analytics.query.includes('rowsRead'));
    assert.ok(d1.analytics.query.includes('rowsWritten'));
    assert.ok(d1.signal.filter.includes(WAF_PATHS.db));
});

test('WAF: buildAlerts 는 로그인 라우트 정의 여부를 반영한다', () => {
    const withLogin = buildAlerts({ paths: [WAF_PATHS.db, WAF_PATHS.log], loginDefined: true });
    const without = buildAlerts({ paths: [WAF_PATHS.db, WAF_PATHS.log], loginDefined: false });
    assert.equal(withLogin.length, 3);
    assert.equal(without.length, 3);
    assert.ok(withLogin[1].references.includes('dokkebi-ratelimit-login'));
});

// ── Serialization ───────────────────────────────────────────────────

test('WAF: 같은 입력은 같은 JSON 을 만든다 (안정적 직렬화)', () => {
    const a = buildWafRules(CORS_CONFIG, { projectName: 'my-app' });
    const b = buildWafRules(CORS_CONFIG, { projectName: 'my-app' });

    assert.equal(JSON.stringify(a), JSON.stringify(b));
    assert.equal(serializeWafRules(a), serializeWafRules(b));
    assert.deepEqual(JSON.parse(serializeWafRules(a)), JSON.parse(serializeWafRules(b)));
});

test('WAF: toRulesetPayloads 는 내부 dokkebi 메타를 제거하고 API 스키마만 남긴다', () => {
    const waf = buildWafRules(CORS_CONFIG);
    const payloads = toRulesetPayloads(waf);

    assert.equal(payloads.customRuleset.phase, 'http_request_firewall_custom');
    assert.equal(payloads.rateLimitRuleset.phase, 'http_ratelimit');
    assert.ok(payloads.customRuleset.rules.length > 0);
    for (const rule of [...payloads.customRuleset.rules, ...payloads.rateLimitRuleset.rules]) {
        assert.equal(rule.dokkebi, undefined, `${rule.ref} 의 dokkebi 키는 제거되어야 한다`);
    }
    assert.ok(payloads.logpush.logpull_options.fields.includes('ClientIP'));
    assert.ok(payloads.logpush.destination_configs[0].r2_bucket.name);

    const doc = JSON.parse(serializeWafRules(waf));
    assert.equal(doc.generatedBy, 'dokkebi-cli/wafRules');
    assert.equal(doc.alerts.length, 3);
    assert.equal(doc.meta.allowedOrigins[0], 'https://app.example.com');
});

test('WAF: enabled=false 면 아무 규칙도 만들지 않는다', () => {
    const waf = buildWafRules({
        security: { level: 'strict', waf: { enabled: false } },
    });
    assert.deepEqual(waf.rules, []);
    assert.deepEqual(waf.rateLimits, []);
    assert.deepEqual(waf.alerts, []);
    assert.equal(waf.meta.enabled, false);
    assert.ok(waf.meta.notes.some((n) => n.includes('enabled=false')));
});

// ── Template artifact ───────────────────────────────────────────────

test('WAF: templates/waf/dokkebi-waf-rules.json 은 유효한 예제 산출물이다', () => {
    const file = path.join(ROOT, 'templates', 'waf', 'dokkebi-waf-rules.json');
    const raw = fs.readFileSync(file, 'utf-8');
    const doc = JSON.parse(raw);

    assert.equal(doc.generatedBy, 'dokkebi-cli/wafRules');
    assert.equal(doc.meta.projectName, 'my-dokkebi-app');
    assert.deepEqual(doc.meta.allowedOrigins, ['https://app.example.com', 'https://admin.example.com']);

    for (const rule of doc.customRuleset.rules) {
        assert.ok(rule.ref, '모든 규칙에 ref');
        assert.ok(rule.description && rule.description.length > 10, `${rule.ref} 에 description`);
    }
    assert.equal(doc.rateLimitRuleset.rules.length, 4);
    assert.equal(doc.alerts.length, 3);

    // 템플릿은 문서에 적힌 샘플 설정으로 재생성한 결과와 일치해야 한다
    const sampleConfig = {
        security: {
            level: 'strict',
            cors: { allowedOrigins: ['https://app.example.com', 'https://admin.example.com'] },
            waf: { loginEnabled: true },
        },
        deploy: { cloudflarePages: { domain: 'app.example.com' } },
    };
    const regenerated = serializeWafRules(
        buildWafRules(sampleConfig, { projectName: 'my-dokkebi-app' }),
    );
    assert.deepEqual(doc, JSON.parse(regenerated));
});

// ── Misc / helpers ──────────────────────────────────────────────────

test('WAF: summarizeWaf 는 규칙/레이트리밋/알림 수를 요약한다', () => {
    const text = summarizeWaf(buildWafRules(CORS_CONFIG));
    assert.ok(text.includes('커스텀 규칙 4개'));
    assert.ok(text.includes('레이트리밋 4개'));
    assert.ok(text.includes('알림 3개'));
    assert.ok(text.includes('dokkebi-block-unknown-origin'));
});

test('WAF: scanApiRoutes 는 router.METHOD 경로만 추출한다', () => {
    const routes = scanApiRoutes(`
        router.get('/api/a', h);
        router.post("/api/auth/login", h);
        router.delete(\`/api/b/:id\`, h);
        const x = '/api/not-a-route';
    `);
    assert.deepEqual(routes, ['/api/a', '/api/auth/login', '/api/b/:id']);
});
