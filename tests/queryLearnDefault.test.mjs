/**
 * queryLearn 기본값 테스트 (프로덕션 빌드 = learn OFF, dev = learn ON).
 *
 * 실행: node --test tests/queryLearnDefault.test.mjs
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
    resolveQueryLearn,
    formatQueryLearnLog,
    QUERY_LEARN_CONFIG_KEY,
    QUERY_LEARN_ALIAS_CONFIG_KEY,
} from '../src/core/queryLearn.js';
import { generateBootstrapScript } from '../src/core/opaqueHandle.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

// ── resolveQueryLearn: 결정 규칙 ────────────────────────────────

test('기본값: 설정이 없으면 build 는 learn OFF (프로덕션 안전 기본)', () => {
    const r = resolveQueryLearn(undefined);
    assert.equal(r.enabled, false);
    assert.equal(r.reason, 'default-off');
    assert.equal(r.source, null);
    assert.equal(r.mode, 'build');
});

test('기본값: 빈 config / learn 미지정 → OFF', () => {
    assert.equal(resolveQueryLearn({}).enabled, false);
    assert.equal(resolveQueryLearn({ security: {} }).enabled, false);
    assert.equal(resolveQueryLearn({ security: { queryRegistry: {} } }).enabled, false);
});

test('기본값: dev 는 설정이 없으면 learn ON (개발 편의)', () => {
    const r = resolveQueryLearn({}, { mode: 'dev' });
    assert.equal(r.enabled, true);
    assert.equal(r.reason, 'dev-default');
    assert.equal(r.mode, 'dev');
    // 하위 호환 옵션 형태
    assert.equal(resolveQueryLearn({}, { dev: true }).enabled, true);
});

test('기본값: learn 이 truthy 가 아닌 값(문자열/숫자)이어도 OFF — true 만 opt-in', () => {
    assert.equal(resolveQueryLearn({ security: { queryRegistry: { learn: 'true' } } }).enabled, false);
    assert.equal(resolveQueryLearn({ security: { queryRegistry: { learn: 1 } } }).enabled, false);
    assert.equal(resolveQueryLearn({ security: { queryLearn: 'yes' } }).enabled, false);
});

test('opt-in: security.queryRegistry.learn === true → build ON', () => {
    const r = resolveQueryLearn({ security: { queryRegistry: { learn: true } } });
    assert.equal(r.enabled, true);
    assert.equal(r.reason, 'opt-in');
    assert.equal(r.source, QUERY_LEARN_CONFIG_KEY);
});

test('opt-in: 호환 별칭 security.queryLearn === true → ON', () => {
    const r = resolveQueryLearn({ security: { queryLearn: true } });
    assert.equal(r.enabled, true);
    assert.equal(r.reason, 'opt-in');
    assert.equal(r.source, QUERY_LEARN_ALIAS_CONFIG_KEY);
});

test('opt-out: explicit false 는 build/dev 모두 OFF (explicit-off)', () => {
    const build = resolveQueryLearn({ security: { queryRegistry: { learn: false } } });
    assert.equal(build.enabled, false);
    assert.equal(build.reason, 'explicit-off');
    assert.equal(build.source, QUERY_LEARN_CONFIG_KEY);

    const dev = resolveQueryLearn({ security: { queryRegistry: { learn: false } } }, { mode: 'dev' });
    assert.equal(dev.enabled, false);
    assert.equal(dev.reason, 'explicit-off');

    const alias = resolveQueryLearn({ security: { queryLearn: false } }, { mode: 'dev' });
    assert.equal(alias.enabled, false);
    assert.equal(alias.reason, 'explicit-off');

    // 정본 키가 false 면 별칭 true 보다 우선한다.
    const mixed = resolveQueryLearn({
        security: { queryRegistry: { learn: false }, queryLearn: true },
    });
    assert.equal(mixed.enabled, false);
    assert.equal(mixed.source, QUERY_LEARN_CONFIG_KEY);
});

test('strict 우선: build 에서 queryRegistry.strict + learn opt-in → OFF (strict-off)', () => {
    const r = resolveQueryLearn({
        queryRegistry: { strict: true },
        security: { queryRegistry: { learn: true } },
    });
    assert.equal(r.enabled, false);
    assert.equal(r.reason, 'strict-off');
    assert.equal(r.strict, true);
});

test('strict: security.queryRegistry.strict 표기도 인식', () => {
    const r = resolveQueryLearn({
        security: { queryRegistry: { strict: true, learn: true } },
    });
    assert.equal(r.enabled, false);
    assert.equal(r.reason, 'strict-off');
});

test('strict 는 dev 학습을 막지 않는다 (dev default ON)', () => {
    const r = resolveQueryLearn({ queryRegistry: { strict: true } }, { mode: 'dev' });
    assert.equal(r.enabled, true);
    assert.equal(r.reason, 'dev-default');
});

test('strict 만 켜고 learn 미지정 → OFF (default-off)', () => {
    const r = resolveQueryLearn({ queryRegistry: { strict: true } });
    assert.equal(r.enabled, false);
    assert.equal(r.reason, 'default-off');
});

test('security.level: strict 프리셋과 동시 사용 → learn OFF', () => {
    // applySecurityPreset('strict') 가 queryRegistry.strict = true 를 주입한다.
    const r = resolveQueryLearn({
        queryRegistry: { enabled: true, strict: true },
        security: { level: 'strict' },
    });
    assert.equal(r.enabled, false);
});

// ── 빌드 로그 라인 ──────────────────────────────────────────────

test('빌드 로그: OFF(기본) — production default 임을 명시', () => {
    const line = formatQueryLearnLog(resolveQueryLearn({}));
    assert.match(line, /query learn: OFF/);
    assert.match(line, /production default/);
    assert.match(line, /security\.queryRegistry\.learn: true/);
    assert.equal(line.split('\n').length, 1, '빌드 로그는 한 줄이어야 함');
});

test('빌드 로그: ON(opt-in) — 어떤 키로 켰는지 명시', () => {
    const line = formatQueryLearnLog(resolveQueryLearn({ security: { queryRegistry: { learn: true } } }));
    assert.match(line, /query learn: ON/);
    assert.match(line, /security\.queryRegistry\.learn/);
    assert.equal(line.split('\n').length, 1);
});

test('빌드 로그: explicit-off / strict 우선 사유 표기', () => {
    const off = formatQueryLearnLog(resolveQueryLearn({ security: { queryRegistry: { learn: false } } }));
    assert.match(off, /query learn: OFF/);
    assert.match(off, /explicit opt-out/);

    const strict = formatQueryLearnLog(resolveQueryLearn({
        queryRegistry: { strict: true },
        security: { queryRegistry: { learn: true } },
    }));
    assert.match(strict, /query learn: OFF/);
    assert.match(strict, /strict/);
});

// ── 부트스트랩 주입 (generateBootstrapScript) ──────────────────

function bootstrapWith(queryLearn) {
    return generateBootstrapScript({ dbType: 'd1', queryLearn });
}

test('부트스트랩: queryLearn 미지정 → __DOKKEBI_QUERY_LEARN__ = false', () => {
    const html = generateBootstrapScript({ dbType: 'd1' });
    assert.match(html, /__DOKKEBI_QUERY_LEARN__\s*=\s*false;/);
    assert.doesNotMatch(html, /__DOKKEBI_QUERY_LEARN__\s*=\s*true;/);
});

test('부트스트랩: queryLearn=false → false, true → true', () => {
    assert.match(bootstrapWith(false), /__DOKKEBI_QUERY_LEARN__\s*=\s*false;/);
    assert.match(bootstrapWith(true), /__DOKKEBI_QUERY_LEARN__\s*=\s*true;/);
});

test('부트스트랩: learn OFF 면 _debugSql 동봉/재시도 경로가 learn 플래그로 게이트됨', () => {
    const html = bootstrapWith(false);
    // 런타임 게이트 변수 + 미등록 쿼리 재시도 조건에 플래그가 포함되어야 한다.
    assert.match(html, /__DOKKEBI_QUERY_LEARN_MODE__\s*=\s*window\.__DOKKEBI_QUERY_LEARN__\s*===\s*true/);
    assert.match(html, /if \(__DOKKEBI_QUERY_LEARN_MODE__ \|\| \/\\bIN/);
    assert.match(html, /isUnregisteredQuery && __DOKKEBI_QUERY_LEARN_MODE__/);
});

// ── build.js / dev.js 배선 확인 (소스 수준 회귀 가드) ─────────────

test('build.js: learn 결정을 resolveQueryLearn 로 위임 (하드코딩 !queryStrict 제거)', () => {
    const src = fs.readFileSync(path.join(REPO_ROOT, 'src', 'commands', 'build.js'), 'utf-8');
    assert.ok(src.includes('resolveQueryLearn'), 'build.js 가 resolveQueryLearn 를 사용해야 함');
    assert.ok(
        !/const queryLearnClient = !queryStrict/.test(src),
        'build.js 의 `!queryStrict` 하드코딩이 남아 있으면 안 됨',
    );
    assert.ok(src.includes('formatQueryLearnLog'), 'build.js 가 learn 모드 로그 라인을 출력해야 함');
});

test('dev.js: dev 서버는 resolveQueryLearn mode:dev 를 사용 (기본 ON 유지)', () => {
    const src = fs.readFileSync(path.join(REPO_ROOT, 'src', 'commands', 'dev.js'), 'utf-8');
    assert.match(src, /resolveQueryLearn\(dokConfig,\s*\{\s*mode:\s*'dev'\s*\}\)/,
        'dev 경로가 resolveQueryLearn(..., { mode: \'dev\' }) 를 사용해야 함');
    // dev 기본값이 ON 이라는 계약은 helper 테스트로 검증한다.
    assert.equal(resolveQueryLearn({}, { mode: 'dev' }).enabled, true);
});
