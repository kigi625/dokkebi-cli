/**
 * ADL IP 실패 누적 규칙 회귀 테스트
 *
 * 배경: 기존 `type NOT IN (...)` / `type <> 'query_fallback'` 필터는
 * db_audit, query_learned, login_ok 같은 정상/감사 이벤트까지 보안 실패로
 * 집계해 무고한 IP 를 차단했다. 세 템플릿 모두 실패 유형 양수 허용목록을
 * 사용해야 한다.
 *
 * 실행: node --test tests/adlRule.test.mjs
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import initSqlJs from 'sql.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const TEMPLATES = [
    'src/templates/worker/db.ts.tpl',
    'src/templates/worker/admin.ts.tpl',
    'src/templates/worker/admin-api.ts.tpl',
];

const FAILURE_TYPES = [
    'hmac_fail',
    'replay_attempt',
    'session_invalid',
    'sql_inject',
    'sql_blocked',
    'raw_sql_blocked',
    'query_not_registered',
    'tenant_policy_violation',
    'tenant_reject',
    'login_fail',
    'login_rate_limited',
    'attest_failed',
    'capability_denied',
    'mutation_budget',
    'panel_ip_block',
    'rate_limit',
];

const BENIGN_TYPES = [
    'db_audit',
    'query_learned',
    'tenant_injected',
    'login_ok',
    'query_fallback',
    'adl_block',
    'adl_detect',
    'authz_denied',
    'login_error',
    'attest_passed',
    'capability_issued',
];

/** 템플릿에서 `_dokkebi_security` IP 누적 SELECT SQL 을 추출한다. */
function extractRuleSql(source) {
    const m = /SELECT ip, COUNT\(\*\) as cnt FROM "_dokkebi_security"[\s\S]*?ORDER BY cnt DESC LIMIT 50/.exec(source);
    assert.ok(m, 'ADL IP 누적 규칙 SQL 을 찾지 못했습니다');
    return m[0];
}

test('ADL 규칙: 세 템플릿 모두 동일한 실패 유형 양수 허용목록을 사용한다', async () => {
    for (const rel of TEMPLATES) {
        const src = await fs.readFile(path.join(ROOT, rel), 'utf-8');
        const sql = extractRuleSql(src);

        assert.doesNotMatch(sql, /\btype\s*<>\s*'query_fallback'/, `${rel}: 기존 type <> 필터가 남아 있음`);
        assert.doesNotMatch(sql, /\btype\s+NOT\s+IN\b/i, `${rel}: 기존 NOT IN 필터가 남아 있음`);
        assert.match(sql, /\btype\s+IN\s*\(/, `${rel}: 양수 type IN 허용목록이 없음`);

        const inMatch = /type IN \(([^)]+)\)/.exec(sql);
        assert.ok(inMatch, `${rel}: type IN 목록 파싱 실패`);
        const types = [...inMatch[1].matchAll(/'([^']+)'/g)].map((x) => x[1]);
        assert.deepEqual(types, FAILURE_TYPES, `${rel}: 허용목록이 기대와 다름`);
    }
});

test('ADL 규칙 실행: 정상/감사 이벤트 5건 이상은 IP 차단 후보가 되지 않는다', async () => {
    const SQL = await initSqlJs();
    const db = new SQL.Database();
    try {
        db.run(`CREATE TABLE "_dokkebi_security" (ts TEXT, ip TEXT, type TEXT)`);

        const insert = db.prepare(`INSERT INTO "_dokkebi_security" (ts, ip, type) VALUES (datetime('now'), ?, ?)`);
        // 정상/감사 이벤트만 쌓인 IP (기존 규칙에서 오탐 발생)
        for (const type of BENIGN_TYPES) {
            insert.run(['10.0.0.1', type]);
        }
        // 실제 보안 실패 5건이 쌓인 IP
        for (const type of ['sql_blocked', 'sql_blocked', 'hmac_fail', 'login_fail', 'replay_attempt']) {
            insert.run(['10.0.0.2', type]);
        }
        // panel_ip_block / rate_limit 만 5건 이상 쌓인 IP 도 차단 후보가 되어야 함
        for (let i = 0; i < 6; i++) {
            insert.run(['10.0.0.4', i % 2 === 0 ? 'panel_ip_block' : 'rate_limit']);
        }
        // 실패 4건뿐인 IP (임계값 미만)
        for (let i = 0; i < 4; i++) insert.run(['10.0.0.3', 'hmac_fail']);
        // 빈 IP 는 제외되어야 함
        for (let i = 0; i < 6; i++) insert.run(['', 'hmac_fail']);
        insert.free();

        for (const rel of TEMPLATES) {
            const src = await fs.readFile(path.join(ROOT, rel), 'utf-8');
            const ruleSql = extractRuleSql(src);
            const stmt = db.prepare(ruleSql);
            const rows = [];
            while (stmt.step()) rows.push(stmt.getAsObject());
            stmt.free();

            assert.deepEqual(
                rows.map((r) => ({ ip: r.ip, cnt: r.cnt })),
                [{ ip: '10.0.0.4', cnt: 6 }, { ip: '10.0.0.2', cnt: 5 }],
                `${rel}: 양수 허용목록 결과가 기대와 다름`,
            );
        }
    } finally {
        db.close();
    }
});
