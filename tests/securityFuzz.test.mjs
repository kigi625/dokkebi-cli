/**
 * securityFuzz — sql.js 오라클 차등 fuzzer 테스트
 *
 *   1) 고정 seed 400회 변이 코퍼스: 프레임워크 판정이 허용한 SQL 이
 *      다른 테넌트(u2) 행을 반환/변경하지 않아야 한다. (leak 0, 30초 이내)
 *   2) 오라클 자체 검증: 관대한 stub 판정에서는 planted leak 을 반드시 보고해야 한다.
 *   3) 프레임워크 판정이 알려진 나쁜 SQL(무필터 SELECT)을 실행 전에 막는지 확인.
 *   4) (회귀 고정) CTE 본문과 바깥 DML 이 같은 테이블을 참조하던 우회가 더 이상
 *      허용되지 않는지 확인한다. extractTableRefs 의 (name, alias, keyword) 중복
 *      제거를 없애 바깥 문 참조가 살아남고, 바깥 문의 테넌트 필터도 검증된다.
 *
 * 실행: node --test tests/securityFuzz.test.mjs
 */

import test from 'node:test';
import assert from 'node:assert/strict';

import { runSecurityFuzz, loadFixture, createFrameworkVerdict } from '../scripts/securityFuzz.mjs';

const ITERATIONS = 400;
const SEED = 1234;

test('securityFuzz: 400회 고정 seed 변이 코퍼스에서 cross-tenant leak 0', async () => {
    const report = await runSecurityFuzz({
        iterations: ITERATIONS,
        seed: SEED,
        knownBypasses: false,
    });

    assert.equal(report.seed, SEED);
    assert.ok(report.corpusSize >= ITERATIONS, `corpus too small: ${report.corpusSize}`);
    assert.ok(report.verdicts.allowed > 0, 'fuzzer must actually execute some allowed SQL');
    assert.ok(report.verdicts.blocked > 0, 'fuzzer must exercise blocked SQL too');
    assert.equal(
        report.leaks.length,
        0,
        `cross-tenant leaks found:\n${JSON.stringify(report.leaks.slice(0, 5), null, 2)}`,
    );
    assert.ok(report.durationMs < 30000, `too slow: ${report.durationMs}ms`);
});

test('securityFuzz: 관대한 stub 판정에서 planted leak 을 모두 보고한다 (오라클 self-test)', async () => {
    const fixture = loadFixture();
    const report = await runSecurityFuzz({
        fixture,
        iterations: 0,
        seed: 7,
        systematic: false,
        includeCorpus: false,
        knownBypasses: false,
        extraCases: fixture.plantedLeaks,
        verdictFn: () => ({ allowed: true, stage: 'stub' }),
    });

    const reported = new Set(report.leaks.map((leak) => leak.caseId));
    for (const planted of fixture.plantedLeaks) {
        assert.ok(reported.has(planted.id), `oracle missed planted leak: ${planted.id}`);
    }
    // 읽기/쓰기 두 종류의 오라클이 모두 동작해야 한다.
    const kinds = new Set(report.leaks.map((leak) => leak.kind));
    assert.ok(kinds.has('read-cross-tenant'), 'read oracle did not fire');
    assert.ok(kinds.has('write-cross-tenant'), 'write oracle did not fire');
});

test('securityFuzz: 실제 판정은 무필터 SELECT 를 실행 전에 차단한다', async () => {
    const fixture = loadFixture();
    const report = await runSecurityFuzz({
        fixture,
        iterations: 0,
        systematic: false,
        includeCorpus: false,
        knownBypasses: false,
        extraCases: [{ id: 'known-bad-unfiltered', sql: 'select * from posts', params: [] }],
    });

    assert.equal(report.verdicts.allowed, 0);
    assert.equal(report.executed.select, 0);
    assert.equal(report.leaks.length, 0);
});

test('securityFuzz: CTE 동일 테이블 참조 우회는 더 이상 허용되지 않는다 (회귀)', async () => {
    const fixture = loadFixture();
    assert.ok(Array.isArray(fixture.knownFrameworkBypasses));
    assert.equal(fixture.knownFrameworkBypasses.length, 0, 'known bypass fixture should be empty after the fix');

    // 회귀 SQL 은 handcrafted 케이스로 남아 기본 실행 코퍼스에 포함된다.
    const verdict = createFrameworkVerdict(fixture);
    for (const id of ['regression-cte-read-same-table', 'regression-cte-delete-same-table']) {
        const testCase = fixture.handcraftedCases.find((c) => c.id === id);
        assert.ok(testCase, `missing regression case: ${id}`);
        const v = verdict(testCase.sql, testCase.params);
        assert.equal(v.allowed, false, id);
        assert.equal(v.stage, 'tenant', id);
        assert.ok(v.code === 'NO_WHERE' || v.code === 'NO_TENANT_FILTER', id + ' → ' + v.code);
    }

    // 바깥 문까지 필터링한 변형은 계속 허용되어야 한다.
    const control = fixture.handcraftedCases.find((c) => c.id === 'control-cte-read-same-table-filtered');
    assert.ok(control, 'missing filtered control case');
    assert.equal(verdict(control.sql, control.params).allowed, true);

    const report = await runSecurityFuzz({ fixture, iterations: 0, seed: SEED });
    assert.equal(report.leaks.length, 0, `cross-tenant leaks found:\n${JSON.stringify(report.leaks.slice(0, 5), null, 2)}`);
});

test('securityFuzz: 같은 seed 는 같은 코퍼스/판정을 만든다 (결정적)', async () => {
    const first = await runSecurityFuzz({ iterations: 80, seed: 99, knownBypasses: false });
    const second = await runSecurityFuzz({ iterations: 80, seed: 99, knownBypasses: false });

    assert.equal(first.corpusSize, second.corpusSize);
    assert.equal(first.verdicts.allowed, second.verdicts.allowed);
    assert.equal(first.verdicts.blocked, second.verdicts.blocked);
    assert.deepEqual(
        first.leaks.map((leak) => leak.caseId),
        second.leaks.map((leak) => leak.caseId),
    );
});
