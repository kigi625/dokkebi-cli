/**
 * 워커(Cloudflare 런타임) ↔ 코어(CLI) 보안 판단 동등성 테스트
 *
 *   src/core/** 의 순수 JS 구현과, 배포되는 워커(src/templates/worker/db.ts.tpl)
 *   의 인라인 복사본이 **같은 SQL 에 대해 같은 결론**을 내는지 검증한다.
 *   두 벌의 구현 중 하나만 고쳐지면 조용히 판단이 달라지므로,
 *   공유 SQL 코퍼스로 세 가지 판단(allowlist / authorization / tenant)을 대조한다.
 *
 * 코퍼스·픽스처·비교 엔진은 scripts/verifyWorkerEquivalence.mjs 에 있으며
 * 이 테스트는 그것을 그대로 사용한다(코퍼스 1벌만 존재해야 한다).
 *
 * 실행: node --test tests/workerCoreEquivalence.test.mjs   (esbuild 필요)
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
    CORPUS,
    KNOWN_DIVERGENCES,
    REQUIRED_TAGS,
    EQUIVALENT_CODE_SPELLINGS,
    loadWorkerInternals,
    runEquivalence,
} from '../scripts/verifyWorkerEquivalence.mjs';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SCRIPT = path.join(__dirname, '..', 'scripts', 'verifyWorkerEquivalence.mjs');

// 워커 번들은 테스트 프로세스에서 한 번만 만든다 (esbuild 빌드 1회).
const { mod: worker, dir: workerDir } = await loadWorkerInternals();
test.after(async () => {
    await import('node:fs/promises').then((fs) => fs.rm(workerDir, { recursive: true, force: true }));
});

function describeMismatches(mismatches) {
    return mismatches.map((m, i) => (
        `[${i + 1}] ${m.kind}\n`
        + `      SQL    : ${m.sql}\n`
        + `      params : ${JSON.stringify(m.params ?? [])}\n`
        + `      detail : ${m.detail}\n`
        + `      core   : ${JSON.stringify(m.core)}\n`
        + `      worker : ${JSON.stringify(m.worker)}`
    )).join('\n');
}

test('코퍼스: 70개 이상 + 필수 카테고리 전부 포함', () => {
    assert.ok(CORPUS.length >= 70, `코퍼스 SQL 이 ${CORPUS.length} 개 — 70개 이상 필요`);
    assert.ok(new Set(CORPUS.map((e) => e.sql)).size === CORPUS.length, '코퍼스에 중복 SQL 이 있습니다');

    const tagSet = new Set(CORPUS.flatMap((e) => e.tags || []));
    const missing = REQUIRED_TAGS.filter((t) => !tagSet.has(t));
    assert.deepEqual(missing, [], `코퍼스에 빠진 카테고리: ${missing.join(', ')}`);
});

test('코어 ↔ 워커: allowlist / authorization / tenant 판단이 모두 동일', async () => {
    const result = await runEquivalence({ worker });
    assert.equal(
        result.mismatches.length,
        0,
        '코어/워커 판단 불일치:\n' + describeMismatches(result.mismatches),
    );
    assert.ok(result.comparisons >= CORPUS.length * 6, `비교 횟수가 부족합니다: ${result.comparisons}`);
    assert.equal(result.counts.allowlist, CORPUS.length);
    assert.equal(result.counts.authorization, CORPUS.length * 3);
    assert.equal(result.counts['tenant-verify'], CORPUS.length);
    assert.equal(result.counts['tenant-inject'], CORPUS.length);
});

test('알려진 진짜 차이: 문서화된 값과 그대로 일치 (드리프트 감시)', async () => {
    assert.ok(KNOWN_DIVERGENCES.length > 0, '알려진 차이 목록이 비어 있습니다 — 실제 발견된 차이를 삭제하지 마세요');

    const result = await runEquivalence({ worker });
    for (const k of result.known) {
        assert.equal(
            k.asDocumented,
            true,
            `알려진 차이 '${k.id}' 의 동작이 문서화된 값과 다릅니다.\n`
            + `      SQL      : ${k.sql}\n`
            + `      기대(core)  : ${JSON.stringify(k.expected.core)}\n`
            + `      기대(worker): ${JSON.stringify(k.expected.worker)}\n`
            + `      실제(core)  : ${JSON.stringify(k.actual.core)}\n`
            + `      실제(worker): ${JSON.stringify(k.actual.worker)}`,
        );
        assert.ok(k.why && k.impact && k.reachability, `알려진 차이 '${k.id}' 에 사유/영향/도달성 설명이 없습니다`);
    }
    assert.equal(
        result.mismatches.length,
        0,
        '알려진 차이 외에 추가 불일치가 발생했습니다:\n' + describeMismatches(result.mismatches),
    );
});

test('드리프트 감지기 자체가 작동: 강제로 넣은 불일치를 잡아낸다', async () => {
    // 알려진 차이 1번(EXPLAIN)을 일반 코퍼스에 강제로 넣어 detector 가 잡는지 확인.
    const forced = KNOWN_DIVERGENCES.find((k) => k.id === 'authz-unknown-op-fail-open');
    assert.ok(forced, '테스트 픽스처에 필요한 알려진 차이 항목이 없습니다');

    const result = await runEquivalence({
        worker,
        corpus: [{ sql: forced.sql, params: forced.params || [], tags: ['forced-drift'] }],
    });
    assert.ok(result.mismatches.length > 0, '강제된 불일치를 검출하지 못했습니다 — 검출 로직이 죽었습니다');
    const m = result.mismatches[0];
    assert.equal(m.sql, forced.sql);
    assert.ok(m.core && m.worker, '불일치 레코드에 core/worker 결정이 없습니다');
    assert.ok(String(m.detail).length > 0, '불일치 레코드에 상세 설명이 없습니다');
});

test('CLI: scripts/verifyWorkerEquivalence.mjs --json 이 exit 0 + 요약 출력', async () => {
    const { stdout } = await execFileAsync(process.execPath, [SCRIPT, '--json'], {
        cwd: path.join(__dirname, '..'),
        maxBuffer: 32 * 1024 * 1024,
    });
    const out = JSON.parse(stdout);
    assert.equal(out.ok, true, 'CLI 가 불일치를 보고했습니다: ' + JSON.stringify(out.mismatches));
    assert.equal(out.mismatchCount, 0);
    assert.ok(out.corpusSize >= 70, `CLI 코퍼스 크기: ${out.corpusSize}`);
    assert.ok(out.comparisons >= out.corpusSize * 6);
    assert.equal(out.knownDivergenceCount, KNOWN_DIVERGENCES.length);
    for (const k of out.knownDivergences) {
        assert.equal(k.asDocumented, true, `CLI 가 알려진 차이 '${k.id}' 의 상태 변화를 보고했습니다`);
    }
});

test('동등 표기 화이트리스트는 "동일 의미" 항목만 담는다', () => {
    for (const e of EQUIVALENT_CODE_SPELLINGS) {
        assert.ok(e.core && e.worker, '화이트리스트 항목에 core/worker 코드가 없습니다');
        assert.ok(e.why && e.why.length > 5, '화이트리스트 항목에 사유 설명이 없습니다');
    }
});
