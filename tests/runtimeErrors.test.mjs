/**
 * 런타임 부팅 DDL / 에러 INSERT 제거 회귀 테스트
 *
 * 배경: packages/dokkebi-runtime 이 페이지 로드마다 `_dokkebi_errors` CREATE TABLE
 * 과 요청 오류 시 INSERT 를 직접 실행했으나 서버 내부 테이블 가드에 막혀 실패했다.
 * 서버측(/api/_dokkebi/log, dok serve, dok dev)이 에러를 저장하므로 클라이언트
 * 런타임은 console 로그만 남겨야 한다.
 *
 * 실행: node --test tests/runtimeErrors.test.mjs
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PKG_DIR = path.join(ROOT, 'packages/dokkebi-runtime');

test('dokkebi-runtime: 소스에 _dokkebi_errors DDL/INSERT 가 없다 (main 이 src 를 직접 가리킴)', async () => {
    const pkg = JSON.parse(await fs.readFile(path.join(PKG_DIR, 'package.json'), 'utf-8'));
    assert.equal(pkg.main, './src/index.js', 'package.json main 이 src/index.js 가 아닙니다 — 실제 로드 파일 확인 필요');

    const src = await fs.readFile(path.join(PKG_DIR, 'src/index.js'), 'utf-8');
    assert.doesNotMatch(src, /CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+"?_dokkebi_errors/i);
    assert.doesNotMatch(src, /INSERT\s+OR\s+IGNORE\s+INTO\s+"?_dokkebi_errors/i);
    assert.doesNotMatch(src, /_rawExec/);
});

test('dokkebi-runtime: 부팅과 핸들러 예외 시 _dokkebi_errors SQL 을 전혀 실행하지 않는다', async () => {
    const calls = [];
    const prevHost = globalThis.__dokkebi_host__;
    const prevError = console.error;
    const prevInfo = console.info;
    const loggedErrors = [];
    const loggedInfos = [];

    globalThis.__dokkebi_host__ = {
        db: {
            dbExecute: async (handle, sql, params) => {
                calls.push({ handle, sql, params });
                return JSON.stringify({ rows: [], affected: 0, lastInsertId: 0 });
            },
        },
    };
    console.error = (...args) => { loggedErrors.push(args); };
    console.info = (...args) => { loggedInfos.push(args); };

    try {
        const mod = await import(pathToFileURL(path.join(PKG_DIR, 'src/index.js')).href);

        // 부팅 시점에도 아무 SQL 도 실행하지 않아야 한다.
        mod.initRuntime({ dbHandle: 'test-handle', dbType: 'd1' });
        assert.deepEqual(calls, [], 'initRuntime 이 SQL 을 실행했습니다');

        mod.router.get('/__test/boom', () => {
            throw new Error('boom-test');
        });

        const res = await mod.handleRequest({
            method: 'GET',
            path: '/__test/boom',
            query: '',
            headers: [],
            body: '',
        });

        assert.equal(res.status, 500);
        assert.deepEqual(calls, [], '핸들러 예외 시 _dokkebi_errors SQL 이 실행되었습니다');
        assert.ok(
            loggedErrors.some((args) => String(args[0]).includes('[dokkebi:runtime] 처리 오류:')),
            'console.error 처리 오류 로그가 남아야 합니다',
        );
        assert.ok(
            loggedInfos.some((args) => String(args[0]).includes('GET /__test/boom')),
            '요청 완료 console.info 로그가 남아야 합니다',
        );
    } finally {
        console.error = prevError;
        console.info = prevInfo;
        if (prevHost === undefined) delete globalThis.__dokkebi_host__;
        else globalThis.__dokkebi_host__ = prevHost;
    }
});
