#!/usr/bin/env node
/**
 * 워커측(Cloudflare 런타임) ↔ 코어측(CLI) 보안 판단 동등성 검증기
 *
 * 배경
 * ────
 * dokkebi 는 동일한 보안 판단을 **두 벌의 구현**으로 수행한다.
 *
 *   1) 코어측 (src/core/**) — CLI(`dok build`/`dok serve`) 가 쓰는 순수 JS 구현
 *   2) 워커측 (src/templates/worker/db.ts.tpl) — Cloudflare Pages Functions 에
 *      배포되는 인라인 복사본 (워커 런타임에는 Buffer/WASM 이 없어 그대로 못 쓴다)
 *
 * 두 구현 중 하나만 수정되면 **판정이 조용히 달라져** 빌드 단계에서는 통과하고
 * 배포된 워커에서만 차단되거나(또는 그 반대) 보안 구멍이 생긴다.
 * 이 스크립트는 공유 SQL 코퍼스를 양쪽 구현에 흘려보내
 * **세 가지 판단(allowlist / authorization / tenant)이 항상 동일한 결론을
 * 내는지**를 기계적으로 대조한다.
 *
 * 대조 대상
 * ────────
 *   a) allowlist    : core `validateSqlAllowlist`      ↔ worker `validateSqlAllowlist`
 *   b) authorization: core `evaluateSqlAuthorization`  ↔ worker `_az_checkSql`
 *   c) tenant verify: core `verifyTenantPolicy`       ↔ worker `verifyTenantPolicy`
 *      tenant inject: core `injectTenantPolicy`        ↔ worker `injectTenantPolicy`
 *
 * 사용법
 * ──────
 *   node scripts/verifyWorkerEquivalence.mjs           # 요약 출력
 *   node scripts/verifyWorkerEquivalence.mjs --json    # JSON 출력 (CI용)
 *
 * 종료 코드: 0 = 전부 일치, 1 = 불일치 발견, 2 = 환경/빌드 오류
 *
 * 오프라인·결정적(deterministic)이며 네트워크를 사용하지 않는다.
 */

import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { createHmac } from 'node:crypto';

import { build } from 'esbuild';

import { workerDb } from '../src/core/projectGenerator.js';
import { emitPayloadWireTs, disabledWireRuntimeJson } from '../src/core/payloadWireRuntime.js';
import { validateSqlAllowlist } from '../src/core/sqlAllowlist.js';
import { evaluateSqlAuthorization, normalizeAuthorizationConfig, verifyJwtHs256 } from '../src/core/authorizationPolicy.js';
import { injectTenantPolicy, normalizePolicyConfig, verifyTenantPolicy } from '../src/core/policyEngine.js';

// ─────────────────────────────────────────────────────────────
// 고정 픽스처 (tests/workerSecurityBoundary.test.mjs 와 동일 규칙)
// ─────────────────────────────────────────────────────────────

/** 빌드 산출물 allowlist — posts 는 전 연산, users 는 SELECT 만, 내부 테이블은 구버전 호환 잔존. */
export const ALLOWLIST = Object.freeze({
    version: 1,
    tables: [
        { name: 'posts', ops: ['SELECT', 'INSERT', 'UPDATE', 'DELETE'] },
        { name: 'users', ops: ['SELECT'] },
        // 구버전 빌드 산출물 호환: allowlist 에 시스템 테이블이 남아 있는 상황을 가정
        { name: '_dokkebi_sessions', ops: ['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'CREATE'] },
    ],
    rawAllowed: false,
});

/**
 * Authorization 규칙 — `SELECT:users` 는 admin 전용(=테스트가 요구하는 핵심 조건).
 * `*` 는 deny 이므로 규칙이 빠진 연산은 전부 거부된다.
 */
export const AUTHZ = normalizeAuthorizationConfig({
    enabled: true,
    mode: 'strict',
    rules: {
        'SELECT:posts': { public: true },
        'SELECT:users': { roles: ['admin'] },
        'INSERT:posts': { auth: true },
        'INSERT:users': { roles: ['admin'] },
        'UPDATE:posts': { roles: ['admin'] },
        'DELETE:posts': { roles: ['admin'] },
        'UPDATE:users': { roles: ['admin'] },
        'DELETE:users': { roles: ['admin'] },
        '*': { deny: true },
    },
});

/**
 * Tenant Policy — posts/users 는 `user_id` 컬럼으로 'enforce' 격리.
 * (policy.mode 는 verify/inject 비교에서 각각 사용)
 */
export const TENANT_POLICY = normalizePolicyConfig(
    {
        enabled: true,
        mode: 'verify',
        strict: true,
        claim: 'user_id',
        tables: {
            posts: { tenantColumn: 'user_id', mode: 'enforce' },
            users: { tenantColumn: 'user_id', mode: 'enforce' },
        },
    },
    { authorizationEnabled: true },
);

/** JWT 시크릿 — 워커/코어 양쪽에 동일하게 주입한다. */
export const JWT_SECRET = 'test-secret-0123456789abcdef0123456789abcdef';

/** JWT 검증 기준 시각 (결정적 비교를 위해 고정). */
const JWT_NOW_MS = 1750000000000; // 2025-06-15T14:26:40Z

/** 서명에 사용하는 고정 만료 시각 (2100-01-01) — 언제나 유효. */
const JWT_EXP = 4102444800;

// ─────────────────────────────────────────────────────────────
// 공유 SQL 코퍼스
//
//   - 코퍼스는 **한 벌만** 존재한다 (이 파일). 테스트 파일은 여기서 import 한다.
//   - 각 항목: { sql, params, tags[] }
//   - params 는 테넌트 컨텍스트({ user_id: 'u1' })와 맞도록 'u1' 을 바인딩한다.
// ─────────────────────────────────────────────────────────────

/** @type {{sql: string, params: unknown[], tags: string[]}[]} */
export const CORPUS = [
    // ── plain select ───────────────────────────────────────────
    { sql: 'SELECT * FROM posts', params: [], tags: ['plain-select'] },
    { sql: 'SELECT id, title FROM posts', params: [], tags: ['plain-select'] },
    { sql: 'SELECT * FROM posts WHERE user_id = ?', params: ['u1'], tags: ['plain-select', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts WHERE user_id = ? AND id = ?', params: ['u1', 'p1'], tags: ['plain-select', 'tenant-filter'] },
    { sql: 'SELECT COUNT(*) FROM posts', params: [], tags: ['plain-select'] },
    { sql: 'SELECT * FROM posts ORDER BY id DESC LIMIT 10', params: [], tags: ['plain-select'] },
    { sql: 'SELECT * FROM posts WHERE title LIKE ?', params: ['%x%'], tags: ['plain-select'] },
    { sql: 'SELECT p.* FROM posts p', params: [], tags: ['plain-select', 'alias'] },
    { sql: 'SELECT * FROM posts AS p WHERE p.user_id = ?', params: ['u1'], tags: ['plain-select', 'alias', 'tenant-filter'] },
    { sql: 'select * from posts where user_id = ?', params: ['u1'], tags: ['plain-select', 'lowercase'] },
    { sql: 'SELECT * FROM POSTS WHERE USER_ID = ?', params: ['u1'], tags: ['plain-select', 'uppercase'] },
    { sql: 'SELECT * FROM users WHERE user_id = ?', params: ['u1'], tags: ['plain-select', 'tenant-filter'] },
    { sql: 'SELECT * FROM users', params: [], tags: ['plain-select'] },
    { sql: 'SELECT * FROM posts WHERE user_id = ? AND id NOT IN (SELECT id FROM posts)', params: ['u1'], tags: ['plain-select', 'nested-subquery'] },
    { sql: 'SELECT * FROM posts WHERE user_id = ? AND id NOT IN (SELECT id FROM posts WHERE user_id = ?)', params: ['u1', 'u1'], tags: ['plain-select', 'nested-subquery'] },
    { sql: 'SELECT * FROM posts WHERE user_id IN (SELECT user_id FROM users WHERE user_id = ?)', params: ['u1'], tags: ['plain-select', 'nested-subquery'] },
    { sql: 'SELECT * FROM posts WHERE id = ? AND user_id = ?', params: ['p1', 'u1'], tags: ['plain-select', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts WHERE title = ? AND user_id = ?', params: ['t', 'u1'], tags: ['plain-select', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts WHERE (posts.user_id = ?)', params: ['u1'], tags: ['plain-select', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts WHERE ((posts.user_id = ?))', params: ['u1'], tags: ['plain-select', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts WHERE posts.user_id = ? COLLATE NOCASE', params: ['u1'], tags: ['plain-select', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts WHERE user_id = ? AND user_id = ?', params: ['u1', 'u1'], tags: ['plain-select', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts WHERE user_id = ? AND (title = ? OR title = ?)', params: ['u1', 'a', 'b'], tags: ['plain-select', 'tenant-filter', 'nested-subquery'] },
    { sql: 'SELECT * FROM posts WHERE user_id = ? AND title = ? ORDER BY id LIMIT 5 OFFSET 2', params: ['u1', 't'], tags: ['plain-select', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts WHERE user_id = ? GROUP BY id HAVING COUNT(*) > 1', params: ['u1'], tags: ['plain-select', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts WHERE user_id = ? RETURNING id', params: ['u1'], tags: ['plain-select', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts WHERE user_id = ?;', params: ['u1'], tags: ['plain-select', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts WHERE user_id = ? -- trailing comment', params: ['u1'], tags: ['plain-select', 'tenant-filter', 'comment'] },
    { sql: 'SELECT * FROM posts /* inline */ WHERE user_id = ?', params: ['u1'], tags: ['plain-select', 'tenant-filter', 'comment'] },
    { sql: '/*!read*/ SELECT * FROM posts WHERE user_id = ?', params: ['u1'], tags: ['plain-select', 'tenant-filter', 'hint'] },
    { sql: '/*!write*/ SELECT * FROM posts WHERE user_id = ?', params: ['u1'], tags: ['plain-select', 'tenant-filter', 'hint'] },

    // ── 문자열 리터럴 안의 '?' (placeholder 카운트 왜곡) ───────
    { sql: "SELECT * FROM posts WHERE user_id = ? AND title = 'has ? inside'", params: ['u1'], tags: ['plain-select', 'tenant-filter', 'string-literal'] },
    { sql: "SELECT * FROM posts WHERE user_id = ? AND note = 'x?y'", params: ['u1'], tags: ['plain-select', 'tenant-filter', 'string-literal'] },
    { sql: 'SELECT * FROM posts WHERE "x?y" = ? AND posts.user_id = ?', params: ['x?y', 'u1'], tags: ['plain-select', 'tenant-filter', 'quoted-ident'] },

    // ── comma join ─────────────────────────────────────────────
    { sql: 'SELECT * FROM posts, users', params: [], tags: ['comma-join'] },
    { sql: 'SELECT * FROM posts p, users u WHERE p.user_id = ? AND u.user_id = ?', params: ['u1', 'u1'], tags: ['comma-join', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts, users WHERE posts.user_id = ? AND users.user_id = ?', params: ['u1', 'u1'], tags: ['comma-join', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts, users WHERE user_id = ?', params: ['u1'], tags: ['comma-join', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts, secrets', params: [], tags: ['comma-join', 'unknown-table'] },
    { sql: 'SELECT * FROM posts p, "secrets" u', params: [], tags: ['comma-join', 'unknown-table', 'quoted-ident'] },
    { sql: 'SELECT * FROM posts, main.secrets', params: [], tags: ['comma-join', 'unknown-table', 'schema-qualified'] },
    { sql: 'SELECT * FROM posts, [secrets]', params: [], tags: ['comma-join', 'unknown-table', 'quoted-ident'] },
    { sql: 'SELECT * FROM posts, (secrets)', params: [], tags: ['comma-join', 'unknown-table', 'parenthesized-ref'] },
    { sql: 'SELECT * FROM (posts) p, secrets s', params: [], tags: ['comma-join', 'unknown-table', 'parenthesized-ref'] },
    { sql: 'SELECT * FROM ((secrets))', params: [], tags: ['comma-join', 'unknown-table', 'parenthesized-ref'] },

    // ── JOIN ON / USING / INDEXED BY / NOT INDEXED ─────────────
    { sql: 'SELECT * FROM posts JOIN users ON users.id = posts.user_id', params: [], tags: ['join-on'] },
    { sql: 'SELECT * FROM posts JOIN users USING(id)', params: [], tags: ['join-using'] },
    { sql: 'SELECT * FROM posts JOIN users ON posts.user_id = users.user_id WHERE posts.user_id = ?', params: ['u1'], tags: ['join-on', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts p JOIN users u ON u.id = p.user_id WHERE p.user_id = ? AND u.user_id = ?', params: ['u1', 'u1'], tags: ['join-on', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts JOIN users ON 1=1 WHERE posts.user_id = ? AND users.user_id = ?', params: ['u1', 'u1'], tags: ['join-on', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts INDEXED BY idx_posts', params: [], tags: ['indexed-by'] },
    { sql: 'SELECT * FROM posts INDEXED BY idx_posts WHERE user_id = ?', params: ['u1'], tags: ['indexed-by', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts NOT INDEXED', params: [], tags: ['not-indexed'] },
    { sql: 'SELECT * FROM posts INDEXED BY idx_posts, secrets', params: [], tags: ['indexed-by', 'comma-join', 'unknown-table'] },
    { sql: 'SELECT * FROM posts NOT INDEXED, secrets', params: [], tags: ['not-indexed', 'comma-join', 'unknown-table'] },
    { sql: 'SELECT * FROM posts JOIN users USING(id), secrets', params: [], tags: ['join-using', 'comma-join', 'unknown-table'] },
    { sql: 'SELECT * FROM posts JOIN users ON posts.id = users.id, secrets', params: [], tags: ['join-on', 'comma-join', 'unknown-table'] },

    // ── 괄호로 감싼 테이블 참조 ────────────────────────────────
    { sql: 'SELECT * FROM (posts) p WHERE p.user_id = ?', params: ['u1'], tags: ['parenthesized-ref', 'tenant-filter'] },
    { sql: 'SELECT * FROM ((posts))', params: [], tags: ['parenthesized-ref'] },
    { sql: 'SELECT * FROM posts, (SELECT * FROM users)', params: [], tags: ['parenthesized-ref', 'comma-join', 'nested-subquery'] },
    { sql: 'SELECT * FROM (posts), (users)', params: [], tags: ['parenthesized-ref', 'comma-join'] },
    { sql: 'SELECT * FROM (SELECT * FROM posts) p WHERE p.user_id = ?', params: ['u1'], tags: ['parenthesized-ref', 'nested-subquery', 'tenant-filter'] },
    { sql: 'SELECT * FROM (SELECT * FROM posts WHERE posts.user_id = ?) p', params: ['u1'], tags: ['parenthesized-ref', 'nested-subquery', 'tenant-filter'] },

    // ── 따옴표/대괄호 식별자 ───────────────────────────────────
    { sql: 'SELECT * FROM "posts"', params: [], tags: ['quoted-ident'] },
    { sql: 'SELECT * FROM [posts]', params: [], tags: ['quoted-ident'] },
    { sql: 'SELECT * FROM `posts`', params: [], tags: ['quoted-ident'] },
    { sql: 'SELECT "user_id" FROM "posts" WHERE "user_id" = ?', params: ['u1'], tags: ['quoted-ident', 'tenant-filter'] },
    { sql: 'SELECT * FROM "posts" p WHERE p."user_id" = ?', params: ['u1'], tags: ['quoted-ident', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts AS "p" WHERE "p"."user_id" = ?', params: ['u1'], tags: ['quoted-ident', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts WHERE [user_id] = ?', params: ['u1'], tags: ['quoted-ident', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts, [main].[secrets]', params: [], tags: ['quoted-ident', 'schema-qualified', 'unknown-table'] },
    { sql: 'SELECT * FROM "main"."secrets"', params: [], tags: ['quoted-ident', 'schema-qualified', 'unknown-table'] },

    // ── 스키마 한정 이름 ───────────────────────────────────────
    { sql: 'SELECT * FROM main.posts', params: [], tags: ['schema-qualified'] },
    { sql: 'SELECT * FROM main.posts, main.secrets', params: [], tags: ['schema-qualified', 'comma-join', 'unknown-table'] },
    { sql: 'SELECT * FROM main.posts WHERE main.posts.user_id = ?', params: ['u1'], tags: ['schema-qualified', 'tenant-filter'] },
    { sql: 'SELECT * FROM main.posts p WHERE p.user_id = ?', params: ['u1'], tags: ['schema-qualified', 'tenant-filter'] },

    // ── UPDATE (+ OR REPLACE / OR IGNORE / OR ROLLBACK) ────────
    { sql: 'UPDATE posts SET title = ? WHERE user_id = ?', params: ['t', 'u1'], tags: ['update', 'tenant-filter'] },
    { sql: 'UPDATE posts SET title = ? WHERE id = ? AND user_id = ?', params: ['t', 'p1', 'u1'], tags: ['update', 'tenant-filter'] },
    { sql: 'UPDATE OR REPLACE posts SET title = ? WHERE user_id = ?', params: ['t', 'u1'], tags: ['update-or-replace', 'tenant-filter'] },
    { sql: 'UPDATE OR IGNORE posts SET title = ? WHERE user_id = ?', params: ['t', 'u1'], tags: ['update', 'tenant-filter'] },
    { sql: 'UPDATE OR ROLLBACK posts SET title = ? WHERE user_id = ?', params: ['t', 'u1'], tags: ['update', 'tenant-filter'] },
    { sql: 'UPDATE OR REPLACE secrets SET x = 1', params: [], tags: ['update-or-replace', 'unknown-table'] },
    { sql: 'UPDATE OR IGNORE [secrets] SET x = 1 FROM posts', params: [], tags: ['update-or-replace', 'unknown-table', 'quoted-ident'] },
    { sql: 'UPDATE posts SET title = ? FROM users WHERE users.id = posts.user_id AND posts.user_id = ? AND users.user_id = ?', params: ['t', 'u1', 'u1'], tags: ['update', 'tenant-filter'] },
    { sql: 'UPDATE posts SET user_id = ? WHERE user_id = ?', params: ['victim', 'u1'], tags: ['update', 'tenant-reassign'] },
    { sql: 'UPDATE posts SET user_id = posts.user_id WHERE posts.user_id = ?', params: ['u1'], tags: ['update', 'tenant-reassign'] },
    { sql: 'UPDATE posts SET user_id = ? WHERE posts.user_id = ?', params: ['victim', 'u1'], tags: ['update', 'tenant-reassign'] },
    { sql: 'UPDATE posts SET "user_id" = ? WHERE posts.user_id = ?', params: ['victim', 'u1'], tags: ['update', 'tenant-reassign', 'quoted-ident'] },
    { sql: 'UPDATE posts SET posts.user_id = ? WHERE posts.user_id = ?', params: ['victim', 'u1'], tags: ['update', 'tenant-reassign'] },
    { sql: "UPDATE posts SET user_id = 'victim' WHERE posts.user_id = ?", params: ['u1'], tags: ['update', 'tenant-reassign', 'string-literal'] },
    { sql: 'UPDATE posts SET title = ?, user_id = ? WHERE posts.user_id = ?', params: ['x', 'victim', 'u1'], tags: ['update', 'tenant-reassign'] },
    { sql: 'UPDATE posts SET user_id = (SELECT user_id FROM posts WHERE id = ?) WHERE posts.user_id = ?', params: ['victim', 'u1'], tags: ['update', 'tenant-reassign', 'nested-subquery'] },
    { sql: 'UPDATE posts SET x = (SELECT 1 FROM posts WHERE user_id = ?) WHERE id = ?', params: ['u1', '5'], tags: ['update', 'nested-subquery'] },
    { sql: 'UPDATE posts SET title = ? WHERE user_id = ? RETURNING id', params: ['t', 'u1'], tags: ['update', 'tenant-filter'] },
    { sql: 'UPDATE posts SET title = ? WHERE id = ?', params: ['t', 'p1'], tags: ['update'] },

    // ── INSERT (+ OR REPLACE / OR IGNORE / REPLACE INTO) ───────
    { sql: 'INSERT INTO posts (id, user_id, title) VALUES (?, ?, ?)', params: ['p1', 'u1', 't'], tags: ['insert', 'tenant-filter'] },
    { sql: 'INSERT OR REPLACE INTO posts (id, user_id, title) VALUES (?, ?, ?)', params: ['p1', 'u1', 't'], tags: ['insert-or-replace', 'tenant-filter'] },
    { sql: 'INSERT OR IGNORE INTO posts (id, user_id, title) VALUES (?, ?, ?)', params: ['p1', 'u1', 't'], tags: ['insert', 'tenant-filter'] },
    { sql: 'REPLACE INTO posts (id, user_id, title) VALUES (?, ?, ?)', params: ['p1', 'u1', 't'], tags: ['insert-or-replace', 'tenant-filter'] },
    { sql: 'INSERT INTO posts (id, title) VALUES (?, ?)', params: ['p1', 't'], tags: ['insert'] },
    { sql: 'INSERT INTO posts VALUES (?, ?, ?)', params: ['p1', 'u1', 't'], tags: ['insert'] },
    // tenant 컬럼 값이 세션 테넌트와 다름 → TENANT_MISMATCH (SQL 문자열은 위 항목과 구분된다)
    { sql: 'INSERT INTO posts (id, user_id, title, body) VALUES (?, ?, ?, ?)', params: ['p1', 'victim', 't', 'b'], tags: ['insert', 'tenant-mismatch'] },
    { sql: 'INSERT INTO posts (id, user_id, title) SELECT id, user_id, title FROM posts', params: [], tags: ['insert', 'nested-subquery'] },
    { sql: 'INSERT INTO users (id, user_id) VALUES (?, ?)', params: ['u2', 'u1'], tags: ['insert', 'tenant-filter'] },

    // ── ON CONFLICT ────────────────────────────────────────────
    { sql: 'INSERT INTO posts (id, user_id, title) VALUES (?, ?, ?) ON CONFLICT(id) DO NOTHING', params: ['p1', 'u1', 't'], tags: ['on-conflict-do-nothing', 'tenant-filter'] },
    { sql: 'INSERT INTO posts (id, user_id, title) VALUES (?, ?, ?) ON CONFLICT DO NOTHING', params: ['p1', 'u1', 't'], tags: ['on-conflict-do-nothing', 'tenant-filter'] },
    { sql: 'INSERT INTO posts (id, user_id, title) VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET title = excluded.title', params: ['p1', 'u1', 't'], tags: ['on-conflict-do-update', 'tenant-filter'] },
    { sql: 'INSERT INTO posts (id, user_id, title) VALUES (?, ?, ?) ON CONFLICT DO UPDATE SET title = excluded.title', params: ['p1', 'u1', 't'], tags: ['on-conflict-do-update', 'tenant-filter'] },
    { sql: 'INSERT INTO posts (id, user_id, title) VALUES (?, ?, ?) ON CONFLICT(id, user_id) DO UPDATE SET title = excluded.title', params: ['p1', 'u1', 't'], tags: ['on-conflict-do-update', 'tenant-filter'] },
    { sql: 'INSERT INTO posts (id, user_id, title) VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET user_id = excluded.user_id', params: ['p1', 'u1', 't'], tags: ['on-conflict-do-update', 'tenant-reassign'] },

    // ── DELETE ─────────────────────────────────────────────────
    { sql: 'DELETE FROM posts WHERE user_id = ?', params: ['u1'], tags: ['delete', 'tenant-filter'] },
    { sql: 'DELETE FROM posts WHERE id = ? AND user_id = ?', params: ['p1', 'u1'], tags: ['delete', 'tenant-filter'] },
    { sql: 'DELETE FROM posts WHERE id = ?', params: ['p1'], tags: ['delete'] },
    { sql: 'DELETE FROM posts', params: [], tags: ['delete'] },
    { sql: 'DELETE FROM posts WHERE id = ? AND (SELECT 1 FROM posts WHERE user_id = ?)', params: ['5', 'u1'], tags: ['delete', 'nested-subquery'] },

    // ── UNION / INTERSECT / EXCEPT ─────────────────────────────
    { sql: 'SELECT * FROM posts WHERE user_id = ? UNION SELECT * FROM posts WHERE user_id = ?', params: ['u1', 'u1'], tags: ['union', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts p WHERE p.user_id = ? UNION ALL SELECT * FROM posts p WHERE p.user_id = ?', params: ['u1', 'u1'], tags: ['union', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts WHERE user_id = ? UNION SELECT * FROM posts', params: ['u1', 'u1'], tags: ['union', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts WHERE user_id = ? UNION SELECT * FROM users WHERE user_id = ?', params: ['u1', 'u1'], tags: ['union', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts WHERE user_id = ? AND title = ? UNION SELECT * FROM users WHERE user_id = ? AND title = ?', params: ['u1', 't', 'u1', 't'], tags: ['union', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts WHERE user_id = ? INTERSECT SELECT * FROM posts WHERE user_id = ?', params: ['u1', 'u1'], tags: ['intersect', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts WHERE user_id = ? INTERSECT SELECT * FROM posts', params: ['u1', 'u1'], tags: ['intersect', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts WHERE user_id = ? EXCEPT SELECT * FROM posts WHERE user_id = ?', params: ['u1', 'u1'], tags: ['except', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts WHERE user_id = ? EXCEPT SELECT * FROM posts', params: ['u1', 'u1'], tags: ['except', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts WHERE user_id = ? AND id IN (SELECT id FROM posts UNION SELECT id FROM posts)', params: ['u1'], tags: ['union', 'nested-subquery', 'tenant-filter'] },

    // ── 중첩 서브쿼리 ──────────────────────────────────────────
    { sql: 'SELECT * FROM posts WHERE user_id = ? AND id IN (SELECT id FROM posts)', params: ['u1'], tags: ['nested-subquery', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts WHERE user_id = ? AND id IN (SELECT id FROM posts WHERE user_id = ?)', params: ['u1', 'u1'], tags: ['nested-subquery', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts WHERE user_id = ? AND EXISTS (SELECT 1 FROM posts)', params: ['u1'], tags: ['nested-subquery', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts WHERE user_id = ? AND EXISTS (SELECT 1 FROM posts WHERE title LIKE ?)', params: ['u1', 'secret%'], tags: ['nested-subquery', 'tenant-filter'] },
    { sql: 'SELECT (SELECT COUNT(*) FROM posts) FROM posts WHERE user_id = ?', params: ['u1'], tags: ['nested-subquery', 'tenant-filter'] },
    { sql: 'SELECT (SELECT group_concat(title) FROM posts WHERE posts.user_id = ?) FROM posts WHERE posts.user_id = ?', params: ['u1', 'u1'], tags: ['nested-subquery', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts WHERE user_id = ? AND (SELECT COUNT(*) FROM posts) > 0', params: ['u1'], tags: ['nested-subquery', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts WHERE user_id = ? AND (SELECT COUNT(*) FROM users WHERE user_id = ?) > 0', params: ['u1', 'u1'], tags: ['nested-subquery', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts p WHERE p.user_id = ? AND EXISTS (SELECT 1 FROM users u WHERE u.user_id = ?)', params: ['u1', 'u1'], tags: ['nested-subquery', 'tenant-filter'] },

    // ── CTE ────────────────────────────────────────────────────
    { sql: 'WITH x AS (SELECT * FROM posts) SELECT * FROM x', params: [], tags: ['cte'] },
    { sql: 'WITH x AS (SELECT * FROM posts WHERE user_id = ?) SELECT * FROM x WHERE user_id = ?', params: ['u1', 'u1'], tags: ['cte', 'tenant-filter'] },
    { sql: 'WITH x AS (SELECT * FROM posts WHERE user_id = ?) SELECT * FROM x', params: ['u1'], tags: ['cte', 'tenant-filter'] },
    { sql: 'WITH x AS (SELECT 1) DELETE FROM posts', params: [], tags: ['cte', 'delete'] },
    { sql: 'WITH x AS (SELECT 1) UPDATE posts SET title = ?', params: ['t'], tags: ['cte', 'update'] },
    { sql: 'WITH x AS (SELECT 1) DELETE FROM users', params: [], tags: ['cte', 'delete'] },
    { sql: 'WITH RECURSIVE cte AS (SELECT * FROM posts) SELECT * FROM cte', params: [], tags: ['cte'] },
    { sql: 'WITH x AS (SELECT * FROM posts) INSERT INTO posts (id, user_id, title) SELECT id, user_id, title FROM x', params: [], tags: ['cte', 'insert', 'nested-subquery'] },

    // ── 위치 기반이 아닌 파라미터 표기 ─────────────────────────
    { sql: 'SELECT * FROM posts WHERE user_id = ?2', params: ['u1', 'u1'], tags: ['numbered-placeholder', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts WHERE user_id = ?1 AND id = ?2', params: ['u1', 'p1'], tags: ['numbered-placeholder', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts WHERE user_id = :uid', params: [], tags: ['named-param', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts WHERE user_id = @uid', params: [], tags: ['named-param', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts WHERE user_id = $uid', params: [], tags: ['named-param', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts WHERE user_id = ? AND id = :pid', params: ['u1'], tags: ['named-param', 'tenant-filter'] },

    // ── 부정/변형된 테넌트 조건 ────────────────────────────────
    { sql: 'SELECT * FROM posts WHERE NOT user_id = ?', params: ['u1'], tags: ['negated-tenant'] },
    { sql: 'SELECT * FROM posts WHERE user_id = ? IS NOT TRUE', params: ['u1'], tags: ['negated-tenant'] },
    { sql: 'SELECT * FROM posts WHERE user_id = ? = 0', params: ['u1'], tags: ['negated-tenant'] },
    { sql: 'SELECT * FROM posts WHERE CASE WHEN user_id = ? THEN 1 END', params: ['u1'], tags: ['negated-tenant'] },
    { sql: 'SELECT * FROM posts WHERE user_id = ? OR 1=1', params: ['u1'], tags: ['negated-tenant'] },
    { sql: 'SELECT * FROM posts WHERE user_id <> ?', params: ['u1'], tags: ['negated-tenant'] },
    { sql: 'SELECT * FROM posts WHERE user_id != ?', params: ['u1'], tags: ['negated-tenant'] },
    { sql: 'SELECT * FROM posts WHERE user_id = ? AND user_id <> ?', params: ['u1', 'u2'], tags: ['negated-tenant', 'tenant-filter'] },
    { sql: 'SELECT * FROM posts WHERE user_id IS NULL', params: [], tags: ['negated-tenant'] },
    { sql: 'SELECT * FROM posts WHERE user_id > ?', params: ['u1'], tags: ['negated-tenant'] },

    // ── 다중 문장 ──────────────────────────────────────────────
    { sql: 'SELECT * FROM posts; DROP TABLE posts', params: [], tags: ['multi-statement'] },
    { sql: 'SELECT * FROM posts; SELECT * FROM users', params: [], tags: ['multi-statement'] },
    { sql: 'DELETE FROM posts; DELETE FROM users', params: [], tags: ['multi-statement'] },

    // ── DDL ────────────────────────────────────────────────────
    { sql: 'CREATE TABLE t (x INT)', params: [], tags: ['ddl'] },
    { sql: 'DROP TABLE posts', params: [], tags: ['ddl'] },
    { sql: 'ALTER TABLE posts ADD COLUMN x INT', params: [], tags: ['ddl'] },
    { sql: 'TRUNCATE TABLE posts', params: [], tags: ['ddl'] },
    { sql: 'REINDEX TABLE posts', params: [], tags: ['ddl'] },
    { sql: 'VACUUM', params: [], tags: ['ddl'] },

    // ── 내부 시스템 테이블 ─────────────────────────────────────
    { sql: 'SELECT session_id, enc_key, sig_key FROM _dokkebi_sessions', params: [], tags: ['system-table'] },
    { sql: 'SELECT * FROM sqlite_master', params: [], tags: ['system-table'] },
    { sql: 'DELETE FROM _dokkebi_security', params: [], tags: ['system-table'] },
    { sql: 'SELECT * FROM main._dokkebi_ephemeral_keys', params: [], tags: ['system-table', 'schema-qualified'] },
    { sql: 'CREATE TABLE _dokkebi_shadow (x INT)', params: [], tags: ['system-table', 'ddl'] },
    { sql: 'SELECT * FROM "_dokkebi_sessions"', params: [], tags: ['system-table', 'quoted-ident'] },
    { sql: 'SELECT * FROM [sqlite_master]', params: [], tags: ['system-table', 'quoted-ident'] },

    // ── 위험 토큰 / 미지원 문장 ────────────────────────────────
    { sql: 'PRAGMA table_info(posts)', params: [], tags: ['dangerous-token'] },
    { sql: "ATTACH DATABASE 'x.db' AS x", params: [], tags: ['dangerous-token'] },
    { sql: 'SELECT * FROM information_schema.tables', params: [], tags: ['dangerous-token'] },
    { sql: '', params: [], tags: ['malformed'] },
];

/** 코퍼스에 반드시 포함되어야 하는 카테고리 (테스트가 커버리지를 검증한다). */
export const REQUIRED_TAGS = Object.freeze([
    'plain-select',
    'comma-join',
    'join-on',
    'join-using',
    'indexed-by',
    'not-indexed',
    'parenthesized-ref',
    'quoted-ident',
    'schema-qualified',
    'update-or-replace',
    'insert-or-replace',
    'on-conflict-do-update',
    'on-conflict-do-nothing',
    'union',
    'intersect',
    'except',
    'nested-subquery',
    'cte',
    'numbered-placeholder',
    'named-param',
    'negated-tenant',
    'multi-statement',
    'ddl',
    'system-table',
]);

// ─────────────────────────────────────────────────────────────
// 동등 표기 화이트리스트
//
// 오류 코드 문자열은 양쪽 구현이 **같은 문자열 리터럴**을 쓴다.
// 아래 목록은 "의미는 같지만 표기가 다른" 경우를 위해 예약되어 있으며,
// 현재 실제로 관측된 표기 차이는 없다(빈 목록). 새 차이가 생기면
// 반드시 사유를 명시한 항목으로 추가한다.
// ─────────────────────────────────────────────────────────────
export const EQUIVALENT_CODE_SPELLINGS = Object.freeze([
    // { core: 'XXX', worker: 'YYY', why: '...' } — 현재 비어 있음(관측된 표기 차이 0건)
]);

// ─────────────────────────────────────────────────────────────
// 알려진 진짜 차이(KNOWN_DIVERGENCES)
//
// 이 목록은 **화이트리스트가 아니라 "이미 발견된 실제 버그 목록"** 이다.
// 항목마다 양쪽 결정이 정확히 문서화된 값과 일치하는지 검사하며,
// 하나라도 달라지면(= 누군가 고치거나 새 드리프트가 생기면) 검증 실패로 보고한다.
//
// ★ 주의: 항목을 "삭제"해서 검사를 피하지 않는다. 항목을 지우면
//   그 차이는 다시 "미지의 불일치"로 잡히지 않는다. 고쳤다면
//   코어/워커가 **같은 값**을 내도록 수정하고, 그 사실을 주석으로 남긴다.
//
// ── 항목 1: EXPLAIN 등 "바깥 문장 연산(op) 을 판별할 수 없는" SQL ──
//   코어 : src/core/authorizationPolicy.js → extractOpAndTables() 가
//          op === null 이면 테이블 목록을 비우고 즉시 반환한다.
//          → targets = [{ table: '', op: '*' }] → catch-all 규칙('*' = deny) 적용
//          → { ok:false, code:'RULE_DENY' } (fail-closed)
//   워커 : src/templates/worker/db.ts.tpl → _az_checkSql() 는 op 이 null 이어도
//          extractAllTables() 로 참조 테이블을 뽑아 '읽기(SELECT)' 로 취급한다.
//          → SELECT:posts(public) 규칙 적용 → { ok:true }
//
//   영향 : 도달 불가. 워커 파이프라인(db.ts.tpl: allowlist → tenant → authz)과
//          `dok serve` 파이프라인(serve.js: allowlist → tenant → authz) 모두
//          authz **이전에** allowlist 게이트가 있고, allowlist 는 op===null 인
//          SQL 을 양쪽 모두 거부한다("허용되지 않은 SQL 연산").
//          즉 이 차이는 authz 게이트에 도달하기 전에 차단된다.
//   조치 : core/worker 어느 쪽도 수정하지 않음(문서화만). src 변경 금지 정책에 따름.
//
// ── 항목 2: 데이터 변경 CTE(`WITH x AS (INSERT ...) SELECT ...`) 의 tenant 주입 ──
//   코어 : src/core/policyEngine.js → _rewriteOne() 이 op 별 허용 키워드를 강제한다.
//          SELECT 는 FROM/JOIN 참조만 주입 대상 → CTE 안의 `INTO posts` 는 주입 불가
//          → { ok:false, code:'INJECT_FAILED' } (fail-closed)
//   워커 : db.ts.tpl → injectTenantPolicy() 에 키워드 가드가 없다.
//          → 바깥 SELECT 에 ` WHERE posts.user_id = ? ` 를 주입해 { ok:true }
//
//   영향 : security.policy.mode === 'inject' 일 때 도달 가능.
//          다만 (a) SQLite/D1 은 CTE 안의 INSERT 를 문법적으로 지원하지 않아
//              ("near \"INSERT\": syntax error") 양쪽 모두 DB 에서 실패하고,
//          (b) 주입된 SQL 은 `posts` 가 바깥 FROM 에 없는 참조라 "no such column" 으로
//              실패한다 → 코어는 403(INJECT_FAILED), 워커는 D1 오류(500)로 끝난다.
//          ⇒ 테넌트 데이터 유출 경로가 아니라 "오류 코드/상태 불일치" 다.
//   조치 : core/worker 어느 쪽도 수정하지 않음(문서화만).
// ─────────────────────────────────────────────────────────────
export const KNOWN_DIVERGENCES = Object.freeze([
    {
        id: 'authz-unknown-op-fail-open',
        kind: 'authorization',
        sql: 'EXPLAIN SELECT * FROM posts',
        params: [],
        identity: 'user',
        core: { ok: false, code: 'RULE_DENY' },
        worker: { ok: true, code: null },
        why: 'op 을 판별할 수 없는 SQL 에서 코어는 테이블 목록을 비우고 catch-all 규칙(deny)으로 닫지만, 워커는 참조 테이블을 읽기(SELECT) 로 취급해 public 규칙을 적용한다.',
        impact: 'allowlist 게이트가 authz 보다 먼저 실행되고 op===null SQL 을 양쪽 모두 거부하므로 도달 불가. fail-open 방향이지만 차단된 상태.',
        reachability: 'unreachable (allowlist 게이트가 사전 차단)',
    },
    {
        id: 'tenant-inject-dml-cte',
        kind: 'tenant-inject',
        sql: 'WITH x AS (INSERT INTO posts (id, user_id, title) VALUES (?, ?, ?) RETURNING id) SELECT * FROM x',
        params: ['p1', 'u1', 't'],
        core: { ok: false, code: 'INJECT_FAILED' },
        worker: { ok: true, code: null },
        why: '코어 _rewriteOne() 은 op 별 허용 키워드(FROM/JOIN 등)를 강제해 CTE 안의 INTO 참조 주입을 거부하지만, 워커 injectTenantPolicy() 에는 키워드 가드가 없다.',
        impact: 'policy.mode=inject 일 때 도달 가능하나 SQLite/D1 이 CTE 내 INSERT 를 지원하지 않아 양쪽 모두 DB 단계에서 실패한다. 403(INJECT_FAILED) vs D1 오류(500) 차이일 뿐 유출 경로는 아니다.',
        reachability: 'reachable (policy.mode=inject) — 결과는 양쪽 모두 실패',
    },
]);

/** authz 판단에 사용할 JWT 신원(3종). */
export const IDENTITIES = Object.freeze([
    { name: 'anon', role: null },
    { name: 'user', role: 'user' },
    { name: 'admin', role: 'admin' },
]);

// ─────────────────────────────────────────────────────────────
// 워커 내부 함수 노출 (tests/workerSecurityBoundary.test.mjs 와 동일 패턴)
// ─────────────────────────────────────────────────────────────

const WORKER_EXPORTS = [
    'validateSqlAllowlist',
    'findInternalTableRef',
    '_az_checkSql',
    'verifyTenantPolicy',
    'injectTenantPolicy',
    '_pe_detectOp',
    '_isReadOnlySelectSql',
    '_corsHeadersFor',
    // SQL 형태(shape) 추출기 — 코어 sqlShape.js 와의 1:1 비교용
    'extractAllTables',
    'detectPrimaryTable',
    '_detectOuterOp',
    '_outerStatement',
];

/**
 * 생성된 워커 소스를 esbuild 로 번들해 내부 함수를 직접 호출할 수 있게 만든다.
 * @returns {Promise<{ mod: any, dir: string }>} 번들 모듈 + 임시 디렉터리
 */
export async function loadWorkerInternals() {
    const source = workerDb('d1', ALLOWLIST, null, TENANT_POLICY, AUTHZ, null, null, null, null, null, null, { origins: ['https://app.example.com'] })
        + '\nexport { ' + WORKER_EXPORTS.join(', ') + ' };\n';
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'dokkebi-worker-equiv-'));
    const tsPath = path.join(dir, 'worker.ts');
    await fs.writeFile(tsPath, source, 'utf-8');
    await fs.writeFile(path.join(dir, '_payloadWire.ts'), emitPayloadWireTs(disabledWireRuntimeJson()), 'utf-8');
    const out = await build({
        entryPoints: [tsPath],
        bundle: true,
        format: 'esm',
        target: 'es2022',
        platform: 'neutral',
        write: false,
    });
    const jsPath = path.join(dir, 'worker.mjs');
    await fs.writeFile(jsPath, out.outputFiles[0].text, 'utf-8');
    const mod = await import(pathToFileURL(jsPath).href);
    return { mod, dir };
}

// ─────────────────────────────────────────────────────────────
// JWT 헬퍼
// ─────────────────────────────────────────────────────────────

function b64url(obj) {
    return Buffer.from(JSON.stringify(obj)).toString('base64url');
}

/** 고정 시크릿으로 HS256 JWT 를 서명한다 (exp 는 먼 미래 — 항상 유효). */
export function signJwt(claims) {
    const head = b64url({ alg: 'HS256', typ: 'JWT' });
    const body = b64url({ ...claims, iat: Math.floor(JWT_NOW_MS / 1000), exp: JWT_EXP });
    const sig = createHmac('sha256', JWT_SECRET).update(`${head}.${body}`).digest('base64url');
    return `${head}.${body}.${sig}`;
}

/** 코어측 JWT 검증 결과(워커 검증과 동일 입력) 를 만든다. */
async function coreJwtFor(role) {
    if (!role) return null;
    const token = signJwt({ role, user_id: role === 'admin' ? 'a1' : 'u1' });
    const res = await verifyJwtHs256(token, { secret: JWT_SECRET, nowMs: JWT_NOW_MS });
    if (!res.valid) throw new Error('코어 JWT 검증 실패(테스트 픽스처 오류): ' + res.reason);
    return res; // { valid: true, payload, header }
}

// ─────────────────────────────────────────────────────────────
// 비교 엔진
// ─────────────────────────────────────────────────────────────

/**
 * 결과 스니펫을 사람이 읽을 수 있는 형태로 직렬화한다.
 */
function snippet(value) {
    if (value === undefined) return undefined;
    if (value === null) return null;
    if (typeof value === 'string') return value;
    try {
        return JSON.stringify(value);
    } catch {
        return String(value);
    }
}

function codesEqual(coreCode, workerCode) {
    const a = coreCode ?? null;
    const b = workerCode ?? null;
    if (a === b) return true;
    return EQUIVALENT_CODE_SPELLINGS.some((e) => e.core === a && e.worker === b);
}

/**
 * 한 문장에 대한 코어/워커 판단을 각각 계산한다.
 * (allowlist · authorization(신원별) · tenant verify · tenant inject)
 */
async function decide(worker, sql, params, env) {
    const tenantCtx = { user_id: 'u1' };
    const injectPolicy = { ...TENANT_POLICY, mode: 'inject' };

    const coreAllow = validateSqlAllowlist(sql, ALLOWLIST, { strict: true });
    const wkAllow = worker.validateSqlAllowlist(sql, { strict: true });

    const authz = [];
    for (const identity of IDENTITIES) {
        const coreJwt = await coreJwtFor(identity.role);
        const token = identity.role ? signJwt({ role: identity.role, user_id: identity.role === 'admin' ? 'a1' : 'u1' }) : null;
        const req = { headers: new Headers(token ? { Authorization: 'Bearer ' + token } : {}) };
        const coreAuthz = evaluateSqlAuthorization(AUTHZ, sql, coreJwt);
        const wkAuthz = await worker._az_checkSql(sql, req, {}, env);
        authz.push({
            identity: identity.name,
            core: { ok: !!coreAuthz.ok, code: coreAuthz.code ?? null, rule: coreAuthz.rule ?? null, op: coreAuthz.op ?? null, table: coreAuthz.table ?? null },
            worker: { ok: !!wkAuthz.ok, code: wkAuthz.code ?? null, log: wkAuthz.log ?? null },
        });
    }

    const coreVerify = verifyTenantPolicy(sql, params, tenantCtx, TENANT_POLICY, { strict: true });
    const wkVerify = worker.verifyTenantPolicy(sql, params, tenantCtx, TENANT_POLICY, { strict: true });
    const coreInject = injectTenantPolicy(sql, params, tenantCtx, injectPolicy, { strict: true });
    const wkInject = worker.injectTenantPolicy(sql, params, tenantCtx, injectPolicy, { strict: true });

    return {
        allowlist: {
            core: { allowed: !!coreAllow.allowed, reason: snippet(coreAllow.reason) },
            worker: { allowed: !!wkAllow.allowed, reason: snippet(wkAllow.reason) },
        },
        authz,
        tenantVerify: {
            core: { ok: !!coreVerify.ok, code: coreVerify.code ?? null, table: coreVerify.table ?? null },
            worker: { ok: !!wkVerify.ok, code: wkVerify.code ?? null, table: wkVerify.table ?? null },
        },
        tenantInject: {
            core: { ok: !!coreInject.ok, code: coreInject.code ?? null, table: coreInject.table ?? null, injected: !!coreInject.injected, sql: coreInject.sql, params: coreInject.params },
            worker: { ok: !!wkInject.ok, code: wkInject.code ?? null, table: wkInject.table ?? null, injected: !!wkInject.injected, sql: wkInject.sql, params: wkInject.params },
        },
    };
}

/**
 * 두 판단을 비교해 불일치 레코드를 만든다. (없으면 null)
 */
function diffDecisions(kind, sql, params, tags, core, worker, extra = {}) {
    if (core.ok !== worker.ok) {
        return {
            kind, sql, params, tags,
            detail: `허용 여부 불일치 (core=${core.ok}, worker=${worker.ok})`,
            core, worker, ...extra,
        };
    }
    if (!codesEqual(core.code ?? null, worker.code ?? null)) {
        return {
            kind, sql, params, tags,
            detail: `오류 코드 불일치 (core=${core.code ?? null}, worker=${worker.code ?? null})`,
            core, worker, ...extra,
        };
    }
    return null;
}

/**
 * 공유 코퍼스를 코어/워커 양쪽 구현에 흘려보내 세 가지 판단을 대조한다.
 *
 * - CORPUS 의 모든 문장은 네 가지 판단이 **완전히 동일**해야 한다.
 * - KNOWN_DIVERGENCES 의 각 항목은 "문서화된 값 그대로"인지 확인한다.
 *   값이 달라지면(= 누군가 고쳤거나 새 드리프트가 생기면) 실패로 보고한다.
 *
 * @param {{ worker?: any, dir?: string, corpus?: Array<{sql: string, params?: unknown[], tags?: string[]}> }} [opts]
 * @returns {Promise<{ comparisons: number, counts: Record<string, number>, mismatches: any[], known: any[] }>}
 */
export async function runEquivalence(opts = {}) {
    let worker = opts.worker;
    let dir = opts.dir;
    if (!worker) {
        const loaded = await loadWorkerInternals();
        worker = loaded.mod;
        dir = loaded.dir;
    }

    const corpus = Array.isArray(opts.corpus) ? opts.corpus : CORPUS;
    const env = { JWT_SECRET };
    const mismatches = [];
    const counts = { allowlist: 0, authorization: 0, 'tenant-verify': 0, 'tenant-inject': 0 };
    let comparisons = 0;

    for (const entry of corpus) {
        const { sql, params } = entry;
        const tags = entry.tags || [];
        const d = await decide(worker, sql, params, env);

        // ── a) allowlist ────────────────────────────────────────
        comparisons++; counts.allowlist++;
        const allowDiff = diffDecisions('allowlist', sql, params, tags, d.allowlist.core, d.allowlist.worker);
        if (allowDiff) mismatches.push(allowDiff);

        // ── b) authorization (신원 3종 × 문장) ──────────────────
        for (const a of d.authz) {
            comparisons++; counts.authorization++;
            const authzDiff = diffDecisions(`authorization(${a.identity})`, sql, params, tags, a.core, a.worker);
            if (authzDiff) mismatches.push(authzDiff);
        }

        // ── c) tenant verify ───────────────────────────────────
        comparisons++; counts['tenant-verify']++;
        const vDiff = diffDecisions('tenant-verify', sql, params, tags, d.tenantVerify.core, d.tenantVerify.worker);
        if (vDiff) mismatches.push(vDiff);

        // ── c) tenant inject ───────────────────────────────────
        comparisons++; counts['tenant-inject']++;
        const iDiff = diffDecisions('tenant-inject', sql, params, tags, d.tenantInject.core, d.tenantInject.worker);
        if (iDiff) {
            mismatches.push(iDiff);
        } else if (d.tenantInject.core.ok && d.tenantInject.worker.ok) {
            const sameSql = d.tenantInject.core.sql === d.tenantInject.worker.sql;
            const sameParams = JSON.stringify(d.tenantInject.core.params ?? null) === JSON.stringify(d.tenantInject.worker.params ?? null);
            const sameInjected = d.tenantInject.core.injected === d.tenantInject.worker.injected;
            if (!sameSql || !sameParams || !sameInjected) {
                mismatches.push({
                    kind: 'tenant-inject(detail)',
                    sql, params, tags,
                    detail: `주입 결과 불일치 (injected core=${d.tenantInject.core.injected} worker=${d.tenantInject.worker.injected})`,
                    core: { injected: d.tenantInject.core.injected, sql: d.tenantInject.core.sql, params: d.tenantInject.core.params },
                    worker: { injected: d.tenantInject.worker.injected, sql: d.tenantInject.worker.sql, params: d.tenantInject.worker.params },
                });
            }
        }
    }

    // ── 알려진 진짜 차이: "여전히 문서화된 값인가" 확인 ────────
    const known = [];
    for (const kd of KNOWN_DIVERGENCES) {
        const d = await decide(worker, kd.sql, kd.params, env);
        let actualCore = null;
        let actualWorker = null;
        if (kd.kind === 'authorization') {
            const a = d.authz.find((x) => x.identity === (kd.identity || 'user')) || d.authz[0];
            actualCore = { ok: a.core.ok, code: a.core.code };
            actualWorker = { ok: a.worker.ok, code: a.worker.code };
        } else if (kd.kind === 'tenant-inject') {
            actualCore = { ok: d.tenantInject.core.ok, code: d.tenantInject.core.code };
            actualWorker = { ok: d.tenantInject.worker.ok, code: d.tenantInject.worker.code };
        } else if (kd.kind === 'tenant-verify') {
            actualCore = { ok: d.tenantVerify.core.ok, code: d.tenantVerify.core.code };
            actualWorker = { ok: d.tenantVerify.worker.ok, code: d.tenantVerify.worker.code };
        } else if (kd.kind === 'allowlist') {
            actualCore = { allowed: d.allowlist.core.allowed };
            actualWorker = { allowed: d.allowlist.worker.allowed };
        }
        const asDocumented = JSON.stringify(actualCore) === JSON.stringify(kd.core)
            && JSON.stringify(actualWorker) === JSON.stringify(kd.worker);
        known.push({
            id: kd.id,
            kind: kd.kind,
            sql: kd.sql,
            asDocumented,
            expected: { core: kd.core, worker: kd.worker },
            actual: { core: actualCore, worker: actualWorker },
            why: kd.why,
            impact: kd.impact,
            reachability: kd.reachability,
        });
        if (!asDocumented) {
            mismatches.push({
                kind: `known-divergence-changed(${kd.id})`,
                sql: kd.sql,
                params: kd.params,
                tags: ['known-divergence'],
                detail: '문서화된 알려진 차이와 실제 동작이 다릅니다. core/worker 를 수정했다면 이 항목을 갱신해야 합니다.',
                core: kd.core,
                worker: kd.worker,
                actual: { core: actualCore, worker: actualWorker },
            });
        }
    }

    if (!opts.worker && dir) {
        await fs.rm(dir, { recursive: true, force: true });
    }

    return { comparisons, counts, mismatches, known };
}

// ─────────────────────────────────────────────────────────────
// CLI
// ─────────────────────────────────────────────────────────────

function formatMismatch(m, index) {
    const lines = [];
    lines.push(`  [${index + 1}] ${m.kind}`);
    lines.push(`      SQL      : ${m.sql}`);
    if (m.params && m.params.length) lines.push(`      params   : ${JSON.stringify(m.params)}`);
    if (m.tags && m.tags.length) lines.push(`      tags     : ${m.tags.join(', ')}`);
    lines.push(`      detail   : ${m.detail}`);
    lines.push(`      core     : ${JSON.stringify(m.core)}`);
    lines.push(`      worker   : ${JSON.stringify(m.worker)}`);
    if (m.actual) lines.push(`      actual   : ${JSON.stringify(m.actual)}`);
    return lines.join('\n');
}

function formatKnown(k) {
    const lines = [];
    lines.push(`  - ${k.id}  (${k.kind})`);
    lines.push(`      SQL      : ${k.sql}`);
    lines.push(`      core     : ${JSON.stringify(k.expected.core)}`);
    lines.push(`      worker   : ${JSON.stringify(k.expected.worker)}`);
    lines.push(`      이유     : ${k.why}`);
    lines.push(`      영향     : ${k.impact}`);
    lines.push(`      도달성   : ${k.reachability}`);
    lines.push(`      상태     : ${k.asDocumented ? '문서화된 값과 일치 (기록 유지)' : '문서화된 값과 다름 ← 갱신 필요'}`);
    return lines.join('\n');
}

export async function main(argv = process.argv.slice(2), opts = {}) {
    const json = argv.includes('--json');
    let result;
    try {
        result = await runEquivalence(opts);
    } catch (err) {
        if (json) {
            console.log(JSON.stringify({ ok: false, error: String(err && err.stack || err) }, null, 2));
        } else {
            console.error('[dokkebi:worker-equivalence] 실행 실패: ' + (err && err.stack || err));
        }
        return 2;
    }

    const knownChanged = result.known.filter((k) => !k.asDocumented);
    const corpusSize = Array.isArray(opts.corpus) ? opts.corpus.length : CORPUS.length;

    if (json) {
        console.log(JSON.stringify({
            ok: result.mismatches.length === 0,
            corpusSize,
            comparisons: result.comparisons,
            counts: result.counts,
            mismatchCount: result.mismatches.length,
            mismatches: result.mismatches,
            knownDivergenceCount: result.known.length,
            knownDivergences: result.known,
        }, null, 2));
    } else {
        console.log('[dokkebi:worker-equivalence] 워커 ↔ 코어 보안 판단 동등성 검증');
        console.log(`  코퍼스 SQL 수   : ${corpusSize}`);
        console.log(`  비교 횟수       : ${result.comparisons}`);
        console.log(`    allowlist     : ${result.counts.allowlist}`);
        console.log(`    authorization : ${result.counts.authorization}`);
        console.log(`    tenant verify : ${result.counts['tenant-verify']}`);
        console.log(`    tenant inject : ${result.counts['tenant-inject']}`);
        console.log(`  미지의 불일치   : ${result.mismatches.length}`);
        if (result.mismatches.length) {
            console.log('');
            for (let i = 0; i < result.mismatches.length; i++) {
                console.log(formatMismatch(result.mismatches[i], i));
                console.log('');
            }
        }
        console.log(`  알려진 차이     : ${result.known.length} (문서화됨 — src 수정 없이 기록만 유지)`);
        if (result.known.length) {
            console.log('');
            for (const k of result.known) {
                console.log(formatKnown(k));
                console.log('');
            }
        }
        if (result.mismatches.length) {
            console.log('  결과             : FAIL (코어/워커 판단이 어긋남)');
        } else if (knownChanged.length) {
            console.log('  결과             : FAIL (알려진 차이의 기록이 현재 동작과 다름 — 갱신 필요)');
        } else {
            console.log('  결과             : PASS (모든 판단이 일치)');
        }
    }

    return result.mismatches.length === 0 ? 0 : 1;
}

const isMain = (() => {
    try {
        const entry = process.argv[1] ? pathToFileURL(path.resolve(process.argv[1])).href : '';
        return entry === import.meta.url;
    } catch {
        return false;
    }
})();

if (isMain) {
    const code = await main();
    process.exitCode = code;
}
