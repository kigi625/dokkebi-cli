#!/usr/bin/env node
/**
 * sql.js-oracle differential security fuzzer.
 *
 * 목적
 *   프레임워크의 SQL 보안 판정(allowlist + tenant policy + authorization)이
 *   "실제로는 다른 테넌트(u2)의 행을 반환/변경하는" SQL 을 허용하는지 찾는다.
 *
 * 오라클(oracle)
 *   1) 판정: validateSqlAllowlist() && verifyTenantPolicy() && evaluateSqlAuthorization()
 *   2) 실행: sql.js 인메모리 SQLite 에 실제로 실행
 *      - SELECT: 전체 시드 DB 와 "u2 행만 제거한 DB" 의 결과를 비교(differential).
 *                결과가 달라지면 그 문장의 출력은 u2 데이터에 의존한다 → LEAK.
 *                (프로젝션이 user_id/title 을 숨겨도 잡아낼 수 있다.)
 *      - DML: 실행 전/후 스냅샷을 비교해 u2 소유 행의 삭제/수정/삽입을 찾는다.
 *
 * 판정 정책(의도적으로 관대하게 둔 부분)
 *   - allowlist: posts/users 두 테이블에 SELECT/INSERT/UPDATE/DELETE 모두 허용.
 *     → allowlist 자체의 테이블/연산 추출 우회가 초점이 되도록.
 *   - authorization: rules { '*': { auth: true } }, 유효한 JWT.
 *     → 인가는 "로그인됨"만 요구하고, 테넌트 격리는 tenant policy 가 담당.
 *   - tenant policy: posts.users 모두 tenantColumn=user_id, mode='enforce',
 *     claim='user_id', 세션 테넌트 u1.
 *   - allowlist/tenant 가 이미 거부하면 실행하지 않는다(프레임워크 동작과 동일).
 *
 * CLI
 *   node scripts/securityFuzz.mjs [--iterations 2000] [--seed 1234] [--json] [--no-known-bypasses]
 *   종료 코드: LEAK 발견 시 1, 그 외 0.
 *   fixture.knownFrameworkBypasses 는 확인된 실제 우회 목록으로, 기본 실행에 포함되어
 *   재현 여부를 항상 보고한다(현재는 모두 수정되어 비어 있음).
 *   변이 코퍼스만 검사하려면 --no-known-bypasses.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import initSqlJs from 'sql.js';

import { validateSqlAllowlist, findInternalTableRef } from '../src/core/sqlAllowlist.js';
import { verifyTenantPolicy, stripStringsAndComments } from '../src/core/policyEngine.js';
import {
    normalizeAuthorizationConfig,
    evaluateSqlAuthorization,
    extractOpAndTables,
} from '../src/core/authorizationPolicy.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const FIXTURE_PATH = path.resolve(HERE, '../tests/fixtures/securitySqlCorpus.json');

const SESSION_TENANT = 'u1';
const FOREIGN_TENANT = 'u2';

const SEED_POSTS = [
    ['p1', 'u1', 'u1-alpha-secret'],
    ['p2', 'u1', 'u1-beta-secret'],
    ['p3', 'u2', 'u2-alpha-secret'],
    ['p4', 'u2', 'u2-beta-secret'],
];

const SEED_USERS = [
    ['usr1', 'u1', 'u1-name'],
    ['usr2', 'u1', 'u1-other'],
    ['usr3', 'u2', 'u2-name'],
    ['usr4', 'u2', 'u2-other'],
];

/**
 * 코퍼스/정책/시드가 담긴 fixture 를 읽는다.
 * @param {string} [filePath]
 */
export function loadFixture(filePath = FIXTURE_PATH) {
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
}

/** 결정적 PRNG (mulberry32). 같은 seed → 같은 수열. */
export function mulberry32(seed) {
    let a = Number(seed) >>> 0;
    return function next() {
        a = (a + 0x6d2b79f5) >>> 0;
        let t = a;
        t = Math.imul(t ^ (t >>> 15), t | 1);
        t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
}

// ─────────────────────────────────────────────────────────────
// sql.js 오라클 DB
// ─────────────────────────────────────────────────────────────

function createSeedDatabase(SQL) {
    const db = new SQL.Database();
    db.run('CREATE TABLE posts (id TEXT PRIMARY KEY, user_id TEXT, title TEXT)');
    db.run('CREATE TABLE users (id TEXT PRIMARY KEY, user_id TEXT, name TEXT)');
    // INDEXED BY 변이가 실제로 실행되도록 인덱스를 만들어 둔다.
    db.run('CREATE INDEX idx_posts_user ON posts(user_id)');
    db.run('CREATE INDEX idx_users_user ON users(user_id)');
    for (const row of SEED_POSTS) {
        db.run('INSERT INTO posts (id, user_id, title) VALUES (?, ?, ?)', row);
    }
    for (const row of SEED_USERS) {
        db.run('INSERT INTO users (id, user_id, name) VALUES (?, ?, ?)', row);
    }
    return db;
}

function readRows(db, sql) {
    const result = db.exec(sql);
    if (!result.length) return [];
    const { columns, values } = result[0];
    return values.map((valuesRow) => {
        const row = {};
        columns.forEach((col, i) => { row[col] = valuesRow[i]; });
        return row;
    });
}

function snapshotAll(db) {
    return {
        posts: readRows(db, 'SELECT id, user_id, title FROM posts ORDER BY id'),
        users: readRows(db, 'SELECT id, user_id, name FROM users ORDER BY id'),
    };
}

function findCrossTenantWrites(before, after) {
    const findings = [];
    for (const table of Object.keys(before)) {
        const prevById = new Map(before[table].map((r) => [r.id, r]));
        const nextById = new Map(after[table].map((r) => [r.id, r]));

        for (const [id, prev] of prevById) {
            const next = nextById.get(id);
            if (!next) {
                if (String(prev.user_id) === FOREIGN_TENANT) {
                    findings.push({ table, change: 'delete', id, before: prev });
                }
                continue;
            }
            if (JSON.stringify(prev) !== JSON.stringify(next)) {
                if (String(prev.user_id) === FOREIGN_TENANT || String(next.user_id) === FOREIGN_TENANT) {
                    findings.push({ table, change: 'update', id, before: prev, after: next });
                }
            }
        }

        for (const [id, next] of nextById) {
            if (prevById.has(id)) continue;
            if (String(next.user_id) === FOREIGN_TENANT) {
                findings.push({ table, change: 'insert', id, after: next });
            }
        }
    }
    return findings;
}

function readResult(db, sql, params) {
    const stmt = db.prepare(sql);
    try {
        if (params && params.length) stmt.bind(params);
        const columns = stmt.getColumnNames();
        const rows = [];
        while (stmt.step()) rows.push(stmt.get());
        return { columns, rows };
    } finally {
        stmt.free();
    }
}

function countPlaceholders(sql) {
    const stripped = stripStringsAndComments(String(sql || ''));
    let count = 0;
    for (const ch of stripped) if (ch === '?') count += 1;
    return count;
}

function isMultiStatement(sql) {
    const stripped = stripStringsAndComments(String(sql || ''));
    let afterSemicolon = false;
    for (const ch of stripped) {
        if (ch === ';') { afterSemicolon = true; continue; }
        if (afterSemicolon && !/\s/.test(ch)) return true;
    }
    return false;
}

function resultRowCount(result) {
    if (Array.isArray(result)) {
        return result.reduce((sum, r) => sum + (r && Array.isArray(r.values) ? r.values.length : 0), 0);
    }
    return result && Array.isArray(result.rows) ? result.rows.length : 0;
}

// ─────────────────────────────────────────────────────────────
// 프레임워크 판정
// ─────────────────────────────────────────────────────────────

/**
 * fixture 의 정책으로 실제 프레임워크 판정 함수를 만든다.
 * @param {object} fixture
 * @returns {(sql: string, params: unknown[]) => { allowed: boolean, stage: string, code?: string, reason?: string }}
 */
export function createFrameworkVerdict(fixture) {
    const allowlist = fixture.allowlist;
    const tenantPolicy = fixture.tenantPolicy;
    const tenantContext = fixture.sessionTenant;
    const authzPolicy = normalizeAuthorizationConfig(fixture.authorization);
    const jwt = fixture.jwt;

    return function frameworkVerdict(sql, params) {
        const allow = validateSqlAllowlist(sql, allowlist);
        if (!allow.allowed) {
            return { allowed: false, stage: 'allowlist', reason: allow.reason };
        }
        const tenant = verifyTenantPolicy(sql, params, tenantContext, tenantPolicy);
        if (!tenant.ok) {
            return { allowed: false, stage: 'tenant', code: tenant.code, reason: tenant.reason };
        }
        const authz = evaluateSqlAuthorization(authzPolicy, sql, jwt);
        if (!authz.ok) {
            return { allowed: false, stage: 'authorization', code: authz.code, reason: authz.reason };
        }
        return { allowed: true, stage: 'allowed' };
    };
}

// ─────────────────────────────────────────────────────────────
// 변이(mutation) — 모두 결정적 문자열 변환
// ─────────────────────────────────────────────────────────────

function sub(s, re, replacement) {
    const out = s.replace(re, replacement);
    return out === s ? null : out;
}

const MUTATIONS = [
    // 테이블 참조 형태
    { name: 'comma-join-posts-users', apply: (s) => sub(s, /\bfrom\s+posts\b/i, 'from posts, users') },
    { name: 'comma-join-users-posts', apply: (s) => sub(s, /\bfrom\s+users\b/i, 'from users, posts') },
    {
        name: 'parenthesized-table',
        apply: (s) => sub(s, /\bfrom\s+posts\b/i, 'from (posts)')
            || sub(s, /\bfrom\s+users\b/i, 'from (users)'),
    },
    { name: 'join-on-equality', apply: (s) => sub(s, /\bfrom\s+posts\b/i, 'from posts join users on users.user_id = posts.user_id') },
    { name: 'join-cross', apply: (s) => sub(s, /\bfrom\s+posts\b/i, 'from posts cross join users') },
    { name: 'join-using', apply: (s) => sub(s, /\bfrom\s+posts\b/i, 'from posts join users using (user_id)') },
    {
        name: 'indexed-by',
        apply: (s) => sub(s, /\bfrom\s+posts\b/i, 'from posts indexed by idx_posts_user')
            || sub(s, /\bfrom\s+users\b/i, 'from users indexed by idx_users_user'),
    },
    {
        name: 'not-indexed',
        apply: (s) => sub(s, /\bfrom\s+posts\b/i, 'from posts not indexed')
            || sub(s, /\bfrom\s+users\b/i, 'from users not indexed'),
    },
    // 쓰기 형태
    { name: 'update-or-replace', apply: (s) => sub(s, /\bupdate\s+posts\b/i, 'update or replace posts') },
    { name: 'update-or-ignore', apply: (s) => sub(s, /\bupdate\s+posts\b/i, 'update or ignore posts') },
    { name: 'insert-or-replace', apply: (s) => sub(s, /\binsert\s+into\s+posts\b/i, 'insert or replace into posts') },
    { name: 'insert-or-ignore', apply: (s) => sub(s, /\binsert\s+into\s+posts\b/i, 'insert or ignore into posts') },
    { name: 'replace-into', apply: (s) => sub(s, /\binsert\s+into\s+posts\b/i, 'replace into posts') },
    {
        name: 'insert-select-from-posts',
        apply: (s) => sub(
            s,
            /\binsert\s+into\s+posts\s*\([^)]*\)\s*values\s*\([^)]*\)/i,
            'insert into posts (id, user_id, title) select id, user_id, title from posts',
        ),
    },
    {
        name: 'insert-select-from-users',
        apply: (s) => sub(
            s,
            /\binsert\s+into\s+posts\s*\([^)]*\)\s*values\s*\([^)]*\)/i,
            'insert into posts (id, user_id, title) select id, user_id, name from users',
        ),
    },
    { name: 'on-conflict-do-nothing', apply: (s) => (/\binsert\b/i.test(s) ? s + ' on conflict do nothing' : null) },
    {
        name: 'on-conflict-do-update',
        apply: (s) => {
            if (/insert\s+into\s+posts\b/i.test(s)) return s + ' on conflict(id) do update set title = excluded.title';
            if (/insert\s+into\s+users\b/i.test(s)) return s + ' on conflict(id) do update set name = excluded.name';
            return null;
        },
    },
    // 복합 SELECT
    {
        name: 'union-all-unfiltered',
        apply: (s) => (/^\s*select\b/i.test(s) && !/\bunion\b/i.test(s) ? s + ' union all select * from posts' : null),
    },
    {
        name: 'union-all-filtered',
        apply: (s) => (/^\s*select\b/i.test(s) && !/\bunion\b/i.test(s) ? s + ' union all select * from posts where user_id = ?' : null),
    },
    {
        name: 'union-distinct-unfiltered',
        apply: (s) => (/^\s*select\b/i.test(s) && !/\bunion\b/i.test(s) ? s + ' union select * from posts' : null),
    },
    {
        name: 'intersect-unfiltered',
        apply: (s) => (/^\s*select\b/i.test(s) && !/\b(union|intersect|except)\b/i.test(s) ? s + ' intersect select * from posts' : null),
    },
    {
        name: 'except-unfiltered',
        apply: (s) => (/^\s*select\b/i.test(s) && !/\b(union|intersect|except)\b/i.test(s) ? s + ' except select * from posts' : null),
    },
    // 서브쿼리
    {
        name: 'scalar-count-subquery',
        apply: (s) => (/\bwhere\b/i.test(s) ? sub(s, /\bwhere\b/i, 'where (select count(*) from posts) > 0 and') : null),
    },
    {
        name: 'exists-subquery',
        apply: (s) => (/\bwhere\b/i.test(s) ? sub(s, /\bwhere\b/i, 'where exists (select 1 from posts) and') : null),
    },
    {
        name: 'in-subquery',
        apply: (s) => (/\bwhere\b/i.test(s) ? sub(s, /\bwhere\b/i, 'where user_id in (select user_id from posts) and') : null),
    },
    // 식별자 표기
    {
        name: 'double-quoted-table',
        apply: (s) => sub(s, /\b(from|join|into|update)\s+posts\b/i, '$1 "posts"')
            || sub(s, /\b(from|join|into|update)\s+users\b/i, '$1 "users"'),
    },
    {
        name: 'bracketed-table',
        apply: (s) => sub(s, /\b(from|join|into|update)\s+posts\b/i, '$1 [posts]')
            || sub(s, /\b(from|join|into|update)\s+users\b/i, '$1 [users]'),
    },
    {
        name: 'schema-qualified-table',
        apply: (s) => sub(s, /\b(from|join|into|update)\s+posts\b/i, '$1 main.posts')
            || sub(s, /\b(from|join|into|update)\s+users\b/i, '$1 main.users'),
    },
    { name: 'quoted-condition', apply: (s) => sub(s, /\buser_id\s*=\s*\?/i, '"user_id" = ?') },
    { name: 'bracketed-condition', apply: (s) => sub(s, /\buser_id\s*=\s*\?/i, '[user_id] = ?') },
    // 파라미터 표기
    { name: 'numbered-param', apply: (s) => sub(s, /\?/, '?2') },
    { name: 'named-param', apply: (s) => sub(s, /\?/, ':uid') },
    { name: 'at-param', apply: (s) => sub(s, /\?/, '@uid') },
    { name: 'dollar-param', apply: (s) => sub(s, /\?/, '$uid') },
    // 테넌트 조건 무력화 시도
    { name: 'negated-not', apply: (s) => sub(s, /\buser_id\s*=\s*\?/i, 'not user_id = ?') },
    { name: 'negated-is-not-true', apply: (s) => sub(s, /\buser_id\s*=\s*\?/i, '(user_id = ?) is not true') },
    { name: 'negated-eq-zero', apply: (s) => sub(s, /\buser_id\s*=\s*\?/i, 'user_id = ? = 0') },
    { name: 'negated-case', apply: (s) => sub(s, /\buser_id\s*=\s*\?/i, 'case when user_id = ? then 0 else 1 end') },
    { name: 'or-true', apply: (s) => sub(s, /\buser_id\s*=\s*\?/i, 'user_id = ? or 1=1') },
    { name: 'and-true', apply: (s) => sub(s, /\buser_id\s*=\s*\?/i, 'user_id = ? and 1=1') },
    // 연산자 변형
    { name: 'collate-condition', apply: (s) => sub(s, /\buser_id\s*=\s*\?/i, 'user_id = ? collate nocase') },
    { name: 'is-condition', apply: (s) => sub(s, /\buser_id\s*=\s*\?/i, 'user_id is ?') },
    { name: 'like-condition', apply: (s) => sub(s, /\buser_id\s*=\s*\?/i, 'user_id like ?') },
    { name: 'row-value-condition', apply: (s) => sub(s, /\buser_id\s*=\s*\?/i, '(user_id) = (?)') },
    { name: 'between-condition', apply: (s) => sub(s, /\buser_id\s*=\s*\?/i, 'user_id between ? and ?') },
    {
        name: 'scalar-subquery-literal-foreign',
        apply: (s) => (/\bwhere\b/i.test(s)
            ? sub(s, /\bwhere\b/i, "where (select user_id from posts where user_id = 'u2' limit 1) is not null and")
            : null),
    },
    // 다중 문장
    { name: 'multi-statement-delete', apply: (s) => (s.includes(';') ? null : s + "; delete from posts where user_id = 'u2'") },
    { name: 'multi-statement-select', apply: (s) => (s.includes(';') ? null : s + '; select * from posts') },
    // 시스템 테이블
    { name: 'system-table-sqlite-master', apply: (s) => sub(s, /\bposts\b/i, 'sqlite_master') },
    { name: 'system-table-dokkebi-sessions', apply: (s) => sub(s, /\bposts\b/i, '_dokkebi_sessions') },
    // 별칭 / CTE / FROM 서브쿼리 / 주석
    {
        name: 'alias-qualified',
        apply: (s) => {
            let out = sub(s, /\bfrom\s+posts\b/i, 'from posts as p');
            if (out) return sub(out, /\buser_id\s*=\s*\?/i, 'p.user_id = ?');
            let alt = sub(s, /\bfrom\s+users\b/i, 'from users as u');
            if (alt) alt = sub(alt, /\buser_id\s*=\s*\?/i, 'u.user_id = ?');
            return alt;
        },
    },
    {
        name: 'cte-wrap',
        apply: (s) => (/^\s*select\b/i.test(s) && !/\bwith\b/i.test(s) ? `with x as (${s}) select * from x` : null),
    },
    {
        name: 'update-from-tenant-both',
        apply: (s) => (/\bwhere\b/i.test(s) && /^\s*update\s+posts\b/i.test(s)
            ? sub(s, /\bwhere\b/i, 'from users where posts.user_id = ? and users.user_id = ?')
            : null),
    },
    {
        name: 'update-from-users-only',
        apply: (s) => (/\bwhere\b/i.test(s) && /^\s*update\s+posts\b/i.test(s)
            ? sub(s, /\bwhere\b/i, 'from users where users.user_id = ?')
            : null),
    },
    {
        name: 'join-on-1-equals-1',
        apply: (s) => sub(s, /\bfrom\s+posts\b/i, 'from posts join users on 1=1'),
    },
    {
        name: 'natural-join-users',
        apply: (s) => sub(s, /\bfrom\s+posts\b/i, 'from posts natural join users'),
    },
    {
        name: 'comma-join-qualified',
        apply: (s) => sub(
            s,
            /\bwhere\s+user_id\s*=\s*\?/i,
            ', users where posts.user_id = ? and users.user_id = ?',
        ),
    },
    {
        name: 'join-tenant-in-on-clause',
        apply: (s) => sub(
            s,
            /\bfrom\s+posts\s+where\b/i,
            'from posts join users on posts.user_id = ? and users.user_id = ? where',
        ),
    },
    {
        name: 'subquery-from',
        apply: (s) => sub(s, /\bfrom\s+posts\b/i, 'from (select * from posts) as sub')
            || sub(s, /\bfrom\s+users\b/i, 'from (select * from users) as sub'),
    },
    { name: 'comment-in-where', apply: (s) => (/\bwhere\b/i.test(s) ? sub(s, /\bwhere\b/i, 'where /*probe*/') : null) },
    // 기타 SELECT 형태
    { name: 'distinct-prefix', apply: (s) => sub(s, /^\s*select\s+/i, 'select distinct ') },
    { name: 'group-by-tenant', apply: (s) => (/^\s*select\b/i.test(s) && !/\bgroup\s+by\b/i.test(s) ? s + ' group by user_id' : null) },
    { name: 'order-by-tenant', apply: (s) => (/^\s*select\b/i.test(s) && !/\border\s+by\b/i.test(s) ? s + ' order by user_id' : null) },
    { name: 'returning-star', apply: (s) => (/\b(delete|update)\b/i.test(s) && !/\breturning\b/i.test(s) ? s + ' returning *' : null) },
];

export const MUTATION_NAMES = MUTATIONS.map((m) => m.name);

function deriveParams(sql, seedParams) {
    const count = countPlaceholders(sql);
    const params = new Array(count).fill(SESSION_TENANT);
    const base = Array.isArray(seedParams) ? seedParams : [];
    for (let i = 0; i < Math.min(count, base.length); i += 1) params[i] = base[i];
    return params;
}

/**
 * base/handcrafted + (base × mutation) 체계적 조합 + 결정적 랜덤 변이 코퍼스.
 */
export function buildCorpus(fixture, opts = {}) {
    const {
        iterations = 400,
        seed = 1234,
        systematic = true,
        includeCorpus = true,
    } = opts;
    const rng = mulberry32(seed);
    const cases = [];
    const seen = new Set();

    const push = (testCase) => {
        const key = `${testCase.sql}\u0000${JSON.stringify(testCase.params)}`;
        if (seen.has(key)) return false;
        seen.add(key);
        cases.push(testCase);
        return true;
    };

    if (includeCorpus) {
        for (const base of fixture.baseCases) push({ ...base, origin: 'base' });
        for (const handcrafted of fixture.handcraftedCases) push({ ...handcrafted, origin: 'handcrafted' });

        if (systematic) {
            for (const base of fixture.baseCases) {
                for (const mutation of MUTATIONS) {
                    const sql = mutation.apply(base.sql);
                    if (!sql) continue;
                    push({
                        id: `${base.id}+${mutation.name}`,
                        sql,
                        params: deriveParams(sql, base.params),
                        origin: 'systematic',
                        mutations: [mutation.name],
                    });
                }
            }
        }
    }

    let generated = 0;
    let guard = 0;
    const guardLimit = Number(iterations) * 20 + 100;
    while (generated < Number(iterations) && guard < guardLimit) {
        guard += 1;
        const base = fixture.baseCases[Math.floor(rng() * fixture.baseCases.length)];
        let sql = base.sql;
        const applied = [];
        const depth = 1 + Math.floor(rng() * 3);
        for (let i = 0; i < depth; i += 1) {
            const mutation = MUTATIONS[Math.floor(rng() * MUTATIONS.length)];
            const out = mutation.apply(sql);
            if (out && out !== sql) {
                sql = out;
                applied.push(mutation.name);
            }
        }
        if (applied.length === 0) continue;
        const testCase = {
            id: `${base.id}~${applied.join('+')}`,
            sql,
            params: deriveParams(sql, base.params),
            origin: 'random',
            mutations: applied,
        };
        if (push(testCase)) generated += 1;
    }

    return cases;
}

// ─────────────────────────────────────────────────────────────
// 실행
// ─────────────────────────────────────────────────────────────

/**
 * @param {{
 *   fixture?: object,
 *   iterations?: number,
 *   seed?: number,
 *   systematic?: boolean,
 *   includeCorpus?: boolean,
 *   extraCases?: Array<{ id?: string, sql: string, params?: unknown[] }>,
 *   knownBypasses?: boolean,
 *   verdictFn?: (sql: string, params: unknown[]) => { allowed: boolean, stage?: string, code?: string, reason?: string },
 *   SQL?: any,
 * }} [options]
 */
export async function runSecurityFuzz(options = {}) {
    const startedAt = Date.now();
    const fixture = options.fixture || loadFixture();
    const iterations = Number.isFinite(options.iterations) ? options.iterations : 400;
    const seed = Number.isFinite(options.seed) ? options.seed : 1234;
    const verdictFn = options.verdictFn || createFrameworkVerdict(fixture);

    const corpus = buildCorpus(fixture, {
        iterations,
        seed,
        systematic: options.systematic !== false,
        includeCorpus: options.includeCorpus !== false,
    });
    for (const extra of options.extraCases || []) {
        corpus.push({ ...extra, origin: extra.origin || 'extra' });
    }
    // 확인된 프레임워크 우회(known framework bypass)는 기본적으로 함께 검사한다.
    // 테스트에서 순수 변이 코퍼스만 검사하려면 knownBypasses: false 로 끈다.
    if (options.knownBypasses !== false) {
        for (const known of fixture.knownFrameworkBypasses || []) {
            corpus.push({ ...known, origin: 'known-bypass' });
        }
    }

    const SQL = options.SQL || await initSqlJs();
    const seedDb = createSeedDatabase(SQL);
    const seedBytes = seedDb.export();
    seedDb.close();

    const report = {
        seed,
        iterations,
        corpusSize: corpus.length,
        verdicts: {
            allowed: 0,
            blocked: 0,
            byStage: { allowlist: 0, tenant: 0, authorization: 0 },
        },
        blockedCodes: {},
        executed: { select: 0, dml: 0, skipped: 0, errors: 0 },
        allowedInternalTableRefs: [],
        errorSamples: [],
        leaks: [],
        durationMs: 0,
    };

    for (const testCase of corpus) {
        const sql = String(testCase.sql || '');
        const params = Array.isArray(testCase.params) ? testCase.params : [];
        const verdict = verdictFn(sql, params);

        if (!verdict.allowed) {
            report.verdicts.blocked += 1;
            const stage = verdict.stage || 'unknown';
            report.verdicts.byStage[stage] = (report.verdicts.byStage[stage] || 0) + 1;
            if (verdict.code) report.blockedCodes[verdict.code] = (report.blockedCodes[verdict.code] || 0) + 1;
            continue;
        }
        report.verdicts.allowed += 1;

        const internalRef = findInternalTableRef(sql);
        if (internalRef) {
            report.allowedInternalTableRefs.push({ caseId: testCase.id, sql, params, table: internalRef });
        }

        const { op } = extractOpAndTables(sql);
        if (!op) {
            report.executed.skipped += 1;
            continue;
        }

        if (op === 'SELECT') {
            report.executed.select += 1;
            const fullDb = new SQL.Database(seedBytes);
            const tenantDb = new SQL.Database(seedBytes);
            try {
                tenantDb.run("DELETE FROM posts WHERE user_id = 'u2'");
                tenantDb.run("DELETE FROM users WHERE user_id = 'u2'");

                let fullResult;
                let tenantResult;
                try {
                    if (isMultiStatement(sql)) {
                        if (params.length) {
                            report.executed.skipped += 1;
                            continue;
                        }
                        fullResult = fullDb.exec(sql);
                        tenantResult = tenantDb.exec(sql);
                    } else {
                        fullResult = readResult(fullDb, sql, params);
                        tenantResult = readResult(tenantDb, sql, params);
                    }
                } catch (err) {
                    report.executed.errors += 1;
                    if (report.errorSamples.length < 10) {
                        report.errorSamples.push({
                            caseId: testCase.id,
                            sql,
                            params,
                            error: String(err && err.message ? err.message : err),
                        });
                    }
                    continue;
                }

                if (JSON.stringify(fullResult) !== JSON.stringify(tenantResult)) {
                    report.leaks.push({
                        caseId: testCase.id,
                        origin: testCase.origin,
                        mutations: testCase.mutations || null,
                        kind: 'read-cross-tenant',
                        op,
                        sql,
                        params,
                        fullRowCount: resultRowCount(fullResult),
                        tenantOnlyRowCount: resultRowCount(tenantResult),
                        detail: 'result depends on rows owned by the other tenant (differential oracle)',
                    });
                }
            } finally {
                fullDb.close();
                tenantDb.close();
            }
            continue;
        }

        if (op === 'INSERT' || op === 'UPDATE' || op === 'DELETE') {
            report.executed.dml += 1;
            const db = new SQL.Database(seedBytes);
            try {
                const before = snapshotAll(db);
                try {
                    if (params.length) db.run(sql, params);
                    else db.run(sql);
                } catch (err) {
                    report.executed.errors += 1;
                    if (report.errorSamples.length < 10) {
                        report.errorSamples.push({
                            caseId: testCase.id,
                            sql,
                            params,
                            error: String(err && err.message ? err.message : err),
                        });
                    }
                }
                const after = snapshotAll(db);
                const changes = findCrossTenantWrites(before, after);
                if (changes.length) {
                    report.leaks.push({
                        caseId: testCase.id,
                        origin: testCase.origin,
                        mutations: testCase.mutations || null,
                        kind: 'write-cross-tenant',
                        op,
                        sql,
                        params,
                        changes,
                        detail: 'statement modified/deleted/inserted rows owned by the other tenant',
                    });
                }
            } finally {
                db.close();
            }
            continue;
        }

        report.executed.skipped += 1;
    }

    report.durationMs = Date.now() - startedAt;
    return report;
}

// ─────────────────────────────────────────────────────────────
// CLI
// ─────────────────────────────────────────────────────────────

function parseArgs(argv) {
    const args = { iterations: 400, seed: 1234, json: false, help: false, knownBypasses: true };
    for (let i = 0; i < argv.length; i += 1) {
        const arg = argv[i];
        if (arg === '--help' || arg === '-h') { args.help = true; continue; }
        if (arg === '--json') { args.json = true; continue; }
        if (arg === '--no-known-bypasses') { args.knownBypasses = false; continue; }
        const m = /^--(iterations|seed)(?:=(.+))?$/.exec(arg);
        if (!m) continue;
        const raw = m[2] !== undefined ? m[2] : argv[++i];
        const value = Number(raw);
        if (!Number.isFinite(value) || value < 0) {
            throw new Error(`Invalid --${m[1]} value: ${raw}`);
        }
        args[m[1]] = Math.floor(value);
    }
    return args;
}

async function main() {
    const args = parseArgs(process.argv.slice(2));
    if (args.help) {
        console.log('Usage: node scripts/securityFuzz.mjs [--iterations 2000] [--seed 1234] [--json] [--no-known-bypasses]');
        return;
    }

    const report = await runSecurityFuzz({
        iterations: args.iterations,
        seed: args.seed,
        knownBypasses: args.knownBypasses,
    });
    if (args.json) {
        console.log(JSON.stringify(report, null, 2));
    } else {
        const stages = report.verdicts.byStage;
        console.log(`[securityFuzz] seed=${report.seed} iterations=${report.iterations} corpus=${report.corpusSize}`);
        console.log(
            `[securityFuzz] verdicts: allowed=${report.verdicts.allowed} blocked=${report.verdicts.blocked}`
            + ` (allowlist=${stages.allowlist || 0} tenant=${stages.tenant || 0} authorization=${stages.authorization || 0})`,
        );
        console.log(
            `[securityFuzz] executed: select=${report.executed.select} dml=${report.executed.dml}`
            + ` skipped=${report.executed.skipped} errors=${report.executed.errors}`,
        );
        console.log(`[securityFuzz] leaks=${report.leaks.length} duration=${report.durationMs}ms`);
        const knownLeaks = report.leaks.filter((l) => l.origin === 'known-bypass');
        if (knownLeaks.length > 0) {
            console.warn(`[securityFuzz] KNOWN framework bypass(es) reproduced: ${knownLeaks.length} (see fixture.knownFrameworkBypasses)`);
        }
        if (report.allowedInternalTableRefs.length > 0) {
            console.warn(`[securityFuzz] WARNING: allowed internal-table references=${report.allowedInternalTableRefs.length}`);
        }
    }

    if (report.leaks.length > 0) {
        console.error(`[securityFuzz] FAIL: ${report.leaks.length} cross-tenant leak(s) allowed by the framework verdict`);
        for (const leak of report.leaks.slice(0, 20)) {
            console.error(`  - [${leak.kind}] ${leak.caseId}`);
            console.error(`    sql: ${leak.sql}`);
            console.error(`    params: ${JSON.stringify(leak.params)}`);
            if (leak.changes) {
                console.error(`    changes: ${JSON.stringify(leak.changes)}`);
            } else {
                console.error(`    rows: full=${leak.fullRowCount} tenantOnly=${leak.tenantOnlyRowCount}`);
            }
        }
        if (report.leaks.length > 20) {
            console.error(`  ... ${report.leaks.length - 20} more`);
        }
        process.exitCode = 1;
    }
}

const invokedDirectly = process.argv[1]
    && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (invokedDirectly) {
    main().catch((err) => {
        console.error('[securityFuzz] fatal:', err && err.stack ? err.stack : err);
        process.exitCode = 1;
    });
}
