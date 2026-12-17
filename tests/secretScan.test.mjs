/**
 * 시크릿 스캔 테스트 — 탐지/마스킹/제외/감사 연동.
 *
 * 실행: node --test tests/secretScan.test.mjs
 *
 * 주의: 이 파일 자체도 `dok security --audit` 의 스캔 대상이므로,
 * 실제 토큰 형태의 문자열을 소스에 그대로 두지 않는다 (전부 런타임 조립).
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import {
    scanSecrets,
    maskSecret,
    isPlaceholderValue,
    formatSecretsReport,
} from '../src/core/secretScan.js';
import { collectSecurityAudit, formatSecurityAudit } from '../src/core/securityAudit.js';

const join = (...parts) => parts.join('');

/** 명백히 가짜인 픽스처 값 (문자열 조립으로 소스에 원문이 남지 않게 한다). */
const FAKE = {
    aws: join('AKIA', 'ABCDEFGHIJKLMNOP'),
    github: join('ghp_', 'A1b2'.repeat(8)),
    slack: join('xoxb-', '1234567890', '-abcdefghijkl'),
    stripe: join('sk_live_', 'a1'.repeat(12)),
    google: join('AIza', 'B2'.repeat(17), 'c'),
    generic: join('sk-', 'a1b2c3d4e5f6g7h8i9j0'),
    jwt: join('a1B2c3D4e5F6g7H8', 'i9J0k1L2m3N4o5P6'),
    capability: join('c1D2e3F4g5H6', 'i7J8k9L0m1N2o3P4'),
    pem: join('-----BEGIN', ' RSA ', 'PRIVATE KEY', '-----'),
};

async function makeProject(files = {}) {
    const root = await fs.mkdtemp(path.join(os.tmpdir(), 'dok-secret-scan-'));
    for (const [rel, content] of Object.entries(files)) {
        const abs = path.join(root, rel);
        await fs.mkdir(path.dirname(abs), { recursive: true });
        await fs.writeFile(abs, content, 'utf-8');
    }
    return root;
}

async function withProject(files, fn) {
    const root = await makeProject(files);
    try {
        return await fn(root);
    } finally {
        await fs.rm(root, { recursive: true, force: true });
    }
}

test('maskSecret: 원문을 노출하지 않고 앞4 + *** + 뒤2 로 마스킹', () => {
    assert.equal(maskSecret(FAKE.aws), 'AKIA***OP');
    assert.equal(maskSecret(''), '');
    assert.equal(maskSecret('short'), '*****');
    for (const value of [FAKE.github, FAKE.slack, FAKE.stripe, FAKE.google, FAKE.jwt]) {
        const masked = maskSecret(value);
        assert.ok(!masked.includes(value), `masked value leaked: ${masked}`);
        assert.match(masked, /^\S{4}\*\*\*\S{2}$/);
    }
});

test('isPlaceholderValue: placeholder/참조 값은 시크릿이 아니다', () => {
    const placeholders = [
        '',
        '   ',
        'your-jwt-secret-here',
        '<32 bytes>',
        'xxxxxxxxxxxx',
        '${JWT_SECRET}',
        'process.env.JWT_SECRET',
        'env.JWT_SECRET',
        '$JWT_SECRET',
        '$(cat secret)',
        '%JWT_SECRET%',
        'change-me-please',
        'REPLACE_WITH_REAL_VALUE',
    ];
    for (const value of placeholders) {
        assert.equal(isPlaceholderValue(value), true, `expected placeholder: ${value}`);
    }
    assert.equal(isPlaceholderValue(FAKE.jwt), false);
});

test('scanSecrets: 토큰 패턴/개인키/이름 대입을 탐지하고 마스킹한다', async () => {
    await withProject({
        'src/app.js': [
            `const AWS = '${FAKE.aws}';`,
            `const GH = '${FAKE.github}';`,
            `const SLACK = '${FAKE.slack}';`,
            `const STRIPE = '${FAKE.stripe}';`,
            `const GOOGLE = '${FAKE.google}';`,
            `const OPENAI = '${FAKE.generic}';`,
            `const PEM = '${FAKE.pem}';`,
            `const JWT_SECRET = '${FAKE.jwt}';`,
            `const DOKKEBI_CAPABILITY_SECRET = '${FAKE.capability}';`,
        ].join('\n') + '\n',
        'config.yml': `D1_API_TOKEN: ${FAKE.jwt}\n`,
    }, async (root) => {
        const r = await scanSecrets(root);
        const kinds = new Set(r.findings.map((f) => f.kind));

        for (const kind of [
            'aws-access-key',
            'github-token',
            'slack-token',
            'stripe-live-key',
            'google-api-key',
            'generic-api-key',
            'private-key',
            'jwt-secret',
            'capability-secret',
            'd1-api-token',
        ]) {
            assert.ok(kinds.has(kind), `missing ${kind}: ${[...kinds].join(', ')}`);
        }
        assert.ok(r.scannedFiles >= 2);
        assert.equal(r.findings.every((f) => typeof f.file === 'string' && f.line >= 1), true);
        assert.deepEqual(Object.keys(r.counts).sort(), ['error', 'info', 'warn']);

        // 원문 값은 어떤 finding 에도 포함되지 않는다 (PEM 헤더는 시크릿 material 이 아님).
        const rawValues = [
            FAKE.aws, FAKE.github, FAKE.slack, FAKE.stripe,
            FAKE.google, FAKE.generic, FAKE.jwt, FAKE.capability,
        ];
        for (const f of r.findings) {
            if (f.kind === 'private-key') continue;
            for (const raw of rawValues) {
                assert.ok(!String(f.maskedPreview).includes(raw),
                    `raw secret leaked in ${f.kind}: ${f.maskedPreview}`);
            }
        }
        const jwt = r.findings.find((f) => f.kind === 'jwt-secret');
        assert.match(jwt.maskedPreview, /^a1B2\*\*\*P6$/);
        assert.ok(!formatSecretsReport(r).includes(FAKE.jwt));
    });
});

test('scanSecrets: placeholder 와 코드 내 참조는 finding 이 아니다', async () => {
    await withProject({
        '.env': [
            'JWT_SECRET=your-jwt-secret-here',
            'D1_API_TOKEN=<paste-token-here>',
            'DOKKEBI_CAPABILITY_SECRET=${CAPABILITY_SECRET}',
            'OPENAI_API_KEY=process.env.OPENAI_API_KEY',
            'ADMIN_PASSWORD=xxxxxxxxxxxx',
            `EMPTY_SECRET=`,
        ].join('\n') + '\n',
        'src/config.js': [
            'export const security = {',
            '  jwtSecret: resolveJwtSecret(env),',
            '  apiToken: env.D1_API_TOKEN,',
            '  capabilitySecret: readSecret(namespace),',
            '};',
        ].join('\n') + '\n',
        'src/css.js': [
            `const cls = 'sk-this-is-a-long-css-class-name';`,
            `const id = 'task-scheduler-configuration';`,
        ].join('\n') + '\n',
    }, async (root) => {
        const r = await scanSecrets(root);
        const kinds = r.findings.map((f) => f.kind);
        assert.deepEqual([...new Set(kinds)], ['env-not-ignored']);
        assert.equal(r.counts.error, 0);
        assert.equal(r.counts.warn, 1);
    });
});

test('scanSecrets: node_modules/dist/functions/.git/*.bak/대용량 파일은 건너뛴다', async () => {
    const big = `const KEY = '${FAKE.aws}';\n` + 'a'.repeat(1024 * 1024);
    await withProject({
        'node_modules/pkg/index.js': `const KEY = '${FAKE.aws}';\n`,
        'dist/app.js': `const KEY = '${FAKE.aws}';\n`,
        'functions/api/x.js': `const KEY = '${FAKE.aws}';\n`,
        '.git/config': `key = ${FAKE.aws}\n`,
        'src/old.js.bak': `const KEY = '${FAKE.aws}';\n`,
        'src/big.js': big,
        'src/ok.js': 'export const ok = true;\n',
    }, async (root) => {
        const r = await scanSecrets(root);
        assert.deepEqual(r.findings, []);
        assert.equal(r.scannedFiles, 1);

        const reasons = r.skippedFiles.map((s) => s.reason);
        assert.ok(reasons.filter((x) => x === 'skipped-dir').length >= 4);
        assert.ok(reasons.includes('backup-file'));
        assert.ok(reasons.includes('too-large'));
    });
});

test('scanSecrets: gitignore 된 .env 는 조용히 건너뛰고, 안 된 .env 는 경고+스캔한다', async () => {
    const envBody = `JWT_SECRET=${FAKE.jwt}\n`;

    await withProject({
        '.gitignore': '.env\n',
        '.env': envBody,
    }, async (root) => {
        const r = await scanSecrets(root);
        assert.deepEqual(r.findings, []);
        assert.ok(r.skippedFiles.some((s) => s.file === '.env' && s.reason === 'gitignored-env'));
    });

    await withProject({
        '.env': envBody,
    }, async (root) => {
        const r = await scanSecrets(root);
        const kinds = r.findings.map((f) => f.kind);
        assert.ok(kinds.includes('env-not-ignored'));
        assert.ok(kinds.includes('jwt-secret'));

        const leak = r.findings.find((f) => f.kind === 'jwt-secret');
        assert.equal(leak.file, '.env');
        assert.equal(leak.line, 1);
        assert.ok(!leak.maskedPreview.includes(FAKE.jwt));
    });

    await withProject({
        '.gitignore': 'secrets/.env\n',
        'secrets/.env': envBody,
    }, async (root) => {
        const r = await scanSecrets(root);
        assert.deepEqual(r.findings, []);
        assert.ok(r.skippedFiles.some((s) => s.file === 'secrets/.env'));
    });
});

test('scanSecrets: .env.example 은 gitignore 되지 않아도 경고하지 않는다', async () => {
    await withProject({
        '.env.example': 'JWT_SECRET=your-jwt-secret-here\n',
    }, async (root) => {
        const r = await scanSecrets(root);
        assert.deepEqual(r.findings, []);
    });
});

test('collectSecurityAudit: secrets 섹션이 text/JSON 양쪽에 노출된다', async () => {
    await withProject({
        'dokkebi.config.mjs': `export default { security: {} };\n`,
        '.gitignore': '.env\n.dokkebi/\n.dev.vars\n.dokkebi-secrets.json\n',
        'src/leak.js': `const STRIPE_SECRET_KEY = '${FAKE.stripe}';\n`,
    }, async (root) => {
        const r = await collectSecurityAudit(root);

        // 기존 키 유지
        assert.equal(typeof r.sourceRoot, 'string');
        assert.ok(Array.isArray(r.findings));
        assert.ok(r.counts && typeof r.counts.error === 'number');
        assert.ok(r.envNames && 'jwt' in r.envNames);

        // 신규 secrets 섹션
        assert.ok(r.secrets);
        assert.ok(Array.isArray(r.secrets.findings));
        assert.ok(r.secrets.findings.some((f) => f.kind === 'stripe-live-key'));
        assert.ok(r.secrets.findings.every((f) => !String(f.maskedPreview).includes(FAKE.stripe)));

        const json = JSON.parse(JSON.stringify(r));
        assert.equal(json.secrets.findings.length, r.secrets.findings.length);

        const text = formatSecurityAudit(r);
        assert.match(text, /Secret scan/);
        assert.match(text, /stripe-live-key/);
        assert.ok(!text.includes(FAKE.stripe));
    });
});

test('formatSecretsReport: finding 이 없으면 0건 요약', async () => {
    await withProject({
        'src/ok.js': 'export const ok = true;\n',
    }, async (root) => {
        const r = await scanSecrets(root);
        const text = formatSecretsReport(r);
        assert.match(text, /시크릿 없음/);
        assert.ok(text.includes(String(r.scannedFiles)));
    });
});
