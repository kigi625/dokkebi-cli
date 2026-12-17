/**
 * dok doctor 테스트
 *
 * 실행: node --test tests/doctor.test.mjs
 *
 * 임시 프로젝트 픽스처를 만들어 각 체크가 실제로 발화하는지 검증한다.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

const execFileAsync = promisify(execFile);

// 로케일/환경 결정론 — 테스트는 영어 출력 + 시크릿 없는 환경을 가정한다.
process.env.DOKKEBI_LANG = 'en';
for (const k of [
    'JWT_SECRET',
    'DOKKEBI_JWT_SECRET',
    'DOKKEBI_CAPABILITY_SECRET',
    'DOKKEBI_ADMIN_PASSWORD',
    'DOKKEBI_PANEL_ALLOWED_IPS',
]) {
    delete process.env[k];
}

const {
    collectDoctorReport,
    formatDoctorReport,
    currentTemplateVersion,
    MANAGED_WORKER_FILES,
} = await import('../src/commands/doctor.js');

const CLI_PATH = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'src', 'cli.js');

/** checks.<key> 와 실제 체크 id 매핑 */
const CHECK_IDS = {
    staleWorker: 'STALE_WORKER',
    missingSecret: 'MISSING_SECRET',
    configDrift: 'CONFIG_DRIFT',
    previewOrigin: 'PREVIEW_ORIGIN',
    buildFreshness: 'BUILD_FRESHNESS',
};

const CONFIG_WITH_AUTHZ = `export default {
  proxyMode: 'serverless',
  security: { level: 'strict' },
  authorization: { enabled: true, mode: 'strict', rules: { '*': { auth: true } } },
};`;

async function writeFile(root, rel, content) {
    const abs = path.join(root, rel);
    await fs.mkdir(path.dirname(abs), { recursive: true });
    await fs.writeFile(abs, content, 'utf-8');
    return abs;
}

async function makeProject({ config = CONFIG_WITH_AUTHZ, env = null, files = {}, git = false } = {}) {
    const root = await fs.mkdtemp(path.join(os.tmpdir(), 'dok-doctor-'));
    await writeFile(root, 'dokkebi.config.mjs', config);
    if (env !== null) await writeFile(root, '.env', env);
    for (const [rel, content] of Object.entries(files)) {
        await writeFile(root, rel, content);
    }
    if (git) {
        await execFileAsync('git', ['init', '-q', '.'], { cwd: root });
        await execFileAsync('git', ['add', '-A'], { cwd: root });
        await execFileAsync(
            'git',
            ['-c', 'user.email=doctor@test.local', '-c', 'user.name=doctor', 'commit', '-qm', 'init'],
            { cwd: root },
        );
    }
    return root;
}

async function cleanup(root) {
    await fs.rm(root, { recursive: true, force: true });
}

/** 현재 템플릿 버전 헤더를 가진 워커 파일 내용 */
function currentWorkerSource(rel) {
    const file = MANAGED_WORKER_FILES.find((f) => f.rel === rel);
    assert.ok(file, `unknown managed file: ${rel}`);
    return `// @dokkebi-version: ${currentTemplateVersion(file)}\n// ${file.desc}\nexport default {};\n`;
}

// ─────────────────────────────────────────────────────────────

test('doctor: STALE_WORKER — 구버전 @dokkebi-version 헤더를 감지한다', async () => {
    const root = await makeProject({
        files: {
            'worker/api/_dokkebi/db.ts': '// @dokkebi-version: 1\nexport default {};\n',
            'worker/api/_dokkebi/handshake.ts': currentWorkerSource('worker/api/_dokkebi/handshake.ts'),
        },
    });
    try {
        const report = await collectDoctorReport(root);
        const check = report.checks.staleWorker;
        assert.equal(check.id, 'STALE_WORKER');
        assert.equal(check.status, 'fail');
        assert.equal(check.blocking, true);

        const db = check.items.find((i) => i.file === 'worker/api/_dokkebi/db.ts');
        assert.equal(db.installed, 1);
        assert.equal(db.current, currentTemplateVersion(
            MANAGED_WORKER_FILES.find((f) => f.rel === 'worker/api/_dokkebi/db.ts'),
        ));
        assert.equal(db.stale, true);
        assert.match(db.fix, /dok update/);

        const fresh = check.items.find((i) => i.file === 'worker/api/_dokkebi/handshake.ts');
        assert.equal(fresh.stale, false);

        assert.ok(report.findings.some((f) => f.id === 'STALE_WORKER' && f.blocking === true));
        assert.equal(report.blocking, true);
        assert.equal(report.ok, false);
    } finally {
        await cleanup(root);
    }
});

test('doctor: 최신 워커 헤더만 있으면 STALE_WORKER 는 pass', async () => {
    const files = {};
    for (const f of MANAGED_WORKER_FILES) files[f.rel] = currentWorkerSource(f.rel);
    const root = await makeProject({ files });
    try {
        const report = await collectDoctorReport(root);
        assert.equal(report.checks.staleWorker.status, 'pass');
        assert.equal(report.checks.staleWorker.blocking, false);
        assert.ok(!report.findings.some((f) => f.id === 'STALE_WORKER'));
    } finally {
        await cleanup(root);
    }
});

test('doctor: MISSING_SECRET — authorization 활성화 + 시크릿 없음', async () => {
    const root = await makeProject({
        config: CONFIG_WITH_AUTHZ,
        env: '',
    });
    try {
        const report = await collectDoctorReport(root);
        const check = report.checks.missingSecret;
        assert.equal(check.id, 'MISSING_SECRET');
        assert.equal(check.status, 'fail');
        assert.equal(check.blocking, true);

        const jwt = check.items.find((i) => i.name === 'JWT_SECRET');
        assert.ok(jwt, 'JWT_SECRET 항목이 있어야 한다');
        assert.equal(jwt.required, true);
        assert.equal(jwt.present, false);
        assert.equal(jwt.masked, null);

        // 시크릿 값은 리포트에 절대 나타나면 안 된다.
        const serialized = JSON.stringify(report);
        assert.ok(!serialized.includes('0123456789abcdef'));

        assert.ok(report.findings.some((f) => f.id === 'MISSING_SECRET' && f.blocking === true));
    } finally {
        await cleanup(root);
    }
});

test('doctor: MISSING_SECRET — capability / 패널 시크릿도 요구한다', async () => {
    const root = await makeProject({
        config: `export default {
  proxyMode: 'serverless',
  security: {
    level: 'strict',
    capabilities: { enabled: true, features: { 'image.generate': { roles: ['admin'] } } },
  },
  authorization: { enabled: true, rules: { '*': { auth: true } } },
};`,
        env: 'JWT_SECRET=0123456789abcdef0123456789abcdef\n',
        files: {
            'worker/api/_dokkebi/_panel.ts': currentWorkerSource('worker/api/_dokkebi/_panel.ts'),
        },
    });
    try {
        const report = await collectDoctorReport(root);
        const names = report.checks.missingSecret.items.map((i) => i.name);
        assert.ok(names.includes('DOKKEBI_CAPABILITY_SECRET'));
        assert.ok(names.includes('DOKKEBI_ADMIN_PASSWORD'));
        assert.ok(names.includes('JWT_SECRET'));

        const jwt = report.checks.missingSecret.items.find((i) => i.name === 'JWT_SECRET');
        assert.equal(jwt.present, true);
        assert.equal(jwt.masked, '***');
        // 값은 마스킹 — 실제 문자열이 리포트에 없음
        assert.ok(!JSON.stringify(report).includes('0123456789abcdef0123456789abcdef'));

        const missing = report.checks.missingSecret.items.filter((i) => !i.present);
        assert.equal(missing.length, 2);
        assert.equal(report.checks.missingSecret.status, 'fail');
    } finally {
        await cleanup(root);
    }
});

test('doctor: CONFIG_DRIFT — 미커밋 worker 변경은 차단 문제로 보고한다', async () => {
    const root = await makeProject({
        git: true,
        files: {
            'worker/api/_dokkebi/db.ts': currentWorkerSource('worker/api/_dokkebi/db.ts'),
            'dokkebi.config.js': "export default { proxyMode: 'serverless' };\n",
        },
    });
    try {
        // 커밋 후 worker 파일을 수정 → 미커밋 변경
        await fs.appendFile(path.join(root, 'worker', 'api', '_dokkebi', 'db.ts'), '\n// local edit\n', 'utf-8');

        const report = await collectDoctorReport(root);
        const check = report.checks.configDrift;
        assert.equal(check.id, 'CONFIG_DRIFT');
        assert.equal(check.git.available, true);
        assert.ok(check.git.dirty.length >= 1);
        assert.equal(check.git.dirty[0].path, 'worker/api/_dokkebi/db.ts');
        assert.equal(check.blocking, true);

        const finding = report.findings.find((f) => f.id === 'UNCOMMITTED_CHANGES');
        assert.ok(finding, 'UNCOMMITTED_CHANGES finding 이 있어야 한다');
        assert.equal(finding.blocking, true);
        assert.equal(finding.severity, 'error');
        assert.equal(report.blocking, true);
    } finally {
        await cleanup(root);
    }
});

test('doctor: git 저장소가 아니면 미커밋 검사를 건너뛴다', async () => {
    const root = await makeProject({
        files: { 'worker/api/_dokkebi/db.ts': currentWorkerSource('worker/api/_dokkebi/db.ts') },
    });
    try {
        const report = await collectDoctorReport(root);
        const check = report.checks.configDrift;
        if (check.git.available) {
            // 상위 저장소에 포함된 경우 — 그 저장소 기준으로 판정한다.
            assert.ok(Array.isArray(check.git.dirty));
        } else {
            assert.deepEqual(check.git.dirty, []);
        }
    } finally {
        await cleanup(root);
    }
});

test('doctor: CONFIG_DRIFT — 미커밋(untracked) worker 디렉토리도 파일 단위로 감지한다', async () => {
    // 커밋 시점에는 worker/ 가 없고, 그 뒤에 통째로 생긴 경우.
    // `git status` 는 이를 `?? worker/` 로 뭉개므로 -uall 없이는 놓친다.
    const root = await makeProject({
        git: true,
        files: { 'dokkebi.config.js': "export default { proxyMode: 'serverless' };\n" },
    });
    try {
        await writeFile(
            root,
            'worker/api/_dokkebi/db.ts',
            currentWorkerSource('worker/api/_dokkebi/db.ts'),
        );

        const check = (await collectDoctorReport(root)).checks.configDrift;
        assert.equal(check.git.available, true);
        assert.deepEqual(
            check.git.dirty.map((i) => [i.path, i.status]),
            [['worker/api/_dokkebi/db.ts', '??']],
        );
        assert.equal(check.blocking, true);
    } finally {
        await cleanup(root);
    }
});

test('doctor: CONFIG_DRIFT — production 권장보다 약한 설정을 지적한다', async () => {
    const root = await makeProject({
        config: `export default {
  proxyMode: 'serverless',
  security: { level: 'standard', cors: { allowedOrigins: ['*'] } },
};`,
        env: '',
    });
    try {
        const report = await collectDoctorReport(root);
        const keys = report.checks.configDrift.items.map((i) => i.key);
        assert.ok(keys.includes('security.level'));
        assert.ok(keys.includes('security.strictCsp'));
        assert.ok(keys.includes('security.panelIpGuard'));
        assert.ok(keys.includes('security.cors.allowedOrigins'));
        // 드리프트는 경고 — 차단 문제는 아니다.
        assert.equal(report.checks.configDrift.blocking, false);
        assert.ok(report.findings.every((f) => f.id !== 'CONFIG_DRIFT' || f.blocking === false));
    } finally {
        await cleanup(root);
    }
});

test('doctor: PREVIEW_ORIGIN — preview 오리진이 없으면 추가할 snippet 을 출력한다', async () => {
    const root = await makeProject({
        config: `export default {
  proxyMode: 'serverless',
  security: { level: 'strict', cors: { allowedOrigins: ['https://app.example.com'] } },
  deploy: { cloudflarePages: { project: 'demo-app' } },
};`,
        env: '',
    });
    try {
        const report = await collectDoctorReport(root);
        const check = report.checks.previewOrigin;
        assert.equal(check.id, 'PREVIEW_ORIGIN');
        assert.equal(check.status, 'warn');
        const item = check.items[0];
        assert.equal(item.project, 'demo-app');
        assert.equal(item.previewPattern, 'https://<hash>.demo-app.pages.dev');
        assert.match(item.snippet, /allowedOrigins/);
        assert.match(item.snippet, /<hash>\.demo-app\.pages\.dev/);
        assert.ok(report.findings.some((f) => f.id === 'PREVIEW_ORIGIN'));
    } finally {
        await cleanup(root);
    }
});

test('doctor: PREVIEW_ORIGIN — 와일드카드/`<hash>` 문자열은 커버로 보지 않고, 실제 preview 오리진은 통과', async () => {
    const base = (origins) => `export default {
  proxyMode: 'serverless',
  security: { level: 'strict', cors: { allowedOrigins: [${origins.map((o) => `'${o}'`).join(', ')}] } },
  deploy: { cloudflarePages: { project: 'demo-app' } },
};`;

    const wildcardRoot = await makeProject({
        config: base(['https://*.demo-app.pages.dev', 'https://<hash>.demo-app.pages.dev']),
    });
    try {
        const check = (await collectDoctorReport(wildcardRoot)).checks.previewOrigin;
        const item = check.items[0];
        // 워커는 Origin 을 정확히 비교하므로 두 문자열 모두 매칭되지 않는다.
        assert.equal(item.covered, false);
        assert.equal(check.status, 'warn');
        assert.deepEqual(item.unsupportedPatterns, [
            'https://*.demo-app.pages.dev',
            'https://<hash>.demo-app.pages.dev',
        ]);
        // 커버되지 않는 패턴은 snippet 에 다시 넣지 않는다.
        assert.ok(!item.snippet.includes('*.demo-app.pages.dev'));
    } finally {
        await cleanup(wildcardRoot);
    }

    const concreteRoot = await makeProject({
        config: base(['https://app.example.com', 'https://1a2b3c4d.demo-app.pages.dev']),
    });
    try {
        const check = (await collectDoctorReport(concreteRoot)).checks.previewOrigin;
        assert.equal(check.items[0].covered, true);
        assert.equal(check.status, 'pass');
    } finally {
        await cleanup(concreteRoot);
    }
});

test('doctor: BUILD_FRESHNESS — 산출물이 소스보다 오래되면 경고한다', async () => {
    const root = await makeProject({
        files: {
            'worker/api/_dokkebi/db.ts': currentWorkerSource('worker/api/_dokkebi/db.ts'),
            'dist/index.html': 'old\n',
        },
    });
    try {
        // 소스를 빌드 산출물보다 나중에 수정
        const future = new Date(Date.now() + 60_000);
        await fs.utimes(path.join(root, 'worker', 'api', '_dokkebi', 'db.ts'), future, future);

        const report = await collectDoctorReport(root);
        const check = report.checks.buildFreshness;
        assert.equal(check.id, 'BUILD_FRESHNESS');
        assert.equal(check.status, 'warn');
        const item = check.items.find((i) => i.artifact === 'dist');
        assert.equal(item.stale, true);
        assert.ok(report.findings.some((f) => f.id === 'STALE_BUILD'));
    } finally {
        await cleanup(root);
    }
});

test('doctor: 리포트 JSON 은 기대한 키를 담는다', async () => {
    const root = await makeProject({
        files: { 'worker/api/_dokkebi/db.ts': '// @dokkebi-version: 1\nexport default {};\n' },
    });
    try {
        const report = await collectDoctorReport(root);
        const parsed = JSON.parse(JSON.stringify(report));

        for (const key of ['version', 'generatedAt', 'sourceRoot', 'ok', 'blocking', 'counts', 'checks', 'findings']) {
            assert.ok(key in parsed, `최상위 키 ${key} 가 있어야 한다`);
        }
        for (const key of ['staleWorker', 'missingSecret', 'configDrift', 'previewOrigin', 'buildFreshness']) {
            assert.ok(key in parsed.checks, `checks.${key} 가 있어야 한다`);
            assert.equal(parsed.checks[key].id, CHECK_IDS[key]);
            assert.ok('status' in parsed.checks[key]);
            assert.ok(Array.isArray(parsed.checks[key].items));
        }
        assert.ok('error' in parsed.counts && 'warn' in parsed.counts && 'info' in parsed.counts);
        assert.ok(Array.isArray(parsed.findings));

        // 텍스트 출력도 생성 가능해야 한다.
        const text = formatDoctorReport(parsed);
        assert.match(text, /STALE_WORKER/);
    } finally {
        await cleanup(root);
    }
});

test('doctor: CLI --json 은 파싱 가능하고 항상 0 으로 종료한다', async () => {
    const root = await makeProject({
        files: { 'worker/api/_dokkebi/db.ts': '// @dokkebi-version: 1\nexport default {};\n' },
    });
    try {
        const { stdout } = await execFileAsync(
            process.execPath,
            [CLI_PATH, 'doctor', root, '--json'],
            { env: { ...process.env, DOKKEBI_LANG: 'en' } },
        );
        const parsed = JSON.parse(stdout);
        assert.equal(parsed.blocking, true);
        assert.ok(parsed.checks.staleWorker.status === 'fail');
        assert.ok('findings' in parsed);
    } finally {
        await cleanup(root);
    }
});

test('doctor: 종료 코드 — 차단 문제 1 / --json 0 / --json --strict 1', async () => {
    const root = await makeProject({
        files: { 'worker/api/_dokkebi/db.ts': '// @dokkebi-version: 1\nexport default {};\n' },
    });
    try {
        const env = { ...process.env, DOKKEBI_LANG: 'en' };
        await assert.rejects(
            execFileAsync(process.execPath, [CLI_PATH, 'doctor', root], { env }),
            (e) => e.code === 1,
        );
        await execFileAsync(process.execPath, [CLI_PATH, 'doctor', root, '--json'], { env });
        await assert.rejects(
            execFileAsync(process.execPath, [CLI_PATH, 'doctor', root, '--json', '--strict'], { env }),
            (e) => e.code === 1,
        );
    } finally {
        await cleanup(root);
    }
});

test('doctor: 차단 문제가 없으면 종료 코드 0', async () => {
    const files = {};
    for (const f of MANAGED_WORKER_FILES) files[f.rel] = currentWorkerSource(f.rel);
    const root = await makeProject({
        config: `export default {
  proxyMode: 'serverless',
  security: { preset: 'production', cors: { allowedOrigins: ['https://app.example.com'] } },
  authorization: { enabled: true, mode: 'strict', rules: { '*': { auth: true } } },
  deploy: { cloudflarePages: { project: 'demo-app' } },
};`,
        env: [
            'JWT_SECRET=0123456789abcdef0123456789abcdef',
            'DOKKEBI_ADMIN_PASSWORD=0123456789abcdef0123',
            'DOKKEBI_PANEL_ALLOWED_IPS=203.0.113.10',
        ].join('\n') + '\n',
        files,
    });
    try {
        const report = await collectDoctorReport(root);
        assert.equal(report.blocking, false, JSON.stringify(report.findings, null, 2));
        assert.equal(report.ok, true);
        assert.equal(report.checks.staleWorker.status, 'pass');
        assert.equal(report.checks.missingSecret.status, 'pass');

        const { stdout } = await execFileAsync(
            process.execPath,
            [CLI_PATH, 'doctor', root],
            { env: { ...process.env, DOKKEBI_LANG: 'en' } },
        );
        assert.match(stdout, /STALE_WORKER/);
    } finally {
        await cleanup(root);
    }
});
