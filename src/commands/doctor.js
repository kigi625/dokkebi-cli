/**
 * dok doctor — 프로젝트 상태 진단 (읽기 전용)
 *
 * 목적: "배포 전에 이 프로젝트가 지금 안전하고 최신인가"를 한 번에 판정한다.
 *
 *   1. STALE_WORKER    — managed worker 파일의 `@dokkebi-version` 헤더가
 *                        현재 템플릿보다 오래됨 (오래된 보안 코드 배포 방지)
 *   2. MISSING_SECRET  — effective config 기준으로 필수 시크릿이 없음
 *                        (값은 절대 출력하지 않음 — 존재 여부만 보고)
 *   3. CONFIG_DRIFT    — production 권장보다 약한 보안 설정 + 미커밋 worker 변경
 *   4. PREVIEW_ORIGIN  — preview 배포 오리진이 CORS allowlist에 없음
 *   5. BUILD_FRESHNESS — dist/ · functions/ 산출물이 소스보다 오래됨
 *
 * 부작용 없음 (파일 수정 / 빌드 / 배포 하지 않음).
 * 종료 코드: 차단 문제 없으면 0, 차단 문제 있으면 1.
 *   차단 문제 = STALE_WORKER · MISSING_SECRET · 미커밋 worker/config 변경
 *   (--json 은 기본적으로 항상 0, --strict 를 주면 차단 문제가 있을 때 1)
 */

import path from 'path';
import fs from 'fs/promises';
import { existsSync, readFileSync } from 'fs';
import { fileURLToPath } from 'url';
import { execFile } from 'child_process';
import { promisify } from 'util';

import { loadDokkebiConfigMerged, applySecurityPreset } from '../core/dokkebiConfigLoad.js';
import { normalizeAuthorizationConfig, resolveJwtSecret } from '../core/authorizationPolicy.js';
import { deriveCorsOrigins } from '../core/cors.js';
import { t } from '../i18n/index.js';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const TEMPLATE_DIR = path.join(__dirname, '..', 'templates');

/**
 * managed worker 파일 목록 — src/commands/update.js 의 WORKER_FILES 와 동일.
 * `version` 은 템플릿 파일을 못 읽을 때 사용하는 fallback 값이고,
 * 실제로는 템플릿의 `// @dokkebi-version: N` 헤더가 우선합니다.
 */
export const MANAGED_WORKER_FILES = [
    {
        rel:      'worker/api/_dokkebi/handshake.ts',
        template: 'worker/handshake.ts.tpl',
        version:  5,
        desc:     'ECDH handshake worker',
    },
    {
        rel:      'worker/api/_dokkebi/db.ts',
        template: 'worker/db.ts.tpl',
        version:  14,
        desc:     'DB proxy worker (allowlist + query registry + tenant/authz policy)',
    },
    {
        rel:      'worker/api/_dokkebi/log.ts',
        template: 'worker/log.ts.tpl',
        version:  5,
        desc:     'Log collector worker',
    },
    {
        rel:      'worker/api/_middleware.ts',
        template: 'worker/middleware.ts.tpl',
        version:  3,
        desc:     'API request logging middleware',
    },
    {
        rel:      'worker/api/_dokkebi/_panel.ts',
        template: 'worker/admin.ts.tpl',
        version:  6,
        desc:     'Ops panel HTML worker',
    },
    {
        rel:      'worker/api/_dokkebi/_panel/[[path]].ts',
        template: 'worker/admin-api.ts.tpl',
        version:  6,
        desc:     'Ops panel API worker',
    },
    {
        rel:      'worker/api/_dokkebi/_payloadWire.ts',
        template: null,
        version:  2,
        desc:     'Encrypted payload wire',
    },
];

/** 설치된 파일 / 템플릿의 버전 헤더 */
const VERSION_HEADER = /^\/\/\s*@dokkebi-version:\s*(\d+)/m;

const CHECK_ORDER = ['staleWorker', 'missingSecret', 'configDrift', 'previewOrigin', 'buildFreshness'];

const CONFIG_CANDIDATES = ['dokkebi.config.js', 'dokkebi.config.mjs', 'dokkebi.config.ts'];

// ─────────────────────────────────────────────────────────────
// 유틸
// ─────────────────────────────────────────────────────────────

async function readTextSafe(p) {
    try { return await fs.readFile(p, 'utf-8'); } catch { return ''; }
}

/** 심볼릭 링크를 resolve 한 실제 경로 (실패 시 원본 그대로) */
async function realpathSafe(p) {
    try { return await fs.realpath(p); } catch { return p; }
}

/** `// @dokkebi-version: N` 헤더에서 버전 숫자 (없으면 0) */
export function readInstalledVersion(content) {
    if (!content) return 0;
    const m = String(content).match(VERSION_HEADER);
    return m ? parseInt(m[1], 10) : 0;
}

const _templateVersionCache = new Map();

/** 현재 템플릿의 버전 (템플릿을 못 읽으면 fallback) */
export function currentTemplateVersion(file) {
    if (!file || !file.template) return file ? file.version : 0;
    if (_templateVersionCache.has(file.template)) return _templateVersionCache.get(file.template);
    let v = null;
    try {
        const raw = readFileSync(path.join(TEMPLATE_DIR, file.template), 'utf-8');
        const m = raw.match(VERSION_HEADER);
        if (m) v = parseInt(m[1], 10);
    } catch { v = null; }
    if (v === null || !Number.isFinite(v)) v = file.version;
    _templateVersionCache.set(file.template, v);
    return v;
}

/** .env 파서 (따옴표 제거, 주석 무시) */
export function parseDotEnv(text) {
    const out = {};
    for (const line of String(text || '').split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#')) continue;
        const i = trimmed.indexOf('=');
        if (i < 1) continue;
        const key = trimmed.slice(0, i).trim();
        if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
        out[key] = trimmed.slice(i + 1).trim().replace(/^["']|["']$/g, '');
    }
    return out;
}

/** 디렉토리 안에서 가장 최근 파일의 mtime */
async function newestFileTime(dir, opts = {}) {
    const maxEntries = opts.maxEntries || 20000;
    let newest = { mtime: 0, path: null };
    let count = 0;
    const stack = [dir];
    while (stack.length) {
        const cur = stack.pop();
        let entries;
        try { entries = await fs.readdir(cur, { withFileTypes: true }); } catch { continue; }
        for (const ent of entries) {
            if (count++ > maxEntries) return newest;
            if (ent.name === 'node_modules' || ent.name === '.git') continue;
            const full = path.join(cur, ent.name);
            if (ent.isDirectory()) { stack.push(full); continue; }
            try {
                const st = await fs.stat(full);
                if (st.mtimeMs > newest.mtime) newest = { mtime: st.mtimeMs, path: full };
            } catch { /* ignore */ }
        }
    }
    return newest;
}

/**
 * git status --porcelain 로 worker/ 와 dokkebi.config.js 의 미커밋 변경 감지.
 * git 저장소가 아니면 available:false 로 조용히 건너뜁니다.
 */
export async function collectGitStatus(root) {
    const out = {
        available: false,
        repoRoot: null,
        checked: ['worker/', 'dokkebi.config.js'],
        dirty: [],
    };
    try {
        const { stdout } = await execFileAsync(
            'git', ['-C', root, 'rev-parse', '--show-toplevel'],
            { cwd: root, timeout: 5000 },
        );
        out.repoRoot = String(stdout || '').trim();
        out.available = true;
    } catch {
        return out;
    }

    let porcelain = '';
    try {
        const r = await execFileAsync(
            // -z: NUL 구분 → 한글/공백 경로가 따옴표로 이스케이프되지 않는다.
            // -uall: 미커밋 디렉토리를 `?? dir/` 로 뭉개지 않고 파일 단위로 받는다.
            'git', ['-C', root, 'status', '--porcelain', '-z', '--untracked-files=all'],
            { cwd: root, timeout: 15000, maxBuffer: 8 * 1024 * 1024 },
        );
        porcelain = r.stdout || '';
    } catch (e) {
        porcelain = (e && e.stdout) || '';
    }

    // macOS 의 /var → /private/var 심볼릭 링크 때문에 git 이 돌려주는 toplevel 과
    // root 를 그대로 비교하면 경로가 어긋난다. 실제 경로(realpath)로 정규화한다.
    const realRoot = await realpathSafe(root);
    const realToplevel = await realpathSafe(out.repoRoot || root);

    // -z 포맷: `XY 경로\0` (rename/copy 는 뒤에 원래 경로가 한 토큰 더 붙는다)
    const tokens = String(porcelain).split('\0');
    for (let i = 0; i < tokens.length; i += 1) {
        const entry = tokens[i];
        if (!entry || entry.length < 4) continue;
        const status = entry.slice(0, 2).trim() || '?';
        const p = entry.slice(3);
        if (/[RC]/.test(entry.slice(0, 2))) i += 1; // 원래 경로 토큰 건너뛰기
        if (!p) continue;
        const abs = path.resolve(realToplevel, p);
        const rel = path.relative(realRoot, abs).split(path.sep).join('/');
        // rel 이 비면(= root 자체) 또는 저장소 밖이면 이 프로젝트의 변경이 아니다.
        if (!rel || rel === '.' || rel.startsWith('..')) continue;
        const isWorker = rel.startsWith('worker/');
        const isConfig = CONFIG_CANDIDATES.includes(rel);
        if (isWorker || isConfig) out.dirty.push({ path: rel, status });
    }
    return out;
}

function fmtValue(v) {
    if (v === undefined || v === null || v === '') return '(unset)';
    if (v === true) return 'true';
    if (v === false) return 'false';
    if (Array.isArray(v)) return v.length ? v.join(', ') : '(empty)';
    return String(v);
}

// ─────────────────────────────────────────────────────────────
// 체크 1 — STALE_WORKER
// ─────────────────────────────────────────────────────────────

async function checkStaleWorker(root) {
    const items = [];
    for (const file of MANAGED_WORKER_FILES) {
        const abs = path.join(root, file.rel);
        if (!existsSync(abs)) continue;
        const content = await readTextSafe(abs);
        const installed = readInstalledVersion(content);
        const current = currentTemplateVersion(file);
        items.push({
            file: file.rel,
            desc: file.desc,
            installed,
            current,
            stale: installed < current,
            fix: 'dok update && dok build',
        });
    }

    const stale = items.filter((i) => i.stale);
    const status = items.length === 0 ? 'skip' : (stale.length ? 'fail' : 'pass');
    return {
        id: 'STALE_WORKER',
        status,
        blocking: stale.length > 0,
        summary: items.length === 0
            ? t('doctor.checkNames.staleWorker') + ' — ' + t('doctor.noManagedFiles')
            : (stale.length
                ? t('doctor.summaryStale', { count: String(stale.length) })
                : t('doctor.summaryStaleOk', { count: String(items.length) })),
        items,
    };
}

// ─────────────────────────────────────────────────────────────
// 체크 2 — MISSING_SECRET
// ─────────────────────────────────────────────────────────────

async function checkMissingSecret(root, eff, env) {
    const sec = (eff && eff.security && typeof eff.security === 'object') ? eff.security : {};
    const items = [];

    const authzCfg = eff && typeof eff.authorization === 'object' ? eff.authorization : null;
    const authzEnabled = authzCfg?.enabled === true
        || !!(authzCfg?.rules && Object.keys(authzCfg.rules).length > 0)
        || eff?.auth?.login?.enabled === true;

    if (authzEnabled) {
        const meta = normalizeAuthorizationConfig(authzCfg);
        const jwt = resolveJwtSecret(env, meta);
        const names = ['JWT_SECRET', 'DOKKEBI_JWT_SECRET'];
        if (meta?.jwtSecretEnvExplicit && meta.jwtSecretEnv && !names.includes(meta.jwtSecretEnv)) {
            names.unshift(meta.jwtSecretEnv);
        }
        items.push({
            name: 'JWT_SECRET',
            envNames: names,
            required: true,
            present: !!jwt.secret,
            source: jwt.source || null,
            reason: t('doctor.reason.jwt'),
            fix: t('doctor.fix.jwt'),
        });
    }

    const cap = (sec.capabilities && typeof sec.capabilities === 'object') ? sec.capabilities : {};
    if (cap.enabled === true) {
        const name = String(cap.secretEnv || 'DOKKEBI_CAPABILITY_SECRET');
        const present = !!String(env[name] || '');
        items.push({
            name,
            envNames: [name],
            required: true,
            present,
            source: present ? name : null,
            reason: t('doctor.reason.capability'),
            fix: t('doctor.fix.capability'),
        });
    }

    // 관제 패널이 노출되어 있으면 DOKKEBI_ADMIN_PASSWORD 가 필요하다.
    const panelIpGuard = sec.panelIpGuard === true || sec.panelIpGuard?.enabled === true;
    const panelFiles = [
        'worker/api/_dokkebi/_panel.ts',
        'worker/api/_dokkebi/_panel/[[path]].ts',
    ];
    const panelExposed = panelIpGuard || panelFiles.some((rel) => existsSync(path.join(root, rel)));
    if (panelExposed) {
        const present = !!String(env.DOKKEBI_ADMIN_PASSWORD || '');
        items.push({
            name: 'DOKKEBI_ADMIN_PASSWORD',
            envNames: ['DOKKEBI_ADMIN_PASSWORD'],
            required: true,
            present,
            source: present ? 'DOKKEBI_ADMIN_PASSWORD' : null,
            reason: t('doctor.reason.panel'),
            fix: t('doctor.fix.adminPassword'),
        });
    }

    const missing = items.filter((i) => i.required && !i.present);
    const status = items.length === 0 ? 'skip' : (missing.length ? 'fail' : 'pass');
    return {
        id: 'MISSING_SECRET',
        status,
        blocking: missing.length > 0,
        summary: items.length === 0
            ? t('doctor.checkNames.missingSecret') + ' — ' + t('doctor.noRequiredSecret')
            : (missing.length
                ? t('doctor.summarySecretMissing', { count: String(missing.length) })
                : t('doctor.summarySecretOk', { count: String(items.length) })),
        items: items.map((i) => ({
            ...i,
            // 값은 절대 노출하지 않는다 — 존재 여부만 보고한다.
            masked: i.present ? '***' : null,
        })),
    };
}

// ─────────────────────────────────────────────────────────────
// 체크 3 — CONFIG_DRIFT (+ 미커밋 worker 변경)
// ─────────────────────────────────────────────────────────────

async function checkConfigDrift(root, eff, hasConfig) {
    const sec = (eff && eff.security && typeof eff.security === 'object') ? eff.security : {};
    const items = [];

    if (hasConfig) {
        const level = String(sec.level || '').toLowerCase();
        const preset = String(sec.preset || '').toLowerCase();
        if (preset !== 'production' && level !== 'strict') {
            items.push({
                key: 'security.level',
                current: level || preset || '(unset)',
                recommended: 'strict',
                fix: "security: { preset: 'production' } (또는 security.level: 'strict')",
            });
        }

        if (sec.strictCsp !== true) {
            items.push({
                key: 'security.strictCsp',
                current: fmtValue(sec.strictCsp),
                recommended: 'true',
                fix: 'security: { strictCsp: true }',
            });
        }

        const panelOn = sec.panelIpGuard === true || sec.panelIpGuard?.enabled === true;
        if (!panelOn) {
            items.push({
                key: 'security.panelIpGuard',
                current: 'false',
                recommended: 'true',
                fix: 'security: { panelIpGuard: true } + DOKKEBI_PANEL_ALLOWED_IPS',
            });
        }

        const origins = Array.isArray(sec.cors?.allowedOrigins)
            ? sec.cors.allowedOrigins.map((v) => String(v || '').trim()).filter(Boolean)
            : [];
        if (origins.length === 0 || origins.includes('*')) {
            items.push({
                key: 'security.cors.allowedOrigins',
                current: origins.length === 0 ? '(unset)' : origins.join(', '),
                recommended: 'explicit origin list',
                fix: 'security: { cors: { allowedOrigins: ["https://your-app.example.com"] } }',
            });
        }
    }

    const git = await collectGitStatus(root);
    const uncommitted = git.available ? git.dirty : [];

    const status = !hasConfig ? 'fail'
        : (uncommitted.length ? 'fail' : (items.length ? 'warn' : 'pass'));
    return {
        id: 'CONFIG_DRIFT',
        status,
        blocking: uncommitted.length > 0,
        summary: !hasConfig
            ? t('doctor.noConfig')
            : (uncommitted.length
                ? t('doctor.summaryUncommitted', { count: String(uncommitted.length) })
                : (items.length
                    ? t('doctor.summaryDrift', { count: String(items.length) })
                    : t('doctor.summaryDriftOk'))),
        items,
        git: {
            available: git.available,
            repoRoot: git.repoRoot,
            checked: git.checked,
            dirty: uncommitted,
        },
    };
}

// ─────────────────────────────────────────────────────────────
// 체크 4 — PREVIEW_ORIGIN
// ─────────────────────────────────────────────────────────────

function checkPreviewOrigin(root, eff, hasConfig) {
    const sec = (eff && eff.security && typeof eff.security === 'object') ? eff.security : {};
    const project = String(
        eff?.deploy?.cloudflare?.project
        || eff?.deploy?.cloudflarePages?.project
        || path.basename(root)
        || 'project',
    );
    const allowed = Array.isArray(sec.cors?.allowedOrigins)
        ? sec.cors.allowedOrigins.map((v) => String(v || '').trim()).filter(Boolean)
        : [];

    const previewPattern = `https://<hash>.${project}.pages.dev`;
    const derived = deriveCorsOrigins(eff || {}, { projectName: project });

    // 비어 있거나 '*' 면 워커가 전부 허용 → preview 도 허용됨.
    const wildcardAll = allowed.length === 0 || allowed.includes('*');
    // 워커(_corsHeadersFor)는 Origin 헤더를 **정확히** 비교한다. 그래서 `*` 외의
    // `*.foo.pages.dev` / `https://<hash>.foo.pages.dev` 같은 문자열은 실제 요청과
    // 매칭되지 않는다 — 계획 표시일 뿐이므로 "커버됨" 으로 보지 않는다.
    const isPatternOnly = (o) => o !== '*' && (o.includes('*') || o.includes('<hash>'));
    const unsupported = allowed.filter(isPatternOnly);
    const concretePreview = allowed.some((o) => {
        if (o === '*' || isPatternOnly(o)) return false;
        try {
            const host = new URL(o).hostname.toLowerCase();
            // <hash>.<project>.pages.dev 처럼 라벨이 4개 이상이어야 preview 오리진
            return host.endsWith('.pages.dev') && host.split('.').length >= 4;
        } catch {
            return false;
        }
    });
    const covered = wildcardAll || concretePreview;

    const snippetBase = (allowed.length ? allowed : derived).filter((o) => !isPatternOnly(o));
    const snippetLines = [
        'security: {',
        '  cors: {',
        '    allowedOrigins: [',
    ];
    for (const o of snippetBase) {
        snippetLines.push(`      '${o}',`);
    }
    snippetLines.push(`      '${previewPattern}',   // 실제 preview 오리진으로 교체 (hash 는 배포마다 바뀝니다)`);
    snippetLines.push('    ],');
    snippetLines.push('  },');
    snippetLines.push('},');

    const item = {
        project,
        previewPattern,
        productionOrigin: derived.find((o) => o.endsWith('.pages.dev')) || `https://${project}.pages.dev`,
        allowedOrigins: allowed,
        unsupportedPatterns: unsupported,
        covered,
        snippet: snippetLines.join('\n'),
    };

    const status = !hasConfig ? 'skip' : (covered ? 'pass' : 'warn');
    return {
        id: 'PREVIEW_ORIGIN',
        status,
        blocking: false,
        summary: !hasConfig
            ? t('doctor.checkNames.previewOrigin') + ' — ' + t('doctor.noConfig')
            : (covered
                ? t('doctor.summaryPreviewOk')
                : t('doctor.summaryPreviewWarn', { pattern: previewPattern })),
        items: [item],
    };
}

// ─────────────────────────────────────────────────────────────
// 체크 5 — BUILD_FRESHNESS
// ─────────────────────────────────────────────────────────────

async function checkBuildFreshness(root) {
    const artifacts = ['dist', 'functions'];
    const sources = ['worker', 'backend'];

    let newestSource = { mtime: 0, path: null };
    for (const src of sources) {
        const dir = path.join(root, src);
        if (!existsSync(dir)) continue;
        const found = await newestFileTime(dir);
        if (found.mtime > newestSource.mtime) newestSource = found;
    }

    const items = [];
    for (const art of artifacts) {
        const dir = path.join(root, art);
        if (!existsSync(dir)) continue;
        const found = await newestFileTime(dir);
        const artifactTime = found.mtime;
        items.push({
            artifact: art,
            artifactTime: artifactTime ? new Date(artifactTime).toISOString() : null,
            newestSourceTime: newestSource.mtime ? new Date(newestSource.mtime).toISOString() : null,
            newestSource: newestSource.path
                ? path.relative(root, newestSource.path).split(path.sep).join('/')
                : null,
            stale: !!(artifactTime && newestSource.mtime && artifactTime < newestSource.mtime),
            fix: 'dok build',
        });
    }

    const stale = items.filter((i) => i.stale);
    const status = items.length === 0 ? 'skip' : (stale.length ? 'warn' : 'pass');
    return {
        id: 'BUILD_FRESHNESS',
        status,
        blocking: false,
        summary: items.length === 0
            ? t('doctor.checkNames.buildFreshness') + ' — ' + t('doctor.noBuildOutput')
            : (stale.length
                ? t('doctor.summaryStaleBuild', { count: String(stale.length) })
                : t('doctor.summaryBuildOk')),
        items,
    };
}

// ─────────────────────────────────────────────────────────────
// 리포트 수집
// ─────────────────────────────────────────────────────────────

/**
 * @param {string} sourceRoot 프로젝트 루트
 * @returns {Promise<object>} doctor 리포트
 */
export async function collectDoctorReport(sourceRoot = '.') {
    const root = path.resolve(sourceRoot);

    const hasConfig = CONFIG_CANDIDATES.some((n) => existsSync(path.join(root, n)));
    const raw = hasConfig ? await loadDokkebiConfigMerged(root, { quiet: true }) : {};
    const eff = hasConfig ? applySecurityPreset(raw || {}, { quiet: true }) : {};
    const env = { ...process.env, ...parseDotEnv(await readTextSafe(path.join(root, '.env'))) };

    const checks = {
        staleWorker: await checkStaleWorker(root),
        missingSecret: await checkMissingSecret(root, eff, env),
        configDrift: await checkConfigDrift(root, eff, hasConfig),
        previewOrigin: checkPreviewOrigin(root, eff, hasConfig),
        buildFreshness: await checkBuildFreshness(root),
    };

    const findings = [];

    if (!hasConfig) {
        findings.push({
            id: 'CONFIG_MISSING',
            check: 'CONFIG_DRIFT',
            severity: 'error',
            blocking: false,
            title: t('doctor.noConfig'),
            fix: '프로젝트 루트에서 실행하거나 dokkebi.config.js 를 생성하세요.',
        });
    }

    for (const item of checks.staleWorker.items) {
        if (!item.stale) continue;
        findings.push({
            id: 'STALE_WORKER',
            check: 'STALE_WORKER',
            severity: 'error',
            blocking: true,
            title: t('doctor.staleWorkerItem', {
                file: item.file,
                installed: String(item.installed),
                current: String(item.current),
            }),
            fix: t('doctor.staleWorkerFix'),
            data: { file: item.file, installed: item.installed, current: item.current },
        });
    }

    for (const item of checks.missingSecret.items) {
        if (!item.required || item.present) continue;
        findings.push({
            id: 'MISSING_SECRET',
            check: 'MISSING_SECRET',
            severity: 'error',
            blocking: true,
            title: t('doctor.missingSecretItem', { name: item.name, reason: item.reason }),
            fix: t('doctor.missingSecretFix', { name: item.name }),
            data: { name: item.name, envNames: item.envNames, present: false },
        });
    }

    for (const item of checks.configDrift.items) {
        findings.push({
            id: 'CONFIG_DRIFT',
            check: 'CONFIG_DRIFT',
            severity: 'warn',
            blocking: false,
            title: t('doctor.driftItem', {
                key: item.key,
                current: fmtValue(item.current),
                recommended: fmtValue(item.recommended),
            }),
            fix: item.fix,
            data: { key: item.key, current: item.current, recommended: item.recommended },
        });
    }

    for (const item of checks.configDrift.git.dirty) {
        findings.push({
            id: 'UNCOMMITTED_CHANGES',
            check: 'CONFIG_DRIFT',
            severity: 'error',
            blocking: true,
            title: t('doctor.uncommittedItem', { path: item.path, status: item.status }),
            fix: t('doctor.uncommittedFix'),
            data: { path: item.path, status: item.status },
        });
    }

    const preview = checks.previewOrigin.items[0];
    if (checks.previewOrigin.status === 'warn') {
        findings.push({
            id: 'PREVIEW_ORIGIN',
            check: 'PREVIEW_ORIGIN',
            severity: 'warn',
            blocking: false,
            title: t('doctor.previewItem', { pattern: preview.previewPattern }),
            fix: t('doctor.previewFix'),
            data: {
                previewPattern: preview.previewPattern,
                allowedOrigins: preview.allowedOrigins,
                snippet: preview.snippet,
            },
        });
    }

    for (const item of checks.buildFreshness.items) {
        if (!item.stale) continue;
        findings.push({
            id: 'STALE_BUILD',
            check: 'BUILD_FRESHNESS',
            severity: 'warn',
            blocking: false,
            title: t('doctor.buildItem', { artifact: item.artifact, source: item.newestSource || '-' }),
            fix: t('doctor.buildFix'),
            data: { artifact: item.artifact, artifactTime: item.artifactTime, newestSource: item.newestSource },
        });
    }

    const counts = { error: 0, warn: 0, info: 0 };
    for (const f of findings) counts[f.severity] += 1;
    const blocking = findings.some((f) => f.blocking === true);

    return {
        version: 1,
        generatedAt: new Date().toISOString(),
        sourceRoot: root,
        ok: !blocking,
        blocking,
        counts,
        checks,
        findings,
    };
}

// ─────────────────────────────────────────────────────────────
// 출력 포맷
// ─────────────────────────────────────────────────────────────

const STATUS_LABEL = {
    pass: () => t('doctor.statusPass'),
    warn: () => t('doctor.statusWarn'),
    fail: () => t('doctor.statusFail'),
    skip: () => t('doctor.statusSkip'),
};

const STATUS_ICON = { pass: '✓', warn: '⚠', fail: '✗', skip: '-' };

/**
 * 사람이 읽는 표 형태로 리포트를 렌더링합니다.
 * @param {object} report collectDoctorReport() 결과
 * @returns {string}
 */
export function formatDoctorReport(report) {
    const lines = [];
    const sep = '━'.repeat(52);
    lines.push('');
    lines.push(`[dokkebi] ${sep}`);
    lines.push(`[dokkebi] ${t('doctor.header')} — ${report.sourceRoot}`);
    lines.push(`[dokkebi] ${sep}`);
    lines.push('');

    for (const key of CHECK_ORDER) {
        const check = report.checks[key];
        if (!check) continue;
        const label = STATUS_LABEL[check.status] ? STATUS_LABEL[check.status]() : check.status;
        const icon = STATUS_ICON[check.status] || '-';
        lines.push(`  ${check.id.padEnd(17)} ${label.padEnd(5)} ${check.summary}`);
        if (check.status === 'skip') { lines.push(''); continue; }

        if (key === 'staleWorker') {
            for (const item of check.items) {
                if (!item.stale) continue;
                lines.push(`    ✗ ${t('doctor.staleWorkerItem', {
                    file: item.file,
                    installed: String(item.installed),
                    current: String(item.current),
                })}`);
                lines.push(`        → ${item.fix}`);
            }
        } else if (key === 'missingSecret') {
            for (const item of check.items) {
                const mark = item.present ? '✓' : '✗';
                lines.push(`    ${mark} ${item.name} — ${item.reason} (${item.present ? t('doctor.secretPresent') : t('doctor.secretMissing')})`);
                if (!item.present) lines.push(`        → ${item.fix}`);
            }
        } else if (key === 'configDrift') {
            for (const item of check.items) {
                lines.push(`    ⚠ ${t('doctor.driftItem', {
                    key: item.key,
                    current: fmtValue(item.current),
                    recommended: fmtValue(item.recommended),
                })}`);
                lines.push(`        → ${item.fix}`);
            }
            for (const item of check.git.dirty) {
                lines.push(`    ✗ ${t('doctor.uncommittedItem', { path: item.path, status: item.status })}`);
                lines.push(`        → ${t('doctor.uncommittedFix')}`);
            }
            if (!check.git.available) {
                lines.push(`    · ${t('doctor.gitNotRepo')}`);
            }
        } else if (key === 'previewOrigin') {
            const item = check.items[0];
            if (check.status === 'warn') {
                lines.push(`    ⚠ ${t('doctor.previewItem', { pattern: item.previewPattern })}`);
                lines.push(`        → ${t('doctor.previewFix')}`);
                lines.push(`        ${t('doctor.previewSnippet')}`);
                for (const l of String(item.snippet).split('\n')) lines.push(`          ${l}`);
            }
        } else if (key === 'buildFreshness') {
            for (const item of check.items) {
                if (!item.stale) continue;
                lines.push(`    ⚠ ${t('doctor.buildItem', { artifact: item.artifact, source: item.newestSource || '-' })}`);
                lines.push(`        → ${item.fix}`);
            }
        }
        lines.push('');
    }

    lines.push(t('doctor.summary', {
        errors: String(report.counts.error),
        warnings: String(report.counts.warn),
        infos: String(report.counts.info),
    }));
    lines.push(report.blocking ? t('doctor.blocking') : t('doctor.ok'));
    lines.push('');
    return lines.join('\n');
}

// ─────────────────────────────────────────────────────────────
// 엔트리 포인트
// ─────────────────────────────────────────────────────────────

/**
 * @param {string} src 프로젝트 디렉토리
 * @param {{ json?: boolean, strict?: boolean }} [options]
 */
export async function runDoctor(src = '.', options = {}) {
    const root = path.resolve(process.cwd(), src);
    const report = await collectDoctorReport(root);

    if (options.json === true) {
        console.log(JSON.stringify(report, null, 2));
    } else {
        console.log(formatDoctorReport(report));
    }

    // --json 은 기본적으로 항상 0 (CI 파이프라인 파싱 용).
    // 차단 문제가 있을 때 실패시키려면 --strict 를 함께 준다.
    const jsonLenient = options.json === true && options.strict !== true;
    if (report.blocking && !jsonLenient) process.exitCode = 1;

    return report;
}
