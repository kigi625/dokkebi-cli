/**
 * 시크릿 스캔 — 프로젝트 소스/커밋 대상 `.env` 에서 노출된 자격증명 탐지.
 *
 * `dok security --audit` 는 "설정이 안전한가"를 확인하지만, 실제로 값이 저장소에
 * 새어 나갔는지는 보지 못한다. 이 모듈은 프로젝트 트리를 훑어 다음을 찾는다.
 *
 *   - 개인키 블록 / AWS 액세스 키 / GitHub·Slack·Stripe·Google 토큰
 *   - `JWT_SECRET` / `D1_API_TOKEN` / `DOKKEBI_CAPABILITY_SECRET` 같은 시크릿 대입
 *   - `.gitignore` 로 덮이지 않은 `.env` 파일 (기본값으로 커밋되는 파일)
 *
 * 원칙:
 *   1. 발견한 값은 절대 원문으로 출력하지 않는다 (prefix/suffix 마스킹).
 *   2. 의존성·빌드 산출물·바이너리·대용량 파일은 건너뛴다.
 *   3. 외부 패키지 없이 fs + regex 만 사용한다 (오프라인 동작).
 */

import fs from 'fs/promises';
import path from 'path';

/** 1 MB 이상 파일은 스캔하지 않는다 (빌드 산출물/데이터 덤프 제외). */
const MAX_FILE_SIZE = 1024 * 1024;

/** 스캔하지 않는 디렉터리 (의존성 / 빌드 산출물 / VCS / 캐시). */
const SKIP_DIRS = new Set([
    'node_modules',
    '.git',
    'dist',
    'functions',
    'build',
    'out',
    '.next',
    '.nuxt',
    '.output',
    '.svelte-kit',
    'coverage',
    '.cache',
    '.dokkebi',
    '.wrangler',
    '.turbo',
    '.vite',
    '.vercel',
    '.netlify',
    'vendor',
    '__pycache__',
    '.venv',
    'venv',
    '.tox',
    '.idea',
    '.vscode',
]);

/** 텍스트로 취급해 스캔할 확장자. */
const TEXT_EXTENSIONS = new Set([
    '.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.mts', '.cts',
    '.vue', '.svelte', '.astro',
    '.json', '.jsonc', '.json5',
    '.yml', '.yaml', '.toml', '.ini', '.cfg', '.conf', '.properties',
    '.md', '.mdx', '.txt', '.rst',
    '.sh', '.bash', '.zsh', '.ps1', '.bat', '.cmd',
    '.html', '.htm', '.css', '.scss', '.less', '.svg',
    '.xml', '.graphql', '.gql', '.sql', '.prisma',
    '.tf', '.tfvars', '.example', '.sample', '.template', '.lock',
]);

/** 확장자 없이 텍스트로 취급할 파일명. */
const TEXT_FILENAMES = new Set([
    'Dockerfile', 'Makefile', 'Procfile', 'LICENSE', 'LICENCE',
    'README', '.npmrc', '.pypirc', '.netrc', '.env', '.gitignore',
]);

/**
 * 따옴표 없는 `KEY=value` 의 value 를 **리터럴로 신뢰하는** 파일.
 * `.env` / YAML / TOML / 쉘 같은 설정 파일은 `JWT_SECRET=abc123` 이 곧 값이지만,
 * JS/TS 코드의 `jwtSecret: resolveJwtSecret(...)` 는 식별자/표현식이므로 시크릿이 아니다.
 */
const BARE_LITERAL_EXTENSIONS = new Set([
    '.env', '.yml', '.yaml', '.toml', '.ini', '.cfg', '.conf', '.properties',
    '.tfvars', '.sh', '.bash', '.zsh', '.ps1', '.bat', '.cmd',
    '.example', '.sample', '.template', '.defaults',
]);

/**
 * 토큰 형태 시크릿 패턴.
 * severity 는 보안 감사(findings) 와 같은 vocabulary 를 쓴다: error | warn | info.
 */
const SECRET_PATTERNS = [
    {
        kind: 'private-key',
        severity: 'error',
        re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g,
        previewIsSafe: true, // 헤더 자체는 시크릿 material 이 아니다
    },
    { kind: 'aws-access-key', severity: 'error', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
    { kind: 'github-token', severity: 'error', re: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,})\b/g },
    { kind: 'slack-token', severity: 'error', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
    { kind: 'stripe-live-key', severity: 'error', re: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/g },
    { kind: 'google-api-key', severity: 'error', re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
    { kind: 'google-oauth-secret', severity: 'error', re: /\bGOCSPX-[A-Za-z0-9_-]{20,}\b/g },
    { kind: 'npm-token', severity: 'error', re: /\bnpm_[A-Za-z0-9]{30,}\b/g },
    { kind: 'generic-api-key', severity: 'warn', re: /\bsk-[A-Za-z0-9_-]{16,}\b/g },
];

/**
 * 시크릿 이름(환경변수/설정 키) 기반 대입 규칙.
 * 값이 리터럴이고 placeholder 가 아닐 때만 finding 으로 올린다.
 */
const SECRET_NAME_RULES = [
    {
        kind: 'jwt-secret',
        severity: 'error',
        names: ['DOKKEBI_JWT_SECRET', 'JWT_SECRET', 'jwtSecret', 'jwt_secret'],
    },
    {
        kind: 'capability-secret',
        severity: 'error',
        names: ['DOKKEBI_CAPABILITY_SECRET', 'CAPABILITY_SECRET', 'capabilitySecret', 'capabilitySecretEnv'],
    },
    {
        kind: 'd1-api-token',
        severity: 'error',
        names: ['D1_API_TOKEN', 'CF_API_TOKEN', 'CLOUDFLARE_API_TOKEN', 'apiToken', 'api_token', 'cfApiToken'],
    },
    {
        kind: 'provider-api-key',
        severity: 'error',
        names: [
            'OPENAI_API_KEY', 'ANTHROPIC_API_KEY', 'AZURE_OPENAI_API_KEY',
            'GOOGLE_API_KEY', 'GEMINI_API_KEY', 'GOOGLE_CLIENT_SECRET',
            'STRIPE_SECRET_KEY', 'STRIPE_API_KEY',
            'SLACK_TOKEN', 'SLACK_BOT_TOKEN', 'SLACK_SIGNING_SECRET',
            'GITHUB_TOKEN', 'GH_TOKEN', 'GITHUB_CLIENT_SECRET',
            'NPM_TOKEN', 'SENDGRID_API_KEY', 'TWILIO_AUTH_TOKEN',
            'SUPABASE_SERVICE_KEY', 'SUPABASE_SERVICE_ROLE_KEY', 'SERVICE_ROLE_KEY',
            'AWS_SECRET_ACCESS_KEY', 'AWS_ACCESS_KEY_ID',
            'FIREBASE_API_KEY', 'HUGGINGFACE_TOKEN', 'DATADOG_API_KEY',
            'DATABASE_URL', 'REDIS_URL',
        ],
    },
    {
        kind: 'admin-password',
        severity: 'warn',
        names: ['DOKKEBI_ADMIN_PASSWORD', 'ADMIN_PASSWORD'],
    },
];

/** `capabilitySecretEnv` 처럼 "이름만 참조" 하는 키는 대입 규칙에서 제외한다. */
const SECRET_NAME_BLOCKLIST = new Set(['capabilitySecretEnv']);

/** `.env` 계열 파일 판별. */
const ENV_FILE_RE = /^\.env(\..+)?$/i;
/** 커밋해도 되는 예시 파일 (`.env.example` 등) — "미보호 .env" 경고 대상 아님. */
const ENV_EXAMPLE_RE = /^\.env\.(example|sample|template|dist|defaults)$/i;

/** 명백한 placeholder — finding 으로 올리지 않는다. */
const PLACEHOLDER_RES = [
    /^your[-_ ]?/i,
    /^change[-_ ]?me/i,
    /^changeme$/i,
    /^x{3,}$/i,
    /^<.*>$/,
    /^\$\{.*\}$/,
    /^process\.env/i,
    /^\*+$/,
    /^-+$/,
    /^replace[-_ ]?/i,
    /^(placeholder|example|examplevalue|dummy|redacted|secret|password|test)$/i,
    /^(string|value|token|key|secret)$/i,
];

const SEVERITIES = ['error', 'warn', 'info'];

/* ── 유틸 ────────────────────────────────────────────────────────────── */

async function _stat(p) {
    try { return await fs.stat(p); } catch { return null; }
}

async function _exists(p) {
    const s = await _stat(p);
    return !!s && s.isFile();
}

async function _readText(p) {
    try { return await fs.readFile(p, 'utf-8'); } catch { return ''; }
}

function _toPosix(p) {
    return String(p || '').split(path.sep).join('/');
}

/**
 * 시크릿 원문을 절대 출력하지 않는 마스커.
 * 앞 4자 / 뒤 2자만 남기고 중간은 고정 길이 `***` 로 덮는다
 * (원문 길이까지 노출하지 않도록 별을 늘리지 않는다).
 * @param {string} value
 * @returns {string}
 */
export function maskSecret(value) {
    const s = String(value ?? '');
    if (!s) return '';
    if (s.length <= 6) return '*'.repeat(Math.min(s.length, 8));
    return `${s.slice(0, 4)}***${s.slice(-2)}`;
}

/**
 * 명백한 placeholder 인지 판별.
 * @param {string} value
 * @returns {boolean}
 */
export function isPlaceholderValue(value) {
    const v = String(value ?? '').trim();
    if (!v) return true;
    if (v.length < 8) return true;
    if (/^(["']{2})$/.test(v)) return true;
    if (v.includes('${') || v.includes('<')) return true;
    if (/^process\.env\b/i.test(v)) return true;
    if (/^env\.[A-Za-z_]/i.test(v)) return true;
    if (/^\$[A-Za-z_({]/.test(v)) return true; // $VAR, $(cmd)
    if (/^%[A-Za-z_][A-Za-z0-9_]*%$/.test(v)) return true; // %VAR%
    for (const re of PLACEHOLDER_RES) {
        if (re.test(v)) return true;
    }
    return false;
}

/* ── .gitignore 파싱/매칭 ───────────────────────────────────────────── */

function globToRegExp(glob) {
    let out = '';
    let i = 0;
    while (i < glob.length) {
        const ch = glob[i];
        if (ch === '*') {
            if (glob[i + 1] === '*') {
                if (glob[i + 2] === '/') {
                    out += '(?:[^/]+/)*';
                    i += 3;
                    continue;
                }
                out += '.*';
                i += 2;
                continue;
            }
            out += '[^/]*';
            i += 1;
            continue;
        }
        if (ch === '?') {
            out += '[^/]';
            i += 1;
            continue;
        }
        if (ch === '[') {
            const close = glob.indexOf(']', i + 1);
            if (close > i) {
                out += '[' + glob.slice(i + 1, close).replace(/\\/g, '\\\\') + ']';
                i = close + 1;
                continue;
            }
        }
        out += ch.replace(/[.+^${}()|[\]\\]/g, '\\$&');
        i += 1;
    }
    return out;
}

/**
 * .gitignore 텍스트 → 규칙 배열.
 * @param {string} text
 * @returns {Array<{ pattern: string, negated: boolean, dirOnly: boolean, anchored: boolean }>}
 */
export function parseIgnoreRules(text) {
    const rules = [];
    for (const rawLine of String(text || '').split(/\r?\n/)) {
        let line = rawLine.replace(/\s+$/, '');
        if (!line.trim()) continue;
        if (line.trimStart().startsWith('#')) continue;
        let negated = false;
        if (line.startsWith('!')) {
            negated = true;
            line = line.slice(1);
        }
        if (line.startsWith('\\')) line = line.slice(1);
        let dirOnly = false;
        if (line.endsWith('/')) {
            dirOnly = true;
            line = line.replace(/\/+$/, '');
        }
        if (!line) continue;
        const anchored = line.includes('/');
        if (line.startsWith('/')) line = line.slice(1);
        if (!line) continue;
        rules.push({ pattern: line, negated, dirOnly, anchored });
    }
    return rules;
}

function _ruleMatchesPath(rule, relPath) {
    const re = rule.anchored
        ? new RegExp('^' + globToRegExp(rule.pattern) + '(?:/.*)?$')
        : new RegExp('^' + globToRegExp(rule.pattern) + '$');
    if (rule.anchored) return re.test(relPath);
    // 비고정 패턴은 경로의 어떤 세그먼트든 매칭되면 된다 (디렉터리 상속 무시 규칙).
    for (const seg of relPath.split('/')) {
        if (re.test(seg)) return true;
    }
    return false;
}

/**
 * 경로가 .gitignore 로 덮이는지 판별 (git 의 "상위 디렉터리가 제외되면 하위도 제외" 규칙 포함).
 * @param {string} relPath — 프로젝트 루트 기준 상대경로 (posix)
 * @param {Array<{ base: string, rules: any[] }>} rulesets — base 는 해당 .gitignore 가 있는 디렉터리
 * @returns {boolean}
 */
export function isIgnoredPath(relPath, rulesets) {
    const target = _toPosix(relPath);
    if (!target) return false;
    let ignored = false;
    for (const rs of rulesets || []) {
        let rel = target;
        if (rs.base) {
            if (target === rs.base) continue;
            if (!target.startsWith(rs.base + '/')) continue;
            rel = target.slice(rs.base.length + 1);
        }
        for (const rule of rs.rules) {
            if (_ruleMatchesPath(rule, rel)) ignored = !rule.negated;
        }
    }
    return ignored;
}

/* ── 파일 수집 ───────────────────────────────────────────────────────── */

function _looksTextual(name, buffer) {
    const ext = path.extname(name).toLowerCase();
    if (TEXT_EXTENSIONS.has(ext)) return true;
    if (!ext && TEXT_FILENAMES.has(name)) return true;
    // 확장자가 없거나 알 수 없는 확장자 → NUL 바이트가 없으면 텍스트로 간주.
    const probe = buffer.subarray(0, Math.min(buffer.length, 8000));
    for (const b of probe) {
        if (b === 0) return false;
    }
    return true;
}

function _isEnvFile(name) {
    return ENV_FILE_RE.test(name);
}

function _isEnvExample(name) {
    return ENV_EXAMPLE_RE.test(name);
}

/* ── 라인 스캔 ───────────────────────────────────────────────────────── */

/**
 * `sk-...` 처럼 형태가 느슨한 토큰의 오탐을 줄인다.
 * 실제 API 키는 숫자를 포함하는 경우가 거의 없지 않지만, 문서/CSS 클래스명은
 * `sk-` + 영단어인 경우가 많다 → 숫자가 없으면 generic 으로 보지 않는다.
 * @param {string} token
 * @returns {boolean}
 */
function _isLikelyGenericApiKey(token) {
    if (!/\d/.test(token)) return false;
    if (/(?:example|placeholder|dummy|sample|redacted|xxxx)/i.test(token)) return false;
    return true;
}

function _scanLine(line, lineNo, file, findings, seen, opts = {}) {
    const allowBareValue = opts.allowBareValue === true;
    const hit = (kind, severity, preview) => ({ kind, severity, preview });

    // 1) 토큰 형태 시크릿
    const tokens = [];
    for (const rule of SECRET_PATTERNS) {
        rule.re.lastIndex = 0;
        let m;
        while ((m = rule.re.exec(line)) !== null) {
            const token = m[0];
            if (rule.kind === 'generic-api-key' && !_isLikelyGenericApiKey(token)) continue;
            const preview = rule.previewIsSafe === true ? token : maskSecret(token);
            tokens.push(hit(rule.kind, rule.severity, preview));
            if (m.index === rule.re.lastIndex) rule.re.lastIndex += 1;
        }
    }

    // 2) 시크릿 이름 대입 (JWT_SECRET=..., apiToken: '...' 등)
    const named = [];
    for (const rule of SECRET_NAME_RULES) {
        const names = rule.names.filter((n) => !SECRET_NAME_BLOCKLIST.has(n));
        if (names.length === 0) continue;
        const re = new RegExp(
            '(?:^|[^A-Za-z0-9_$])(?:export\\s+)?(?:const\\s+|let\\s+|var\\s+)?(' +
                names.join('|') +
                ')\\s*[:=]\\s*(?:"([^"\\n]*)"|\'([^\'\\n]*)\'|([^\\s"\'`,;#]+))',
            'g',
        );
        let m;
        while ((m = re.exec(line)) !== null) {
            // 따옴표 없는 값은 설정 파일(.env/YAML/TOML/쉘)에서만 리터럴로 본다.
            // 코드의 `jwtSecret: resolveJwtSecret(...)` / `apiToken: e.D1_API_TOKEN` 은
            // 값이 아니라 참조이므로 시크릿 finding 이 아니다.
            const bare = m[4] !== undefined;
            if (bare && !allowBareValue) {
                if (m.index === re.lastIndex) re.lastIndex += 1;
                continue;
            }
            const value = m[2] ?? m[3] ?? m[4] ?? '';
            if (isPlaceholderValue(value)) continue;
            if (/^process\.env/i.test(value)) continue;
            named.push(hit(rule.kind, rule.severity, maskSecret(value)));
            if (m.index === re.lastIndex) re.lastIndex += 1;
        }
    }

    // 3) 일반 `sk-` 패턴은 전용 패턴/이름 규칙이 잡힌 줄에서는 중복 보고하지 않는다.
    const specific = tokens.some((t) => t.kind !== 'generic-api-key') || named.length > 0;
    const merged = [...tokens, ...named].filter((h) => {
        if (h.kind === 'generic-api-key' && specific) return false;
        return true;
    });

    for (const h of merged) {
        const key = `${file}:${lineNo}:${h.kind}`;
        if (seen.has(key)) continue;
        seen.add(key);
        findings.push({
            file,
            line: lineNo,
            kind: h.kind,
            severity: h.severity,
            maskedPreview: h.preview,
        });
    }
}

/* ── 공개 API ───────────────────────────────────────────────────────── */

/**
 * 프로젝트 트리에서 시크릿을 찾는다.
 *
 * @param {string} rootDir — 스캔 루트 (프로젝트 루트)
 * @param {object} [opts]
 * @param {number} [opts.maxFileSize] — 스캔 최대 파일 크기 (기본 1MB)
 * @param {string[]} [opts.skipDirs] — 추가로 건너뛸 디렉터리
 * @param {boolean} [opts.checkGitignore=true] — `.gitignore` 로 덮인 경로는 건너뛰고,
 *   덮이지 않은 `.env` 는 경고한다.
 * @param {number} [opts.maxFindings=500] — 최대 finding 수
 * @returns {Promise<{
 *   findings: Array<{ file: string, line: number, kind: string, severity: string, maskedPreview: string }>,
 *   scannedFiles: number,
 *   skipped: number,
 *   skippedFiles: Array<{ file: string, reason: string }>,
 *   counts: { error: number, warn: number, info: number },
 *   truncated: boolean,
 * }>}
 */
export async function scanSecrets(rootDir, opts = {}) {
    const root = path.resolve(String(rootDir || '.'));
    const maxFileSize = Number(opts.maxFileSize) > 0 ? Number(opts.maxFileSize) : MAX_FILE_SIZE;
    const maxFindings = Number(opts.maxFindings) > 0 ? Number(opts.maxFindings) : 500;
    const checkGitignore = opts.checkGitignore !== false;
    const skipDirs = new Set(SKIP_DIRS);
    for (const d of Array.isArray(opts.skipDirs) ? opts.skipDirs : []) skipDirs.add(String(d));

    const findings = [];
    const skippedFiles = [];
    const seen = new Set();
    let scannedFiles = 0;
    let truncated = false;

    const rootStat = await _stat(root);
    if (!rootStat || !rootStat.isDirectory()) {
        return _finalize(findings, scannedFiles, skippedFiles, truncated);
    }

    /** @type {Array<{ base: string, rules: any[] }>} */
    const rulesets = [];
    if (checkGitignore) {
        const rootIgnore = path.join(root, '.gitignore');
        if (await _exists(rootIgnore)) {
            rulesets.push({ base: '', rules: parseIgnoreRules(await _readText(rootIgnore)) });
        }
    }

    const ctx = { rulesets, skipDirs, maxFileSize, maxFindings, findings, seen, skippedFiles };

    const walk = async (dir, relDir) => {
        let entries;
        try {
            entries = await fs.readdir(dir, { withFileTypes: true });
        } catch {
            ctx.skippedFiles.push({ file: relDir || '.', reason: 'unreadable' });
            return;
        }
        entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
        for (const entry of entries) {
            if (entry.name === '.DS_Store') continue; // macOS 잡음 — 건드리지 않는다
            const abs = path.join(dir, entry.name);
            const rel = relDir ? `${relDir}/${entry.name}` : entry.name;

            if (entry.isSymbolicLink()) {
                ctx.skippedFiles.push({ file: rel, reason: 'symlink' });
                continue;
            }
            if (entry.isDirectory()) {
                if (skipDirs.has(entry.name)) {
                    ctx.skippedFiles.push({ file: rel, reason: 'skipped-dir' });
                    continue;
                }
                if (checkGitignore) {
                    const nestedIgnore = path.join(abs, '.gitignore');
                    if (await _exists(nestedIgnore)) {
                        ctx.rulesets.push({ base: rel, rules: parseIgnoreRules(await _readText(nestedIgnore)) });
                    }
                }
                await walk(abs, rel);
                continue;
            }
            if (!entry.isFile()) continue;
            // 편집기/도구가 남긴 백업 파일은 스캔 대상이 아니다 (오래된 시크릿이 남기 쉬움).
            if (entry.name.endsWith('.bak')) {
                ctx.skippedFiles.push({ file: rel, reason: 'backup-file' });
                continue;
            }

            if (ctx.findings.length >= ctx.maxFindings) {
                truncated = true;
                return;
            }

            const envFile = _isEnvFile(entry.name);
            // .gitignore 로 덮인 경로는 커밋될 수 없으므로 스캔하지 않는다.
            // (로컬 `.env`, 로컬 개인키처럼 "원래 있어야 할 자리"의 시크릿은 노출이 아니다)
            if (checkGitignore && isIgnoredPath(rel, ctx.rulesets)) {
                ctx.skippedFiles.push({ file: rel, reason: envFile ? 'gitignored-env' : 'gitignored' });
                continue;
            }

            const st = await _stat(abs);
            if (!st) {
                ctx.skippedFiles.push({ file: rel, reason: 'unreadable' });
                continue;
            }
            if (st.size > maxFileSize) {
                ctx.skippedFiles.push({ file: rel, reason: 'too-large' });
                continue;
            }

            let buffer;
            try {
                buffer = await fs.readFile(abs);
            } catch {
                ctx.skippedFiles.push({ file: rel, reason: 'unreadable' });
                continue;
            }
            if (!_looksTextual(entry.name, buffer)) {
                ctx.skippedFiles.push({ file: rel, reason: 'binary' });
                continue;
            }

            const text = buffer.toString('utf-8');
            const lines = text.split(/\r?\n/);

            if (envFile && !_isEnvExample(entry.name)) {
                // .gitignore 로 덮이지 않은 .env 는 기본 설정상 커밋 대상 → 경고.
                findings.push({
                    file: rel,
                    line: 1,
                    kind: 'env-not-ignored',
                    severity: 'warn',
                    maskedPreview: `${entry.name} is not covered by .gitignore`,
                });
            }

            scannedFiles += 1;
            const ext = path.extname(entry.name).toLowerCase();
            const allowBareValue = envFile || BARE_LITERAL_EXTENSIONS.has(ext) || entry.name === 'Dockerfile';
            for (let i = 0; i < lines.length; i++) {
                const line = lines[i];
                if (!line || !line.trim()) continue;
                _scanLine(line, i + 1, rel, findings, seen, { allowBareValue });
            }
        }
    };

    await walk(root, '');
    return _finalize(findings, scannedFiles, skippedFiles, truncated);
}

function _finalize(findings, scannedFiles, skippedFiles, truncated) {
    const counts = { error: 0, warn: 0, info: 0 };
    for (const f of findings) {
        if (counts[f.severity] !== undefined) counts[f.severity] += 1;
    }
    findings.sort((a, b) => {
        if (a.file !== b.file) return a.file < b.file ? -1 : 1;
        if (a.line !== b.line) return a.line - b.line;
        return a.kind < b.kind ? -1 : a.kind > b.kind ? 1 : 0;
    });
    return {
        findings,
        scannedFiles,
        skipped: skippedFiles.length,
        skippedFiles,
        counts,
        truncated: truncated === true,
    };
}

/**
 * 시크릿 스캔 결과 요약 문자열 (감사 출력/전용 출력 공용).
 * @param {ReturnType<typeof _finalize>} secrets
 * @param {{ prefix?: string, maxItems?: number }} [opts]
 * @returns {string}
 */
export function formatSecretsReport(secrets, opts = {}) {
    const prefix = typeof opts.prefix === 'string' ? opts.prefix : '[dokkebi] ';
    const maxItems = Number(opts.maxItems) > 0 ? Number(opts.maxItems) : 50;
    const list = secrets?.findings || [];
    const scanned = Number(secrets?.scannedFiles || 0);
    const skipped = Number(secrets?.skipped || 0);
    const counts = secrets?.counts || { error: 0, warn: 0, info: 0 };

    const lines = [];
    if (list.length === 0) {
        lines.push(`${prefix}🔑 Secret scan — 시크릿 없음 (${scanned} file(s) scanned, ${skipped} skipped)`);
        return lines.join('\n');
    }

    lines.push(
        `${prefix}🔑 Secret scan — ${list.length} finding(s) (${scanned} file(s) scanned, ${skipped} skipped)` +
            ` · error ${counts.error || 0} / warn ${counts.warn || 0} / info ${counts.info || 0}`,
    );
    const icon = { error: '❌', warn: '⚠️ ', info: 'ℹ️ ' };
    for (const f of list.slice(0, maxItems)) {
        lines.push(`  ${icon[f.severity] || '•'} [${f.kind}] ${f.file}:${f.line}  ${f.maskedPreview}`);
    }
    if (list.length > maxItems) {
        lines.push(`  … 외 ${list.length - maxItems}건`);
    }
    if (secrets?.truncated === true) {
        lines.push('  (결과가 잘렸습니다 — maxFindings 를 늘리거나 범위를 좁히세요)');
    }
    return lines.join('\n');
}

export { SEVERITIES };
