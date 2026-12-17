/**
 * SQL allowlist "learn" 모드 결정 (클라이언트 → 서버 SQL 디버그 보고).
 *
 * learn 모드가 켜지면 클라이언트가 실행 SQL 문자열(`_debugSql`)을 서버로 함께
 * 전송하고, 서버는 미등록 queryId 를 그 SQL 로 fallback 실행 + 학습 이벤트를
 * 기록한다. 이 경로는 진단용이며 프로덕션에서는 노출되면 안 된다.
 *
 * 문서화된 기본값: dev = true, prod = false
 *   - `dok dev`  : learn 기본 ON (개발 편의) — src/commands/dev.js
 *   - `dok build`: learn 기본 OFF — 명시적 opt-in 이 있어야만 ON
 *
 * canonical config key : `security.queryRegistry.learn`
 * alias config key     : `security.queryLearn`
 *                        (dok create 가 생성하는 README 의 `security.queryLearn: false` 예시 호환)
 *
 * 우선순위:
 *   1. 명시적 `learn: false`  → OFF (explicit-off)   ← dev 에서도 존중
 *   2. 명시적 `learn: true`   → ON  (opt-in)        ← build 에서 유일한 활성화 경로
 *      단, build 에서 `queryRegistry.strict: true` 가 함께 켜져 있으면 strict 우선 (strict-off)
 *   3. 설정 없음              → dev: ON (dev-default), build: OFF (default-off)
 *
 * `queryRegistry.strict === true` 는 미등록 쿼리를 차단하므로 learn(SQL 평문 전송)과
 * 모순된다. build 에서는 strict 가 우선한다.
 */

/** 정본 설정 키 (dokkebi.config.js) */
export const QUERY_LEARN_CONFIG_KEY = 'security.queryRegistry.learn';
/** 호환 별칭 설정 키 (dokkebi.config.js) */
export const QUERY_LEARN_ALIAS_CONFIG_KEY = 'security.queryLearn';

/**
 * learn 모드 결정 (순수 함수 — I/O 없음).
 *
 * @param {object | null | undefined} config - dokkebi.config.js 원본(보정된 설정)
 * @param {{ mode?: 'build' | 'dev', dev?: boolean }} [options]
 *        mode 가 'dev' (또는 dev: true) 이면 설정이 없을 때 ON 이 기본값이다.
 * @returns {{
 *   enabled: boolean,
 *   strict: boolean,
 *   source: string | null,
 *   reason: 'default-off' | 'dev-default' | 'opt-in' | 'explicit-off' | 'strict-off',
 *   mode: 'build' | 'dev',
 * }}
 */
export function resolveQueryLearn(config, options = {}) {
    const cfg = config && typeof config === 'object' ? config : {};
    const sec = cfg.security && typeof cfg.security === 'object' ? cfg.security : {};
    const secQr = sec.queryRegistry && typeof sec.queryRegistry === 'object' ? sec.queryRegistry : {};
    const qr = cfg.queryRegistry && typeof cfg.queryRegistry === 'object' ? cfg.queryRegistry : {};

    const mode = options.mode === 'dev' || options.dev === true ? 'dev' : 'build';
    // strict 는 top-level(queryRegistry.strict, config loader canonical) 과
    // security 하위 표기를 모두 인정한다.
    const strict = qr.strict === true || secQr.strict === true;

    // 정본 키가 true/false 를 명시하면 별칭보다 우선한다.
    let explicit = null;
    if (secQr.learn === true || secQr.learn === false) {
        explicit = { value: secQr.learn, source: QUERY_LEARN_CONFIG_KEY };
    } else if (sec.queryLearn === true || sec.queryLearn === false) {
        explicit = { value: sec.queryLearn, source: QUERY_LEARN_ALIAS_CONFIG_KEY };
    }

    if (explicit && explicit.value === false) {
        return { enabled: false, strict, source: explicit.source, reason: 'explicit-off', mode };
    }
    if (explicit && explicit.value === true) {
        if (mode === 'build' && strict) {
            // build 에서 strict(미등록 쿼리 차단)와 learn(SQL 평문 전송)은 상충 — strict 우선.
            return { enabled: false, strict, source: explicit.source, reason: 'strict-off', mode };
        }
        return { enabled: true, strict, source: explicit.source, reason: 'opt-in', mode };
    }
    if (mode === 'dev') {
        return { enabled: true, strict, source: null, reason: 'dev-default', mode };
    }
    return { enabled: false, strict, source: null, reason: 'default-off', mode };
}

/**
 * 빌드 로그용 한 줄 요약.
 *
 * @param {{ enabled: boolean, strict?: boolean, source?: string | null, reason?: string, mode?: string }} [resolved]
 * @returns {string}
 */
export function formatQueryLearnLog(resolved) {
    const r = resolved && typeof resolved === 'object' ? resolved : resolveQueryLearn(null);
    if (r.enabled) {
        const why = r.reason === 'dev-default'
            ? 'dev default'
            : `opt-in (${r.source}: true)`;
        return `[dokkebi]   query learn: ON — ${why}. `
            + '⚠ SQL 디버그 정보(_debugSql)가 서버로 전송됩니다.';
    }
    if (r.reason === 'strict-off') {
        return '[dokkebi]   query learn: OFF — queryRegistry.strict: true 가 우선 (learn opt-in 무시)';
    }
    if (r.reason === 'explicit-off') {
        return `[dokkebi]   query learn: OFF — explicit opt-out (${r.source}: false)`;
    }
    return '[dokkebi]   query learn: OFF — production default '
        + `(opt-in: ${QUERY_LEARN_CONFIG_KEY}: true)`;
}
