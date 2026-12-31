#!/usr/bin/env node

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";

import { createSecretRefScanner, Grimoire, resolveMasterKey, resolveVaultPath } from "./hetzer-vault.mjs";
import { parseEnv } from "../core/env.mjs";

export const MAX_DETECTION_MATCH_LENGTH = 16384;

export const DETECTION_RULES = [
    {
        id: "npm-token",
        type: "npm_token",
        label: "NPM Access Token",
        pattern: /\bnpm_[A-Za-z0-9]{36}\b/g,
    },
    {
        id: "anthropic-api-key",
        type: "anthropic_key",
        label: "Anthropic API Key",
        pattern: /\bsk-ant-[A-Za-z0-9_-]{24,512}\b/g,
    },
    {
        id: "openai-api-key",
        type: "openai_key",
        label: "OpenAI API Key",
        pattern: /\bsk-(?!ant-)[A-Za-z0-9_-]{24,512}\b/g,
    },
    {
        id: "gemini-api-key",
        type: "gemini_key",
        label: "Google Gemini API Key",
        pattern: /\bAIza[0-9A-Za-z-_]{35}\b/g,
    },
    {
        id: "github-token",
        type: "github_token",
        label: "GitHub Personal Access Token",
        pattern: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/g,
    },
    {
        id: "slack-token",
        type: "slack_token",
        label: "Slack Bot/User Token",
        pattern: /\bxox[baprs]-[A-Za-z0-9-]{20,}\b/g,
    },
    {
        id: "aws-access-key",
        type: "aws_key",
        label: "AWS Access Key ID",
        pattern: /\bAKIA[0-9A-Z]{16}\b/g,
    },
    {
        id: "jwt-token",
        type: "jwt",
        label: "JSON Web Token (JWT)",
        pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    },
    {
        id: "private-key",
        type: "private_key",
        label: "Private Key Certificate",
        pattern: /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\s\S]{1,16256}?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----/g,
    },
    {
        id: "database-url",
        type: "database_url",
        label: "Database URL with embedded credentials",
        pattern: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?):\/\/[^\s:@/]{1,256}:[^\s@/]{1,512}@[^\s]{1,1024}/gi,
    },
];

const FAST_PREFIXES = [
    "npm_", "sk-", "AIza", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "xox",
    "AKIA", "eyJ", "-----BEGIN", "postgres://", "postgresql://", "mysql://",
    "mariadb://", "mongodb://", "mongodb+srv://", "redis://", "rediss://",
    "amqp://", "amqps://",
];

function quickBailout(text) {
    if (!text || typeof text !== "string" || text.length < 16) return true;
    const lower = text.toLowerCase();
    for (let i = 0; i < FAST_PREFIXES.length; i++) {
        if (text.includes(FAST_PREFIXES[i]) || lower.includes(FAST_PREFIXES[i])) return false;
    }
    return !/[A-Za-z0-9+/_=-]{24}/.test(text);
}

export function shannonEntropy(value) {
    if (!value) return 0;
    const counts = new Map();
    for (const char of value) counts.set(char, (counts.get(char) || 0) + 1);
    let entropy = 0;
    for (const count of counts.values()) {
        const probability = count / value.length;
        entropy -= probability * Math.log2(probability);
    }
    return entropy;
}

function averageWordLength(value) {
    const words = value.match(/[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+/g);
    return words ? words.reduce((sum, word) => sum + word.length, 0) / words.length : 0;
}

// About 100 common letter pairs of English text. Words are full of them; random letters hit one in seven.
const COMMON_PAIRS = new Set((
    "th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se ha as ou io le ve co me de hi ri ro ic ne ea ra "
    + "ce li ch ll be ma si om ur ca el ta la ns di ho pe ec pr no ct us ac ot il tr ly nc et ut ss so rs un lo wa ge ie wh ee "
    + "wi em ad ol rt po we na ul ni ts mo ow pa im mi ai sh ir su id os"
).split(" "));

function looksLikeWords(value) {
    let pairs = 0;
    let common = 0;
    for (const word of value.toLowerCase().match(/[a-z]{2,}/g) || []) {
        for (let i = 0; i < word.length - 1; i++) {
            pairs++;
            if (COMMON_PAIRS.has(word.slice(i, i + 2))) common++;
        }
    }
    return pairs < 10 || common / pairs >= 0.4;
}

/**
 * True for a slash-separated path made of readable words, such as docs/audits/RELEASE_NOTES.
 * Random text breaks into much shorter "words", and random letters of one case lack common letter
 * pairs. Every segment and long chunk is judged by itself, so a random value at the end of a readable
 * path (a webhook URL, for example) is still a finding.
 */
function isReadablePath(value) {
    if (!value.includes("/") || /[+=]/.test(value) || averageWordLength(value) < 4) return false;
    if (!value.split("/").every(looksLikeWords)) return false;
    return value.split(/[/_-]/).every((chunk) => chunk.length < 12
        || (/^(?:[A-Za-z]+|\d+)$/.test(chunk) && averageWordLength(chunk) >= 4));
}

// NAME=secretRef:<id> is the recommended form. The candidate pattern stops at ":", so it arrives as
// NAME=secretRef. The id itself is scanned separately.
const SECRET_REF_ASSIGNMENT = /^(?:[A-Z][A-Z0-9_]*|[a-z][a-z0-9_]*)=secretRef$/;

// NAME=/absolute/path, common in shell scripts, and Environment=NAME=/absolute/path in systemd units.
// The path itself must still be readable.
const PATH_ASSIGNMENT = /^(?:Environment=)?[A-Za-z_][A-Za-z0-9_]*=(?=\/)/;

export function scanText(text) {
    const start = performance.now();
    if (quickBailout(text)) {
        return {
            hasSecrets: false,
            matches: [],
            latencyMs: Number((performance.now() - start).toFixed(4)),
        };
    }

    const matches = [];
    const addMatch = (item) => {
        const end = item.index + item.value.length;
        if (matches.some((existing) => item.index < existing.end && end > existing.index)) return;
        matches.push({ ...item, end });
    };
    for (const rule of DETECTION_RULES) {
        rule.pattern.lastIndex = 0;
        let match;
        while ((match = rule.pattern.exec(text)) !== null) {
            addMatch({
                type: rule.type,
                label: rule.label,
                defaultId: rule.id,
                value: match[0],
                index: match.index,
            });
        }
    }


    const candidatePattern = /\b[A-Za-z0-9][A-Za-z0-9+/_=-]{23,511}\b/g;
    const NON_SECRET_PREFIXES = [
        "call_", "tool_", "toolu_", "chunk_", "resp_", "turn_", "session_",
        "msg_", "exec-", "item-", "ctc_", "ctco_", "node_modules"
    ];
    // The candidate pattern allows "=", so NAME=<hex> arrives as one token and the hex skip below never sees
    // the hex. Skip it like bare hex unless the name says it holds a secret (API_KEY=<hex> stays a finding).
    const ASSIGNMENT = /^([A-Za-z_][A-Za-z0-9_]*)=([0-9a-fA-F]+)$/;
    const SENSITIVE_NAME = /KEY|SECRET|TOKEN|PASSWORD|PASSWD|PWD|AUTH|CREDENTIAL|PRIVATE|SIGNATURE/i;
    let candidate;
    while ((candidate = candidatePattern.exec(text)) !== null) {
        const val = candidate[0];
        if (NON_SECRET_PREFIXES.some((prefix) => val.startsWith(prefix))) continue;
        if (SECRET_REF_ASSIGNMENT.test(val) && text[candidate.index + val.length] === ":") continue;
        if (isReadablePath(val.replace(PATH_ASSIGNMENT, ""))) continue;
        if (/^[0-9a-fA-F]+$/.test(val)) continue; // Git commit hashes, MD5, SHA256 checksums
        const assignment = ASSIGNMENT.exec(val);
        if (assignment && !SENSITIVE_NAME.test(assignment[1])) continue; // HETZER_INSTANCE_ID=<hex>, COMMIT_SHA=<hex>
        if (shannonEntropy(val) < 4.3) continue;
        addMatch({
            type: "high_entropy",
            label: "High-entropy secret candidate",
            defaultId: "candidate-secret",
            value: val,
            index: candidate.index,
        });
    }

    return {
        hasSecrets: matches.length > 0,
        matches: matches.map(({ end: _end, ...item }) => item).sort((a, b) => a.index - b.index),
        latencyMs: Number((performance.now() - start).toFixed(4)),
    };
}

export function redactAndVault(text, { root, envFile, masterKey, autoVault = true } = {}) {
    const start = performance.now();
    const scan = scanText(text);

    if (!scan.hasSecrets) {
        return {
            text,
            redactedCount: 0,
            vaultedCount: 0,
            vaultErrors: [],
            detected: [],
            latencyMs: Number((performance.now() - start).toFixed(4)),
        };
    }

    let resultText = text;
    const detected = [];
    let vaultInstance = null;
    const vaultErrors = [];

    if (autoVault && root) {
        try {
            const actualEnvFile = envFile || path.join(root, ".env");
            const values = fs.existsSync(actualEnvFile) ? parseEnv(fs.readFileSync(actualEnvFile, "utf8")) : {};
            const key = masterKey || resolveMasterKey({ root, envValues: values });
            if (key && !String(key).startsWith("secretRef:")) {
                const envVault = resolveVaultPath(root);
                vaultInstance = new Grimoire({
                    dbPath: envVault || path.join(root, "data", "hetzer-vault.db"),
                    masterKey: key,
                });
            }
            if (!vaultInstance) vaultErrors.push("Vault unavailable: master key not configured.");
        } catch (error) {
            vaultErrors.push(`Vault unavailable: ${error.message}`);
        }
    }

    try {
        const uniqueValues = new Map();
        for (const item of scan.matches) {
            if (!uniqueValues.has(item.value)) {
                uniqueValues.set(item.value, item);
            }
        }

        for (const [rawVal, item] of uniqueValues.entries()) {
            const hash = crypto.createHash("sha256").update(rawVal).digest("hex").slice(0, 8);
            let refId = uniqueValues.size === 1 ? item.defaultId : `${item.defaultId}-${hash}`;
            let vaulted = false;

            if (vaultInstance) {
                try {
                    let existing = vaultInstance.find(refId);
                    if (existing && !vaultInstance.matchesSecret(refId, rawVal)) {
                        const collisionBase = `${item.defaultId}-${hash}`;
                        refId = collisionBase;
                        existing = vaultInstance.find(refId);
                        let suffix = 2;
                        while (existing && !vaultInstance.matchesSecret(refId, rawVal)) {
                            refId = `${collisionBase}-${suffix}`;
                            existing = vaultInstance.find(refId);
                            suffix += 1;
                        }
                    }

                    const allowedActions = ["compose.start", "process.start", "mcp.tools/call", "mcp.tools.call"];
                    vaultInstance.upsertTarget({ id: "sniffed-secrets", name: "sniffed-secrets", target_type: "hetzer-module" });
                    if (!existing) {
                        vaultInstance.create({
                            id: refId,
                            projectId: "sniffed-secrets",
                            keyName: refId,
                            label: item.label,
                            authType: "api-key",
                            scope: "env",
                            accessRole: "operator",
                            allowedActions,
                            secret: rawVal,
                            source: "secret-sniffer",
                        });
                    }
                    vaulted = true;
                } catch (error) {
                    vaultErrors.push(`Could not vault '${refId}': ${error.message}`);
                }
            }

            const refString = `secretRef:${refId}`;

            resultText = resultText.split(rawVal).join(refString);

            detected.push({
                type: item.type,
                label: item.label,
                id: refId,
                ref: refString,
                vaulted,
            });
        }
    } finally {
        if (vaultInstance) {
            try { vaultInstance.close(); } catch { /* Ignore */ }
        }
    }

    return {
        text: resultText,
        redactedCount: detected.length,
        vaultedCount: detected.filter((item) => item.vaulted).length,
        vaultErrors,
        detected,
        latencyMs: Number((performance.now() - start).toFixed(4)),
    };
}

export function restoreSecrets(text, { root, envFile, masterKey } = {}) {
    if (!text || typeof text !== "string" || !text.includes("secretRef:")) {
        return text;
    }

    let actualEnvFile = envFile || (root ? path.join(root, ".env") : "");
    let values = {};
    if (actualEnvFile && fs.existsSync(actualEnvFile)) {
        values = parseEnv(fs.readFileSync(actualEnvFile, "utf8"));
    }
    const key = masterKey || resolveMasterKey({ root, envValues: values });
    if (!key || String(key).startsWith("secretRef:")) {
        return text;
    }

    const envVault = root ? resolveVaultPath(root) : null;
    const dbPath = envVault || (root ? path.join(root, "data", "hetzer-vault.db") : "");
    if (!dbPath || !fs.existsSync(dbPath)) {
        return text;
    }

    const vault = new Grimoire({ dbPath, masterKey: key });
    try {
        return text.replace(createSecretRefScanner(), (match, id) => {
            try {
                const entry = vault.find(id);
                if (!entry) return match;
                const action = entry.allowedActions[0] || "process.start";
                const secret = vault.resolve(id, { targetId: entry.projectId, action });
                return secret !== null ? secret : match;
            } catch {
                return match;
            }
        });
    } finally {
        vault.close();
    }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
    const input = process.argv.slice(2).join(" ");
    if (!input) {
        process.stdout.write("Usage: sniffer.mjs <text_to_scan>\n");
        process.exit(0);
    }
    const res = redactAndVault(input, { autoVault: false });
    process.stdout.write(JSON.stringify(res, null, 2) + "\n");
}
