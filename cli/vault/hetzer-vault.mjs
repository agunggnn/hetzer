// Canonical Hetzer credential vault.
// Grimoire is the product surface; this SQLite store is the only persistence
// backend used by CLI services and MCP callers.

import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { parseEnv } from "../core/env.mjs";
import { recordAuditEvent } from "./audit.mjs";
import { assertInteractiveHumanSession } from "./human-guard.mjs";

export function secureFilePermissions(filePath, { run = spawnSync } = {}) {
    if (!filePath || filePath === ":memory:") return;
    try {
        fs.chmodSync(filePath, 0o600);
    } catch { /* Windows or unsupported filesystem */ }
    if (process.platform === "win32") {
        try {
            const username = process.env.USERNAME || process.env.USER;
            if (username && fs.existsSync(filePath)) {
                run("icacls", [filePath, "/inheritance:r", "/grant:r", `${username}:(R,W)`], {
                    windowsHide: true,
                    stdio: "ignore",
                    timeout: 3000,
                });
            }
        } catch { /* best effort on Windows */ }
    }
}

const MAX_ENTRIES = 500;
const MAX_SECRET_LENGTH = 8192;
const ID_PATTERN = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const ALLOWED_ACTION_PATTERN = /^[a-z0-9]+(?:[.:_/-][a-z0-9]+)*$/;

export const SCOPES = new Set(["header", "query", "env", "basic"]);
export const REALMS = new Set(["core", "data", "memory", "social", "command", "frontier"]);
export const ACCESS_ROLES = new Set(["reader", "operator", "admin"]);
/**
 * Where vault events are mirrored into the audit ledger: an explicit option, HETZER_AUDIT_LOG_PATH,
 * or the workspace default when the database sits in <root>/data. Other layouts and in-memory
 * vaults record to SQLite only.
 */
export function resolveVaultAuditLogFile({ auditLogFile, dbPath } = {}) {
    if (auditLogFile === false) return null;
    if (auditLogFile) return path.resolve(auditLogFile);
    if (process.env.HETZER_AUDIT_LOG_PATH) return path.resolve(process.env.HETZER_AUDIT_LOG_PATH);
    if (!dbPath || dbPath === ":memory:") return null;
    const dataDir = path.dirname(path.resolve(dbPath));
    if (path.basename(dataDir) !== "data") return null;
    return path.join(path.dirname(dataDir), ".hetzer", "audit.log");
}

export const SECRET_REF_PATTERN = /^secretRef:([a-z0-9]+(?:-[a-z0-9]+)*)$/;

/**
 * Fresh global matcher for secretRef tokens embedded in longer text. A reference only matches when
 * the whole token is a valid credential id: "secretRef:github.pat" or "secretRef:npm_token" are left
 * untouched instead of resolving the shorter prefix ("github", "npm"). A sentence-ending period or
 * comma still ends the token; a trailing hyphen, underscore or dotted suffix does not.
 */
export function createSecretRefScanner() {
    return /secretRef:([a-z0-9]+(?:-[a-z0-9]+)*)(?![A-Za-z0-9_-]|\.[A-Za-z0-9])/g;
}

function sha256(text) {
    return crypto.createHash("sha256").update(String(text)).digest("hex");
}

export function deriveKey(masterKey) {
    const raw = crypto.hkdfSync("sha256", String(masterKey), "hetzer-grimoire-v1", "grimoire-master-key", 32);
    return Buffer.from(raw).toString("hex");
}

export function normalizeMasterKey(raw) {
    const text = String(raw || "").trim();
    if (/^[0-9a-f]{64}$/i.test(text)) return text.toLowerCase();
    if (text.length >= 32) return sha256(text);
    return "";
}

export function generateMasterKey() {
    return crypto.randomBytes(48).toString("base64url");
}

/** Ledger event type for a vault audit action: `vault.set-credential` -> `VAULT_SET_CREDENTIAL`, `policy.loaded` -> `VAULT_POLICY_LOADED`. */
export function vaultAuditEventType(action) {
    const name = String(action || "unknown").replace(/^vault[._-]/i, "").replace(/[^a-zA-Z0-9]+/g, "_").replace(/^_+|_+$/g, "");
    return `VAULT_${name}`.toUpperCase();
}

/** The one credential id grammar: what the vault accepts on create, and what a secretRef can name. */
export function isCredentialId(id) {
    return typeof id === "string" && ID_PATTERN.test(id);
}

export function isSecretRef(reference) {
    return typeof reference === "string" && SECRET_REF_PATTERN.test(reference.trim());
}

export function formatSecretRef(id) {
    const trimmed = String(id || "").trim();
    if (!trimmed || !ID_PATTERN.test(trimmed)) {
        throw new Error(`Invalid credential ID '${id}' for secretRef formatting (must be lowercase kebab-case).`);
    }
    return `secretRef:${trimmed}`;
}

export function parseSecretRef(reference) {
    const match = SECRET_REF_PATTERN.exec(String(reference || "").trim());
    if (!match) throw new Error("secretRef must use the form secretRef:<credential-id>.");
    return match[1];
}

export function resolveVaultPath(root, configuredPath = undefined) {
    const override = String(
        configuredPath === undefined ? process.env.HETZER_VAULT_PATH || "" : configuredPath,
    ).trim();
    if (!override) return "";
    if (override === ":memory:") return ":memory:";
    return path.isAbsolute(override) ? override : path.join(root || process.cwd(), override);
}

export function getIsolatedKeyPath(homeDir) {
    try {
        const home = homeDir || os.homedir();
        return path.join(home, ".hetzer", "grimoire.key");
    } catch {
        return "";
    }
}

/** The master key variable name read before vault format 2. It is no longer read; see `resolveMasterKey`. */
export const RETIRED_MASTER_KEY_ALIAS = "SHADOW_GRIMOIRE_KEY";

function retiredKeyAliasError(where) {
    const error = new Error(
        `${RETIRED_MASTER_KEY_ALIAS} is set in ${where} but is no longer read (retired with vault format 2). `
        + `Rename it to HETZER_GRIMOIRE_KEY and keep its value. Do not run 'hetzer init' instead: `
        + "it would generate a different key, and the credentials already in the vault could not be decrypted with it.",
    );
    error.code = "ERR_MASTER_KEY_ALIAS_RETIRED";
    return error;
}

/** Names the per-instance key file. Random, not secret: it lets a workspace find its key outside the workspace. */
export const INSTANCE_ID_PATTERN = /^[a-f0-9]{32}$/;

export function generateInstanceId() {
    return crypto.randomBytes(16).toString("hex");
}

function resolveKeyHome({ homeDir, baseEnv = process.env } = {}) {
    return homeDir || baseEnv.HETZER_INSTALL_HOME || (baseEnv === process.env ? os.homedir() : "");
}

/** `~/.hetzer/keys/<instance-id>.key`, or "" when the id is malformed or no home directory is known. */
export function getInstanceKeyPath(instanceId, homeDir) {
    const id = String(instanceId || "").trim();
    if (!INSTANCE_ID_PATTERN.test(id)) return "";
    try {
        const home = homeDir || os.homedir();
        return path.join(home, ".hetzer", "keys", `${id}.key`);
    } catch {
        return "";
    }
}

function readKeyFile(file) {
    if (!file || !fs.existsSync(file)) return "";
    try {
        const value = fs.readFileSync(file, "utf8").trim();
        return value && !value.startsWith("secretRef:") ? value : "";
    } catch {
        return "";
    }
}

/**
 * Writes a master key to its per-instance file (directory 0700, file 0600). An existing file is kept when it holds
 * the same key and refused when it holds another one, so a second init never replaces a key a vault depends on.
 */
export function writeInstanceKey({ instanceId, masterKey, homeDir } = {}) {
    const file = getInstanceKeyPath(instanceId, resolveKeyHome({ homeDir }));
    if (!file) throw new Error("Unable to determine the per-instance key path (malformed HETZER_INSTANCE_ID or no home directory).");
    const key = String(masterKey || "").trim();
    if (!key) throw new Error("Refusing to write an empty master key.");
    const existing = readKeyFile(file);
    if (existing) {
        if (normalizeMasterKey(existing) === normalizeMasterKey(key)) return file;
        const error = new Error(`A different master key already exists at '${file}'. Refusing to overwrite it.`);
        error.code = "ERR_MASTER_KEY_CONFLICT";
        throw error;
    }
    const dir = path.dirname(file);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    try { fs.chmodSync(path.dirname(dir), 0o700); fs.chmodSync(dir, 0o700); } catch { /* Windows */ }
    fs.writeFileSync(file, key + "\n", { encoding: "utf8", mode: 0o600, flag: "wx" });
    secureFilePermissions(file);
    return file;
}

/**
 * Lookup order: runtime environment, workspace `.env` (written by builds before 0.7.0), the per-instance key file
 * named by `HETZER_INSTANCE_ID`, then the shared isolated key file. Returns `{ key, source }` with `source` one of
 * "environment", "env-file", "instance-file", "shared-file" or "" (no key). Throws `ERR_MASTER_KEY_ALIAS_RETIRED`
 * when the retired alias is the key the previous build would have used and the current name is not set in either
 * place, so an upgrade never continues with no key or with another key in silence.
 */
export function locateMasterKey({ envValues = {}, baseEnv = process.env, homeDir } = {}) {
    const usable = (value) => Boolean(value) && !String(value).startsWith("secretRef:");
    if (usable(baseEnv.HETZER_GRIMOIRE_KEY)) return { key: String(baseEnv.HETZER_GRIMOIRE_KEY).trim(), source: "environment" };
    if (usable(envValues.HETZER_GRIMOIRE_KEY)) return { key: String(envValues.HETZER_GRIMOIRE_KEY).trim(), source: "env-file" };

    const aliasWhere = usable(baseEnv[RETIRED_MASTER_KEY_ALIAS])
        ? "the environment"
        : (usable(envValues[RETIRED_MASTER_KEY_ALIAS]) ? "the workspace .env" : "");
    const alias = aliasWhere === "the environment" ? baseEnv[RETIRED_MASTER_KEY_ALIAS] : envValues[RETIRED_MASTER_KEY_ALIAS];
    // The alias used to take precedence over the key files. Same key: nothing changes.
    const accept = (key, source) => {
        if (aliasWhere && normalizeMasterKey(alias) !== normalizeMasterKey(key)) throw retiredKeyAliasError(aliasWhere);
        return { key, source };
    };

    // Key files live outside the workspace, so a sandbox that mounts only the workspace cannot read them.
    const effectiveHome = resolveKeyHome({ homeDir, baseEnv });
    if (effectiveHome) {
        const instanceKey = readKeyFile(getInstanceKeyPath(envValues.HETZER_INSTANCE_ID, effectiveHome));
        if (instanceKey) return accept(instanceKey, "instance-file");
        const sharedKey = readKeyFile(getIsolatedKeyPath(effectiveHome));
        if (sharedKey) return accept(sharedKey, "shared-file");
    }

    if (aliasWhere) throw retiredKeyAliasError(aliasWhere);
    return { key: "", source: "" };
}

export function resolveMasterKey({ envValues = {}, baseEnv = process.env, homeDir } = {}) {
    return locateMasterKey({ envValues, baseEnv, homeDir }).key;
}

function replaceEnvLine(text, name, value) {
    const lines = String(text || "").split(/\r?\n/).filter((line) => !line.startsWith(`${name}=`));
    while (lines.length && lines[lines.length - 1] === "") lines.pop();
    if (value !== undefined) lines.push(`${name}=${value}`);
    return lines.join("\n") + "\n";
}

/**
 * Moves the master key out of the workspace `.env` into `~/.hetzer/keys/<instance-id>.key` and records the
 * instance id in `.env`. The id is not secret; the key file is mode 0600 in a 0700 directory.
 */
export function isolateMasterKey({ root = process.cwd(), envFile, homeDir } = {}) {
    const targetEnv = envFile || path.join(root, ".env");
    let envContent = "";
    let values = {};
    if (fs.existsSync(targetEnv)) {
        envContent = fs.readFileSync(targetEnv, "utf8");
        values = parseEnv(envContent);
    }
    const currentKey = String(values.HETZER_GRIMOIRE_KEY || process.env.HETZER_GRIMOIRE_KEY || "").trim();
    if (!currentKey || currentKey.startsWith("secretRef:")) {
        const located = locateMasterKey({ envValues: values, homeDir });
        if (located.source === "instance-file") {
            return { isolatedFile: getInstanceKeyPath(values.HETZER_INSTANCE_ID, resolveKeyHome({ homeDir })), envFile: targetEnv, alreadyIsolated: true };
        }
        throw new Error("No HETZER_GRIMOIRE_KEY found to isolate. Run 'hetzer init' first.");
    }

    const instanceId = INSTANCE_ID_PATTERN.test(String(values.HETZER_INSTANCE_ID || "").trim())
        ? String(values.HETZER_INSTANCE_ID).trim()
        : generateInstanceId();
    const isolatedFile = writeInstanceKey({ instanceId, masterKey: currentKey, homeDir });

    if (fs.existsSync(targetEnv)) {
        const cleanedEnv = replaceEnvLine(replaceEnvLine(envContent, "HETZER_GRIMOIRE_KEY"), "HETZER_INSTANCE_ID", instanceId);
        fs.writeFileSync(targetEnv, cleanedEnv, { encoding: "utf8", mode: 0o600 });
        secureFilePermissions(targetEnv);
    }

    return {
        isolatedFile,
        envFile: targetEnv,
        alreadyIsolated: false,
    };
}

function keyBuffer(masterKey) {
    return Buffer.from(deriveKey(masterKey), "hex");
}

function encryptSecret(masterKey, plaintext, aad) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", keyBuffer(masterKey), iv);
    cipher.setAAD(Buffer.from(aad));
    const encrypted = Buffer.concat([cipher.update(String(plaintext), "utf8"), cipher.final()]);
    return `${iv.toString("base64")}.${encrypted.toString("base64")}.${cipher.getAuthTag().toString("base64")}`;
}

function decryptSecret(masterKey, payload, aad) {
    try {
        const [iv, ciphertext, authTag] = String(payload || "").split(".");
        if (!iv || !ciphertext || !authTag) return null;
        const decipher = crypto.createDecipheriv("aes-256-gcm", keyBuffer(masterKey), Buffer.from(iv, "base64"));
        decipher.setAAD(Buffer.from(aad));
        decipher.setAuthTag(Buffer.from(authTag, "base64"));
        return Buffer.concat([
            decipher.update(Buffer.from(ciphertext, "base64")),
            decipher.final(),
        ]).toString("utf8");
    } catch {
        return null;
    }
}

function credentialAad(id, createdAt) {
    return `hetzer-vault:v1:${id}:${createdAt}`;
}

export function grimoireAad(id, createdAt) {
    return `grimoire:v1:${id}:${createdAt}`;
}

export function computeGrantSignature(masterKey, id, { allowedActions, allowedOrigins, rawInjection, bindHosts } = {}) {
    if (!masterKey) return "";
    const subkey = crypto.createHmac("sha256", keyBuffer(masterKey))
        .update("hetzer:grant-integrity:v1")
        .digest();
    const payload = JSON.stringify({
        id: String(id || "").trim().toLowerCase(),
        actions: [...(allowedActions || [])].sort(),
        origins: [...(allowedOrigins || [])].sort(),
        raw: rawInjection || "deny",
        hosts: [...(bindHosts || [])].sort(),
    });
    return crypto.createHmac("sha256", subkey).update(payload).digest("hex");
}

export function verifyGrantSignature(masterKey, row) {
    if (!masterKey || !row || !row.grant_sig) return false;
    const expected = computeGrantSignature(masterKey, row.id, {
        allowedActions: parseJsonArray(row.allowed_actions),
        allowedOrigins: parseJsonArray(row.allowed_origins),
        rawInjection: row.raw_injection || "deny",
        bindHosts: parseJsonArray(row.bind_hosts),
    });
    try {
        const a = Buffer.from(String(row.grant_sig), "hex");
        const b = Buffer.from(expected, "hex");
        return a.length === b.length && crypto.timingSafeEqual(a, b);
    } catch {
        return false;
    }
}

export function computeAuditMac(masterKey, entryHash) {
    // Writers hold the key in different forms (raw text from the environment, normalized inside the vault).
    // normalizeMasterKey is idempotent, so every form maps to the same MAC key.
    const normalizedKey = normalizeMasterKey(masterKey);
    if (!normalizedKey) return "";
    const subkey = crypto.createHmac("sha256", keyBuffer(normalizedKey))
        .update("hetzer:audit-integrity:v1")
        .digest();
    return crypto.createHmac("sha256", subkey).update(String(entryHash)).digest("hex");
}

export function computeApprovalSignature(masterKey, { credentialId, policyHash, targetOrigin } = {}) {
    if (!masterKey) return "";
    const subkey = crypto.createHmac("sha256", keyBuffer(masterKey))
        .update("hetzer:policy-approval:v1")
        .digest();
    const payload = JSON.stringify({
        credential: String(credentialId || "").trim().toLowerCase(),
        hash: String(policyHash || "").trim().toLowerCase(),
        origin: String(targetOrigin || ""),
    });
    return crypto.createHmac("sha256", subkey).update(payload).digest("hex");
}

export function verifyApprovalSignature(masterKey, row) {
    if (!masterKey || !row || !row.sig) return false;
    const expected = computeApprovalSignature(masterKey, {
        credentialId: row.credential_id,
        policyHash: row.policy_hash,
        targetOrigin: row.target_origin,
    });
    try {
        const a = Buffer.from(String(row.sig), "hex");
        const b = Buffer.from(expected, "hex");
        return a.length === b.length && a.length > 0 && crypto.timingSafeEqual(a, b);
    } catch {
        return false;
    }
}

/**
 * Returns an Error with a stable code when a credential's grants are not honored because their
 * signature is missing or does not verify, or null when the grants can be trusted.
 */
export function grantIntegrityError(entry) {
    if (!entry || entry.grantValid !== false) return null;
    const error = new Error(
        `Grants for credential '${entry.id}' are not trusted: the grant signature is missing or does not match.\n`
        + "A missing signature means the credential predates grant signing; an operator can review and sign it with:\n"
        + "  hetzer creds grant --sign-existing\n"
        + "A mismatched signature means the vault was modified outside Hetzer; reset it with:\n"
        + `  hetzer creds grant ${entry.id} --reset`,
    );
    error.code = "ERR_GRANT_SIGNATURE_INVALID";
    return error;
}

/**
 * Returns an Error with a stable code when a credential's grant binds it to hosts that do not
 * include this machine, or null when the credential is unbound or this host is listed. The host
 * is always the OS hostname; callers cannot supply it, so a flag cannot widen the binding.
 */
export function hostBindingError(entry) {
    const bindHosts = entry?.bindHosts || [];
    if (bindHosts.length === 0) return null;
    const currentHost = String(os.hostname() || "").toLowerCase();
    if (bindHosts.some((host) => String(host).toLowerCase() === currentHost)) return null;
    const error = new Error(
        `Credential '${entry.id}' is bound to hosts [${bindHosts.join(", ")}], but current host '${currentHost}' is not permitted.`,
    );
    error.code = "ERR_HOST_BINDING_MISMATCH";
    return error;
}

function safeJsonArray(value, validate = () => true) {
    const source = Array.isArray(value) ? value : [];
    return [...new Set(source.map((item) => String(item || "").trim()).filter((item) => item && validate(item)))];
}

function parseJsonArray(value) {
    try {
        const parsed = JSON.parse(value || "[]");
        return Array.isArray(parsed) ? parsed : [];
    } catch {
        return [];
    }
}

function slug(value) {
    return String(value || "")
        .trim()
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, "-")
        .replace(/^-+|-+$/g, "");
}

function ensureParent(file) {
    if (file === ":memory:") return;
    fs.mkdirSync(path.dirname(file), { recursive: true });
}

/**
 * Whether this account may open an existing vault file for reading and writing. SQLite reports a refusal only as
 * "unable to open database file", so this names the cause. A missing file is not a refusal: the vault is created.
 */
export function checkVaultFileAccess(dbPath, { open = fs.openSync, close = fs.closeSync } = {}) {
    if (!dbPath || dbPath === ":memory:") return { exists: false, denied: false };
    try {
        if (!fs.statSync(dbPath).isFile()) return { exists: false, denied: false };
    } catch {
        return { exists: false, denied: false };
    }
    try {
        close(open(dbPath, "r+"));
        return { exists: true, denied: false };
    } catch (error) {
        return { exists: true, denied: ["EACCES", "EPERM"].includes(error?.code), code: error?.code };
    }
}

/** How to give a vault file that refuses this account back to it. */
export function vaultAccessFix(dbPath, platform = process.platform) {
    return platform === "win32"
        ? `In PowerShell opened as Administrator:\n    takeown /F "${dbPath}"\n    icacls "${dbPath}" /reset\n`
            + "Then run the command again from a normal PowerShell; Hetzer limits the file to your account again when it opens it."
        : `Give the file back to your account:\n    sudo chown "$(id -un)" "${dbPath}"\n    chmod 600 "${dbPath}"`;
}

/** Why a vault file refuses this account, for the open error and 'hetzer doctor'. */
export function vaultAccessDeniedReason(platform = process.platform) {
    return platform === "win32"
        ? "Hetzer limits this file to the Windows account that created it, so another account cannot open it. "
            + "This happens when the vault was created under another user account or another Windows installation "
            + "(for example after reinstalling Windows and keeping the drive)."
        : "The file belongs to another user or its permissions leave you no read and write access "
            + "(for example after creating the vault with sudo).";
}

/**
 * SQLite reports a vault it cannot open or create as "unable to open database file", without the path.
 * Name the file and the usual causes so the person can fix it; other errors pass through unchanged.
 */
export function vaultOpenError(error, dbPath, { access = checkVaultFileAccess, platform = process.platform } = {}) {
    const message = String(error?.message || error);
    const code = error?.code;
    const cannotOpen = /unable to open database file/i.test(message) || ["EACCES", "EPERM", "ENOTDIR", "EEXIST"].includes(code);
    if (!cannotOpen) return error;
    const fileAccess = access(dbPath);
    if (fileAccess.denied) {
        const denied = new Error(
            `Your account is not allowed to open the vault at ${dbPath} (${fileAccess.code}). `
            + `${vaultAccessDeniedReason(platform)}\n${vaultAccessFix(dbPath, platform)}`,
        );
        denied.code = "ERR_VAULT_ACCESS_DENIED";
        denied.cause = error;
        return denied;
    }
    const wrapped = new Error(
        `Cannot open the vault at ${dbPath} (${message}). ` +
        "Check that this path is a file, not a folder, and that its folder is writable by you " +
        "(on Windows, Controlled Folder Access, OneDrive or another sync tool can block it). " +
        "Run 'hetzer doctor' to see which workspace is in use, or run the command from your project folder after 'hetzer init'.",
    );
    wrapped.code = "ERR_VAULT_OPEN_FAILED";
    wrapped.cause = error;
    return wrapped;
}

/**
 * The on-disk vault format this build reads and writes. A vault stamped with a higher number was made
 * by a newer Hetzer and is refused before anything in it is changed. A vault without a stamp predates
 * the marker and is version 1. Builds before the marker do not check it, so the protection starts here.
 */
export const VAULT_FORMAT_VERSION = 2;

/** Tables that format 2 removes, and the marker that keeps the migration's ledger record owed until it is written. */
const FORMAT_2_DROPPED_TABLES = ["vault_targets", "vault_audit_findings", "vault_metadata"];
const MIGRATION_V2_PENDING_AUDIT = "pending-audit:migrate-schema-v2";

const warnedLegacyFiles = new Set();

/** Once per file and process. A warning, not an error: the vault itself is intact and still usable. */
function warnLegacyJsonNotImported({ file, ids }) {
    if (warnedLegacyFiles.has(file)) return;
    warnedLegacyFiles.add(file);
    const shown = ids.slice(0, 10).join(", ") + (ids.length > 10 ? ` and ${ids.length - 10} more` : "");
    process.emitWarning(
        `${file} holds ${ids.length} credential(s) that were never imported into this vault (${shown}). `
        + "This Hetzer no longer imports the legacy JSON vault. Add those credentials again with 'hetzer creds set <id>', "
        + "or import the file with the Hetzer version that created it before upgrading. Rename or remove the file to stop this warning.",
        { type: "HetzerVaultWarning", code: "HETZER_LEGACY_VAULT_NOT_IMPORTED" },
    );
}

export class Grimoire {
    constructor({ dbPath, file, legacyFile, masterKey, root, auditLogFile }) {
        const rootDir = root || process.cwd();
        const envPath = resolveVaultPath(rootDir);
        const resolvedDb = dbPath || file || envPath || path.join(rootDir, "data", "hetzer-vault.db");
        this.dbPath = resolvedDb;
        this.masterKey = normalizeMasterKey(masterKey);
        this.auditLogFile = resolveVaultAuditLogFile({ auditLogFile, dbPath: resolvedDb });
        try {
            ensureParent(this.dbPath);
            this.db = new DatabaseSync(this.dbPath);
        } catch (error) {
            throw vaultOpenError(error, this.dbPath);
        }
        try {
            // Before the first query: another process opening, migrating or closing the same vault can hold the
            // file for a moment, and without a timeout that first query fails at once with "database is locked".
            // A connection setting only; nothing is written, so a refused vault still stays byte-identical.
            this.db.exec("PRAGMA busy_timeout = 5000;");
            this._assertFormatSupported();
            this._initSchema();
        } catch (error) {
            try { this.db.close(); } catch {}
            throw vaultOpenError(error, this.dbPath);
        }
        if (!this._meta("format_version")) this._setMeta("format_version", String(VAULT_FORMAT_VERSION));
        if (this.dbPath !== ":memory:") {
            secureFilePermissions(this.dbPath);
        }
        this.legacyImport = this._legacyJsonState(legacyFile);
        if (this.legacyImport.pending) warnLegacyJsonNotImported(this.legacyImport);
    }

    get file() {
        return this.dbPath;
    }

    get unlocked() {
        return Boolean(this.masterKey);
    }

    get formatVersion() {
        return Number(this._meta("format_version")) || VAULT_FORMAT_VERSION;
    }

    /** Read-only: runs before any DDL, migration or stamp, so a refused vault is left untouched. */
    _assertFormatSupported() {
        const hasMeta = this.db.prepare("SELECT 1 AS present FROM sqlite_master WHERE type = 'table' AND name = 'vault_meta'").get();
        if (!hasMeta) return;
        const stored = this.db.prepare("SELECT value FROM vault_meta WHERE key = 'format_version'").get()?.value;
        if (stored === undefined) return;
        const version = /^[1-9][0-9]*$/.test(String(stored)) ? Number(stored) : 0;
        if (version < 1) {
            const error = new Error("The vault format marker is not a valid version number; refusing to open it.");
            error.code = "ERR_VAULT_FORMAT_UNSUPPORTED";
            throw error;
        }
        if (version > VAULT_FORMAT_VERSION) {
            const error = new Error(`This vault uses format ${version}, but this Hetzer reads format ${VAULT_FORMAT_VERSION}. Upgrade Hetzer to open it; nothing was changed.`);
            error.code = "ERR_VAULT_FORMAT_UNSUPPORTED";
            throw error;
        }
    }

    _initSchema() {
        // Retry once on SQLITE_BUSY during parallel test open — WAL + busy_timeout mitigates this.
        const execWithRetry = (sql) => {
            let lastErr;
            for (let attempt = 0; attempt < 3; attempt += 1) {
                try {
                    this.db.exec(sql);
                    return;
                } catch (err) {
                    lastErr = err;
                    const msg = String(err?.message || "");
                    if (!msg.includes("database is locked") && !msg.includes("busy")) throw err;
                    // Tiny backoff before retry; busy_timeout handles most cases.
                    const start = Date.now();
                    while (Date.now() - start < 20) { /* spin */ }
                }
            }
            throw lastErr;
        };
        execWithRetry(`
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;`);
        const hasExisting = Boolean(this.db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'vault_credentials'").get());
        const hasMeta = Boolean(this.db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'vault_meta'").get());
        const storedVersion = hasMeta ? this.db.prepare("SELECT value FROM vault_meta WHERE key = 'format_version'").get()?.value : undefined;
        const currentVersion = storedVersion !== undefined ? (Number(storedVersion) || 1) : (hasExisting ? 1 : VAULT_FORMAT_VERSION);

        // Remaining DDL uses standard exec (already has busy_timeout guard)
        this.db.exec(`

            CREATE TABLE IF NOT EXISTS vault_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS vault_credentials (
                id TEXT PRIMARY KEY,
                target_id TEXT NOT NULL,
                key_name TEXT NOT NULL,
                label TEXT NOT NULL,
                realm TEXT NOT NULL,
                auth_type TEXT NOT NULL,
                transport_scope TEXT NOT NULL,
                access_role TEXT NOT NULL,
                header_name TEXT,
                username TEXT,
                notes TEXT,
                allowed_actions TEXT NOT NULL DEFAULT '[]',
                allowed_origins TEXT NOT NULL DEFAULT '[]',
                raw_injection TEXT NOT NULL DEFAULT 'deny',
                bind_hosts TEXT NOT NULL DEFAULT '[]',
                encrypted_value TEXT NOT NULL,
                crypto_version TEXT NOT NULL DEFAULT 'hetzer-vault-v1',
                source TEXT NOT NULL DEFAULT 'explicit',
                expires_at TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                last_used_at TEXT,
                grant_sig TEXT,
                is_valid INTEGER NOT NULL DEFAULT 1,
                UNIQUE(target_id, key_name)
            );

            CREATE TABLE IF NOT EXISTS vault_approved_policies (
                id TEXT PRIMARY KEY,
                credential_id TEXT NOT NULL,
                policy_hash TEXT NOT NULL,
                target_origin TEXT NOT NULL,
                policy_path TEXT,
                approved_at TEXT NOT NULL,
                approved_by TEXT NOT NULL DEFAULT 'operator',
                sig TEXT,
                UNIQUE(credential_id, policy_hash)
            );

            CREATE TABLE IF NOT EXISTS vault_audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target_id TEXT,
                credential_id TEXT,
                reason TEXT,
                outcome TEXT NOT NULL,
                metadata TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_vault_credentials_target
                ON vault_credentials(target_id, is_valid);
            CREATE INDEX IF NOT EXISTS idx_vault_approved_policies_hash
                ON vault_approved_policies(policy_hash);
            CREATE INDEX IF NOT EXISTS idx_vault_audit_created
                ON vault_audit_events(created_at);
        `);

        // Migration to format version 2: drop legacy pentest tables on older existing vaults
        if (hasExisting && currentVersion < 2) this._migrateToFormat2();
        this._flushMigrationAudit();

        // Migration check for existing tables lacking new Gate G0 grant columns
        try {
            const cols = new Set(this.db.prepare("PRAGMA table_info(vault_credentials)").all().map((c) => c.name));
            if (!cols.has("allowed_origins")) {
                this.db.exec("ALTER TABLE vault_credentials ADD COLUMN allowed_origins TEXT NOT NULL DEFAULT '[]';");
                // Baseline migration for legacy credentials with empty actions
                this.db.exec(`
                    UPDATE vault_credentials
                    SET allowed_actions = '["process.start","mcp.tools/call"]'
                    WHERE is_valid = 1 AND (allowed_actions = '[]' OR allowed_actions IS NULL);
                `);
            }
            if (!cols.has("raw_injection")) {
                this.db.exec("ALTER TABLE vault_credentials ADD COLUMN raw_injection TEXT NOT NULL DEFAULT 'deny';");
            }
            if (!cols.has("bind_hosts")) {
                this.db.exec("ALTER TABLE vault_credentials ADD COLUMN bind_hosts TEXT NOT NULL DEFAULT '[]';");
            }
            if (!cols.has("grant_sig")) {
                this.db.exec("ALTER TABLE vault_credentials ADD COLUMN grant_sig TEXT;");
            }
            const approvalCols = new Set(this.db.prepare("PRAGMA table_info(vault_approved_policies)").all().map((c) => c.name));
            if (!approvalCols.has("sig")) {
                this.db.exec("ALTER TABLE vault_approved_policies ADD COLUMN sig TEXT;");
            }
        } catch { /* best effort migration */ }
    }

    /**
     * Drops the tables format 2 removes and stamps the vault, in one transaction, so concurrent openers run it
     * once and an interruption leaves either the old vault or the migrated one. The SQLite audit row is written
     * in the same transaction. The ledger record is owed through a marker and written by `_flushMigrationAudit`.
     */
    _migrateToFormat2() {
        this.db.exec("BEGIN IMMEDIATE");
        try {
            const stored = this.db.prepare("SELECT value FROM vault_meta WHERE key = 'format_version'").get()?.value;
            if ((Number(stored) || 1) >= 2) {
                this.db.exec("COMMIT");
                return;
            }
            const droppedTables = {};
            for (const table of FORMAT_2_DROPPED_TABLES) {
                if (!this.db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").get(table)) continue;
                droppedTables[table] = Number(this.db.prepare(`SELECT COUNT(*) AS count FROM ${table}`).get().count);
                this.db.exec(`DROP TABLE ${table}`);
            }
            const event = {
                actor: "hetzer-migration",
                action: "vault.migrate-schema-v2",
                reason: "One-time migration to format version 2 (dropped legacy pentest tables).",
                outcome: "allowed",
                metadata: { fromFormat: Number(stored) || 1, toFormat: 2, droppedTables, migratedAt: new Date().toISOString() },
            };
            this._setMeta("format_version", "2");
            this._setMeta(MIGRATION_V2_PENDING_AUDIT, JSON.stringify(event));
            this._insertAuditRow(event);
            this.db.exec("COMMIT");
        } catch (error) {
            try { this.db.exec("ROLLBACK"); } catch {}
            throw error;
        }
    }

    /**
     * Writes the migration's ledger record if it is still owed, and clears the marker only once the ledger took
     * it. A ledger that refuses now (for example a damaged one) is tried again on every later open, and a process
     * that opened the vault locked leaves the record to one that has the key, so it is written with a MAC. Two
     * processes opening at the same moment can both write it: at least once, not exactly once.
     */
    _flushMigrationAudit() {
        const owed = this._meta(MIGRATION_V2_PENDING_AUDIT);
        if (!owed) return;
        if (this.auditLogFile) {
            if (!this.unlocked) return;
            let event;
            try { event = JSON.parse(owed); } catch { event = null; }
            if (event) {
                this._mirrorAuditToLedger(event);
                if (this.auditLedgerError) return;
            }
        }
        this.db.prepare("DELETE FROM vault_meta WHERE key = ?").run(MIGRATION_V2_PENDING_AUDIT);
    }

    /**
     * Format 2 no longer imports the legacy JSON vault. This only reports it: the ids in an existing legacy
     * file that are not in this vault, unless an earlier build recorded that it imported that file.
     */
    _legacyJsonState(legacyFile) {
        const none = { pending: false, file: "", ids: [] };
        try {
            if (!legacyFile || !fs.existsSync(legacyFile)) return none;
            const resolved = path.resolve(legacyFile);
            if (this._meta(`legacy-json:${sha256(resolved)}`)) return none;
            const parsed = JSON.parse(fs.readFileSync(resolved, "utf8"));
            if (!Array.isArray(parsed?.entries)) return none;
            const ids = [...new Set(parsed.entries.map((entry) => String(entry?.id || "")))]
                .filter((id) => isCredentialId(id) && !this.find(id));
            return ids.length ? { pending: true, file: resolved, ids } : none;
        } catch {
            return none;
        }
    }

    /**
     * Credentials whose grants have no signature (created before grant signing existed).
     * Their grants are not honored until an operator reviews and signs them. Signing is never
     * automatic: a missing signature is exactly what a writer without the master key can produce,
     * so treating "unsigned" as "trusted" would make the signature meaningless.
     */
    listUnsignedGrants() {
        return this.db.prepare("SELECT * FROM vault_credentials WHERE grant_sig IS NULL AND is_valid = 1 ORDER BY created_at ASC")
            .all()
            .map((row) => ({
                id: row.id,
                allowedActions: parseJsonArray(row.allowed_actions),
                allowedOrigins: parseJsonArray(row.allowed_origins),
                rawInjection: row.raw_injection || "deny",
                bindHosts: parseJsonArray(row.bind_hosts),
            }));
    }

    /** Sign the current stored grants of the given unsigned credentials. Rows that already carry a signature are never touched. */
    signLegacyGrants(ids) {
        if (!this.unlocked) throw new Error("Grimoire is locked: HETZER_GRIMOIRE_KEY (master key) is not set.");
        const wanted = new Set((ids || []).map((id) => String(id)));
        const signed = [];
        for (const row of this.db.prepare("SELECT * FROM vault_credentials WHERE grant_sig IS NULL AND is_valid = 1").all()) {
            if (!wanted.has(row.id)) continue;
            const sig = computeGrantSignature(this.masterKey, row.id, {
                allowedActions: parseJsonArray(row.allowed_actions),
                allowedOrigins: parseJsonArray(row.allowed_origins),
                rawInjection: row.raw_injection || "deny",
                bindHosts: parseJsonArray(row.bind_hosts),
            });
            this.db.prepare("UPDATE vault_credentials SET grant_sig = ? WHERE id = ? AND grant_sig IS NULL").run(sig, row.id);
            signed.push(row.id);
        }
        return signed;
    }

    /** Grants of a stored row that may be carried into a rewritten row: only values whose signature verifies. */
    _trustedGrantsOf(row) {
        if (!row || !this.unlocked || !verifyGrantSignature(this.masterKey, row)) {
            return { allowedActions: [], allowedOrigins: [], rawInjection: "deny", bindHosts: [] };
        }
        return {
            allowedActions: parseJsonArray(row.allowed_actions),
            allowedOrigins: parseJsonArray(row.allowed_origins),
            rawInjection: row.raw_injection || "deny",
            bindHosts: parseJsonArray(row.bind_hosts),
        };
    }

    _meta(key) {
        return this.db.prepare("SELECT value FROM vault_meta WHERE key = ?").get(key)?.value || "";
    }

    _setMeta(key, value) {
        const now = new Date().toISOString();
        this.db.prepare(`
            INSERT INTO vault_meta (key, value, updated_at) VALUES (?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
        `).run(key, String(value), now);
    }

    _rowToPublic(row) {
        if (!row) return null;
        const now = Date.now();
        const hasKey = Boolean(this.masterKey);
        const isGrantValid = hasKey ? verifyGrantSignature(this.masterKey, row) : null;
        const grantsHonored = hasKey ? isGrantValid : true;
        return {
            id: row.id,
            projectId: row.target_id,
            keyName: row.key_name,
            label: row.label,
            realm: row.realm,
            authType: row.auth_type,
            scope: row.transport_scope,
            accessRole: row.access_role,
            allowedActions: grantsHonored ? parseJsonArray(row.allowed_actions) : [],
            allowedOrigins: grantsHonored ? parseJsonArray(row.allowed_origins) : [],
            rawInjection: grantsHonored ? (row.raw_injection || "deny") : "deny",
            bindHosts: grantsHonored ? parseJsonArray(row.bind_hosts) : [],
            grantValid: isGrantValid,
            headerName: row.header_name || "",
            notes: row.notes || "",
            createdAt: row.created_at,
            updatedAt: row.updated_at,
            lastUsedAt: row.last_used_at || "",
            expiresAt: row.expires_at || "",
            source: row.source,
            hasSecret: true,
            ageDays: Math.max(0, Math.floor((now - Date.parse(row.updated_at)) / 86400000)),
        };
    }

    list() {
        return this.db.prepare(`
            SELECT * FROM vault_credentials WHERE is_valid = 1 ORDER BY created_at ASC
        `).all().map((row) => this._rowToPublic(row));
    }

    find(id) {
        const row = this.db.prepare("SELECT * FROM vault_credentials WHERE id = ? AND is_valid = 1").get(id);
        return this._rowToPublic(row);
    }

    create(input) {
        const id = slug(input.id);
        if (!ID_PATTERN.test(id) || id !== String(input.id || "").trim().toLowerCase()) {
            throw new Error("id must be lowercase kebab-case (letters, numbers, hyphens).");
        }
        if (this.find(id)) throw new Error(`Key '${id}' already exists in Grimoire Vault.`);
        return this._writeEntry(id, input, null);
    }

    update(id, input) {
        const row = this.db.prepare("SELECT * FROM vault_credentials WHERE id = ? AND is_valid = 1").get(id);
        if (!row) throw new Error(`Key '${id}' not found.`);
        return this._writeEntry(id, input, row);
    }

    _writeEntry(id, input, existing) {
        if (!this.unlocked) {
            throw new Error("Grimoire is locked: HETZER_GRIMOIRE_KEY (master key) is not set.");
        }
        const secret = typeof input.secret === "string" ? input.secret : "";
        if (!existing && !secret) throw new Error("secret is required for new key.");
        if (secret.length > MAX_SECRET_LENGTH) {
            throw new Error(`secret is too long (maximum ${MAX_SECRET_LENGTH} characters).`);
        }
        if (!existing) {
            const total = this.db.prepare("SELECT COUNT(*) AS count FROM vault_credentials WHERE is_valid = 1").get().count;
            if (Number(total) >= MAX_ENTRIES) throw new Error(`Grimoire Vault is full (maximum ${MAX_ENTRIES} entries).`);
        }

        const projectId = String(input.projectId || existing?.target_id || "").trim().toLowerCase();
        if (!ID_PATTERN.test(projectId)) {
            throw new Error("projectId must be lowercase kebab-case (e.g. sample-project, my-lab).");
        }
        const now = new Date().toISOString();
        const createdAt = existing?.created_at || input.createdAt || now;
        const value = secret || (existing
            ? decryptSecret(this.masterKey, existing.encrypted_value, credentialAad(id, existing.created_at))
            : "");
        if (value === null) throw new Error("Existing key could not be decrypted with active master key.");

        const scope = SCOPES.has(input.scope) ? input.scope : (existing?.transport_scope || "header");
        const accessRole = ACCESS_ROLES.has(input.accessRole)
            ? input.accessRole
            : (existing?.access_role || "operator");
        // Carry existing grants forward only when their signature verifies. Otherwise a rewrite of an
        // unrelated field would re-sign values that were modified outside Hetzer.
        const trusted = this._trustedGrantsOf(existing);
        const allowedActions = safeJsonArray(
            input.allowedActions === undefined ? trusted.allowedActions : input.allowedActions,
            (item) => ALLOWED_ACTION_PATTERN.test(item),
        );
        const allowedOrigins = safeJsonArray(
            input.allowedOrigins === undefined ? trusted.allowedOrigins : input.allowedOrigins,
            (item) => {
                try {
                    const u = new URL(item);
                    return u.protocol === "https:" || u.protocol === "http:";
                } catch {
                    return false;
                }
            },
        );
        const rawInjection = ["allow", "deny"].includes(input.rawInjection)
            ? input.rawInjection
            : trusted.rawInjection;
        const bindHosts = safeJsonArray(
            input.bindHosts === undefined ? trusted.bindHosts : input.bindHosts,
            (item) => typeof item === "string" && Boolean(item.trim()),
        );
        const encrypted = encryptSecret(this.masterKey, value, credentialAad(id, createdAt));
        const keyName = String(input.keyName || existing?.key_name || id).trim().slice(0, 160);
        const authType = ["api-key", "bearer", "basic", "password", "cookie"].includes(input.authType)
            ? input.authType
            : (existing?.auth_type || "api-key");
        const realm = String(input.realm || existing?.realm || "frontier").trim().slice(0, 60);

        const grantSig = computeGrantSignature(this.masterKey, id, {
            allowedActions,
            allowedOrigins,
            rawInjection,
            bindHosts,
        });

        this.db.prepare(`
            INSERT INTO vault_credentials (
                id, target_id, key_name, label, realm, auth_type, transport_scope, access_role,
                header_name, username, notes, allowed_actions, allowed_origins, raw_injection, bind_hosts,
                encrypted_value, crypto_version, source, expires_at, created_at, updated_at, last_used_at, grant_sig, is_valid
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'hetzer-vault-v1', ?, ?, ?, ?, ?, ?, 1)
            ON CONFLICT(id) DO UPDATE SET
                target_id = excluded.target_id,
                key_name = excluded.key_name,
                label = excluded.label,
                realm = excluded.realm,
                auth_type = excluded.auth_type,
                transport_scope = excluded.transport_scope,
                access_role = excluded.access_role,
                header_name = excluded.header_name,
                username = excluded.username,
                notes = excluded.notes,
                allowed_actions = excluded.allowed_actions,
                allowed_origins = excluded.allowed_origins,
                raw_injection = excluded.raw_injection,
                bind_hosts = excluded.bind_hosts,
                encrypted_value = excluded.encrypted_value,
                crypto_version = excluded.crypto_version,
                source = excluded.source,
                expires_at = excluded.expires_at,
                updated_at = excluded.updated_at,
                last_used_at = excluded.last_used_at,
                grant_sig = excluded.grant_sig,
                is_valid = 1
        `).run(
            id,
            projectId,
            keyName,
            String(input.label || existing?.label || id).trim().slice(0, 120) || id,
            realm,
            authType,
            scope,
            accessRole,
            scope === "header" ? String(input.headerName || existing?.header_name || "Authorization").trim().slice(0, 60) : "",
            authType === "basic" ? String(input.username || existing?.username || "").trim().slice(0, 120) : "",
            String(input.notes ?? existing?.notes ?? "").trim().slice(0, 500),
            JSON.stringify(allowedActions),
            JSON.stringify(allowedOrigins),
            rawInjection,
            JSON.stringify(bindHosts),
            encrypted,
            String(input.source || existing?.source || "explicit").slice(0, 80),
            input.expiresAt || existing?.expires_at || null,
            createdAt,
            now,
            input.lastUsedAt || existing?.last_used_at || null,
            grantSig,
        );
        return this.find(id);
    }

    #decryptRaw(id, aad) {
        const row = this.db.prepare("SELECT * FROM vault_credentials WHERE id = ? AND is_valid = 1").get(id);
        if (!row) return null;
        const boundAad = aad || credentialAad(id, row.created_at);
        return decryptSecret(this.masterKey, row.encrypted_value, boundAad);
    }

    reveal(id, aad) {
        try {
            assertInteractiveHumanSession({ operation: `'Grimoire.reveal:${String(id)}'` });
        } catch (error) {
            try {
                this.recordAudit({
                    actor: "vault-guard",
                    action: "vault.reveal-blocked",
                    credential_id: String(id),
                    reason: error.message,
                    outcome: "blocked",
                    metadata: { isAgentic: true },
                });
            } catch { /* best effort */ }
            throw error;
        }
        return this.#decryptRaw(id, aad);
    }

    resolve(id, { targetId = "", action = "" } = {}) {
        const entry = this.find(id);
        if (!entry) return null;
        if (!entry.grantValid) return null;
        // Every non-human resolution must be bound to the target that owns the
        // credential. An omitted target must not turn the action allowlist into
        // a global plaintext lookup for same-user callers.
        if (!targetId || entry.projectId !== targetId) return null;
        if (!action || !entry.allowedActions.includes(action)) return null;
        if (hostBindingError(entry)) return null;
        if (entry.expiresAt && Date.parse(entry.expiresAt) <= Date.now()) return null;
        const value = this.#decryptRaw(id);
        if (value !== null) this.touch(id);
        return value;
    }

    matchesSecret(id, expected, aad) {
        const value = this.#decryptRaw(id, aad);
        return value !== null && value === String(expected);
    }

    resolveRef(reference, context = {}) {
        return this.resolve(parseSecretRef(reference), context);
    }

    remove(id) {
        if (!this.find(id)) throw new Error(`Key '${id}' not found.`);
        this.db.prepare("UPDATE vault_credentials SET is_valid = 0, updated_at = ? WHERE id = ?")
            .run(new Date().toISOString(), id);
    }

    touch(id) {
        this.db.prepare("UPDATE vault_credentials SET last_used_at = ? WHERE id = ? AND is_valid = 1")
            .run(new Date().toISOString(), id);
    }

    portalHeaders(reference, context = {}) {
        const id = String(reference || "").startsWith("secretRef:")
            ? parseSecretRef(reference)
            : String(reference || "");
        const row = this.db.prepare("SELECT * FROM vault_credentials WHERE id = ? AND is_valid = 1").get(id);
        const secret = this.resolve(id, {
            targetId: row?.target_id,
            action: context.action || "mcp.tools/call",
            ...context,
        });
        if (!row || secret === null) return null;
        if (row.auth_type === "bearer") {
            return { [row.header_name || "Authorization"]: `Bearer ${secret}` };
        }
        if (row.auth_type === "basic") {
            return { Authorization: `Basic ${Buffer.from(`${row.username || ""}:${secret}`).toString("base64")}` };
        }
        if (row.auth_type === "cookie") return { Cookie: secret };
        return { [row.header_name || "X-Api-Key"]: secret };
    }

    upsertTarget(target) {
        const id = slug(target?.id || target?.name);
        if (!id) throw new Error("target id is required.");
        return id;
    }

    storeCredential(targetId, keyName, rawSecret, options = {}) {
        const target = slug(targetId);
        const key = String(keyName || "").trim();
        const existing = this.db.prepare(`
            SELECT id FROM vault_credentials WHERE target_id = ? AND key_name = ? AND is_valid = 1
        `).get(target, key);
        const id = existing?.id || slug(`${target}-${key}`);
        const input = {
            id,
            projectId: target,
            keyName: key,
            label: options.label || key,
            authType: options.credentialType === "jwt" ? "bearer" : (options.authType || "api-key"),
            scope: options.transportScope || "env",
            accessRole: options.accessRole || options.scope || "operator",
            allowedActions: options.allowedActions || [],
            expiresAt: options.expiresAt,
            source: options.source || "explicit",
            secret: String(rawSecret),
        };
        if (existing) this.update(id, input);
        else this.create(input);
        return id;
    }

    getCredential(targetId, keyName, context = {}) {
        const row = this.db.prepare(`
            SELECT * FROM vault_credentials
            WHERE target_id = ? AND key_name = ? AND is_valid = 1
        `).get(slug(targetId), String(keyName || "").trim());
        if (!row) return null;
        const value = this.resolve(row.id, { targetId: slug(targetId), ...context });
        if (value === null) return null;
        return {
            id: row.id,
            targetId: row.target_id,
            keyName: row.key_name,
            credentialType: row.auth_type,
            value,
            scope: row.access_role,
            transportScope: row.transport_scope,
            allowedActions: parseJsonArray(row.allowed_actions),
            expiresAt: row.expires_at,
        };
    }

    listTargets() {
        const rows = this.db.prepare("SELECT DISTINCT target_id FROM vault_credentials WHERE is_valid = 1 ORDER BY target_id ASC").all();
        const credentials = this.db.prepare(`
            SELECT key_name, auth_type, access_role, transport_scope, expires_at, updated_at, is_valid
            FROM vault_credentials WHERE target_id = ? AND is_valid = 1
        `);
        return rows.map(({ target_id }) => ({
            id: target_id,
            name: target_id,
            target_type: "service",
            credentials: credentials.all(target_id),
        }));
    }

    recordAudit(event) {
        this._mirrorAuditToLedger(event);
        this._insertAuditRow(event);
    }

    _insertAuditRow(event) {
        const metadata = event.metadata && typeof event.metadata === "object" ? event.metadata : {};
        this.db.prepare(`
            INSERT INTO vault_audit_events (
                actor, action, target_id, credential_id, reason, outcome, metadata, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        `).run(
            String(event.actor || "unknown").slice(0, 120),
            String(event.action || "unknown").slice(0, 120),
            event.targetId || event.target_id || null,
            event.credentialId || event.credential_id || null,
            String(event.reason || "").slice(0, 500) || null,
            String(event.outcome || "unknown").slice(0, 40),
            JSON.stringify(metadata).slice(0, 4000),
            new Date().toISOString(),
        );
    }

    /**
     * Vault events also go to the hash-chained file ledger (the single audit stream). The SQLite
     * table is kept as a mirror for existing readers. A ledger failure never blocks a vault
     * operation; the last failure is kept on `auditLedgerError` for callers that need to know.
     */
    _mirrorAuditToLedger(event) {
        if (!this.auditLogFile) return;
        try {
            const action = String(event.action || "unknown");
            recordAuditEvent({
                eventType: vaultAuditEventType(action),
                target: String(event.credentialId || event.credential_id || event.targetId || event.target_id || ""),
                result: String(event.outcome || "unknown"),
                actor: { user: String(event.actor || "unknown").slice(0, 120) },
                details: {
                    reason: String(event.reason || "").slice(0, 500) || undefined,
                    metadata: event.metadata && typeof event.metadata === "object" ? event.metadata : undefined,
                },
                logFile: this.auditLogFile,
                macKey: this.masterKey || false,
            });
            this.auditLedgerError = null;
        } catch (error) {
            this.auditLedgerError = error;
        }
    }

    listAudit(options = {}) {
        const limit = options.limit || 100;
        return this.db.prepare(`
            SELECT id, actor, action, target_id, credential_id, reason, outcome, metadata, created_at
            FROM vault_audit_events
            ORDER BY id DESC
            LIMIT ?
        `).all(limit);
    }

    approveBrokerPolicy({ credentialId, policyHash, targetOrigin, policyPath = null, approvedBy = "operator" }) {
        const entry = this.find(credentialId);
        if (!entry) throw new Error(`Credential '${credentialId}' not found.`);
        const id = crypto.randomUUID();
        const now = new Date().toISOString();
        const normalizedHash = String(policyHash || "").trim().toLowerCase();
        if (!this.unlocked) throw new Error("Grimoire is locked: HETZER_GRIMOIRE_KEY (master key) is not set.");
        const sig = computeApprovalSignature(this.masterKey, { credentialId, policyHash: normalizedHash, targetOrigin });
        this.db.prepare(`
            INSERT INTO vault_approved_policies (id, credential_id, policy_hash, target_origin, policy_path, approved_at, approved_by, sig)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(credential_id, policy_hash) DO UPDATE SET
                target_origin = excluded.target_origin,
                policy_path = excluded.policy_path,
                approved_at = excluded.approved_at,
                approved_by = excluded.approved_by,
                sig = excluded.sig
        `).run(id, credentialId, normalizedHash, targetOrigin, policyPath, now, approvedBy, sig);

        // Ensure credential grants the target origin and broker.proxy action
        const origins = new Set(entry.allowedOrigins);
        origins.add(targetOrigin);
        const actions = new Set(entry.allowedActions);
        actions.add("broker.proxy");
        this.update(credentialId, {
            allowedOrigins: [...origins],
            allowedActions: [...actions],
        });

        this.recordAudit({
            actor: approvedBy,
            action: "broker.policy.approve",
            credential_id: credentialId,
            reason: `Approved broker policy with target origin ${targetOrigin}`,
            outcome: "allowed",
            metadata: { policyHash: normalizedHash, targetOrigin, policyPath },
        });
        return { id, credentialId, policyHash: normalizedHash, targetOrigin, approvedAt: now };
    }

    isBrokerPolicyApproved(credentialId, policyHash) {
        return this.getApprovedBrokerPolicy(credentialId, policyHash) !== null;
    }

    /** Returns the approval record only when its signature verifies; forged or unsigned rows are ignored. */
    getApprovedBrokerPolicy(credentialId, policyHash) {
        const normalizedHash = String(policyHash || "").trim().toLowerCase();
        const row = this.db.prepare(`
            SELECT * FROM vault_approved_policies
            WHERE credential_id = ? AND policy_hash = ?
        `).get(credentialId, normalizedHash);
        if (!row || !this.unlocked || !verifyApprovalSignature(this.masterKey, row)) return null;
        return row;
    }

    listApprovedPolicies(credentialId) {
        const rows = credentialId
            ? this.db.prepare("SELECT * FROM vault_approved_policies WHERE credential_id = ? ORDER BY approved_at DESC").all(credentialId)
            : this.db.prepare("SELECT * FROM vault_approved_policies ORDER BY approved_at DESC").all();
        return rows.map((row) => ({ ...row, signatureValid: this.unlocked ? verifyApprovalSignature(this.masterKey, row) : null }));
    }

    recordAuditFinding(targetId, finding) {
        return crypto.randomUUID();
    }

    status() {
        const total = this.db.prepare("SELECT COUNT(*) AS count FROM vault_credentials WHERE is_valid = 1").get().count;
        return {
            unlocked: this.unlocked,
            totalKeys: Number(total),
            file: path.basename(this.dbPath),
            storage: "sqlite",
            formatVersion: this.formatVersion,
            legacyImportPending: this.legacyImport.pending,
            migrationAuditPending: Boolean(this._meta(MIGRATION_V2_PENDING_AUDIT)),
        };
    }

    close() {
        if (!this._closed) {
            this._closed = true;
            try {
                this.db?.close();
            } catch {
                // Fail soft if already closed
            }
        }
    }
}
