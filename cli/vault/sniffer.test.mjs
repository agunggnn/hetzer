import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { scanText, redactAndVault, restoreSecrets, shannonEntropy } from "./sniffer.mjs";
import { Grimoire } from "./hetzer-vault.mjs";

test("sniffer scanText returns a timed clean result", () => {
    const text = "Please analyze the following Postgres database structure and generate an SQL query.";
    const result = scanText(text);
    assert.equal(result.hasSecrets, false);
    assert.equal(result.matches.length, 0);
    assert.equal(Number.isFinite(result.latencyMs), true);
});

test("sniffer scanText accurately detects candidate tokens", () => {
    const fakeNpm = ["npm_", "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8"].join("");
    const input = `Deploy package with token ${fakeNpm} to npmjs.`;
    const result = scanText(input);

    assert.equal(result.hasSecrets, true);
    assert.equal(result.matches.length, 1);
    assert.equal(result.matches[0].type, "npm_token");
    assert.equal(result.matches[0].value, fakeNpm);
    assert.equal(Number.isFinite(result.latencyMs), true);
});

test("sniffer detects PKCS8 private keys, credentialed database URLs, and high-entropy candidates", () => {
    const privateKey = [
        "-----BEGIN PRIVATE KEY-----",
        "c3ludGhldGljLXRlc3QtZGF0YS1vbmx5",
        "-----END PRIVATE KEY-----",
    ].join("\n");
    assert.equal(scanText(privateKey).matches.some((item) => item.type === "private_key"), true);
    assert.equal(
        scanText("postgresql://audit-user:synthetic-password@localhost/audit").matches.some((item) => item.type === "database_url"),
        true
    );
    assert.equal(
        scanText("rediss://admin:tls-redis-pass@cluster.redis.cache:6380/0").matches.some((item) => item.type === "database_url"),
        true
    );
    assert.equal(
        scanText("amqps://broker-user:rabbit-pass@queue.corp.internal:5671/vhost").matches.some((item) => item.type === "database_url"),
        true
    );
    assert.equal(
        scanText("POSTGRESQL://cap-user:cap-pass@localhost/db").matches.some((item) => item.type === "database_url"),
        true
    );
    const candidate = "A7fK2mQ9xR4vN8pL3sT6yW1cD5hJ0uBz";
    assert.ok(shannonEntropy(candidate) >= 4.3);
    assert.equal(scanText(candidate).matches.some((item) => item.type === "high_entropy"), true);
});

test("sniffer skips NAME=<hex> identifiers and checksums but still flags hex values under secret names", () => {
    const hex32 = "6194906c9bee104c507e3a9b290eece9";
    const hex40 = `${hex32}0a1b2c3d`;
    const high = (text) => scanText(text).matches.filter((item) => item.type === "high_entropy");
    assert.deepEqual(high(`HETZER_INSTANCE_ID=${hex32}\n`), []);
    assert.deepEqual(high(`COMMIT_SHA=${hex40}\nBUILD_ID=${hex32}\n`), []);
    assert.equal(high(`MAILGUN_API_KEY=${hex32}\n`).length, 1, "MAILGUN_API_KEY=<hex> must stay a finding");
    // Secret-named assignments are never skipped: they are scored on the whole token, as before this rule.
    for (const name of ["WEBHOOK_SECRET", "SESSION_TOKEN", "DB_PASSWORD", "HMAC_SIGNATURE"]) {
        const token = `${name}=${hex32}`;
        assert.equal(high(`${token}\n`).length, shannonEntropy(token) >= 4.3 ? 1 : 0, `${name}=<hex> is scored, not skipped`);
    }
    const mixed = ["Zx9", "Qm4", "Tr7", "Lp2", "Wv8", "Kd5", "Hn3", "Gb6", "Yc1"].join("");
    assert.equal(high(`HETZER_INSTANCE_ID=${mixed}\n`).length, 1, "a non-hex value is scored as before");
});

test("sniffer accepts secretRef assignments and readable paths but not secrets placed next to them", () => {
    const high = (text) => scanText(text).matches.filter((item) => item.type === "high_entropy").map((item) => item.value);
    const random = ["A7fK2mQ9", "xR4vN8pL", "3sT6yW1c", "D5hJ0uBz"].join("");
    const lower = ["k7f2mq9x", "r4vn8pl3", "st6yw1cd", "5hj0ubze"].join("");

    const refLine = "CLOUDFLARE_API_TOKEN=secretRef";
    assert.ok(shannonEntropy(refLine) >= 4.3, "the line must be one the entropy rule used to flag");
    assert.deepEqual(high(`${refLine}:cloudflare-api-token\n`), []);
    assert.equal(high(`${refLine}\n`).length, 1, "without an id after it, this is not a reference");
    assert.deepEqual(high(`API_KEY=secretRef:${random}\n`), [random], "a raw value in place of the id stays a finding");

    for (const file of [
        "docs/reports/20260115-093042-weekly-backup-summary",
        "docs/implementation/RELEASE_CHECKLIST_AND_BACKUP_PLAN",
    ]) {
        assert.ok(shannonEntropy(file) >= 4.3, `${file} must be one the entropy rule used to flag`);
        assert.deepEqual(high(`See ${file}.md\n`), []);
    }
    for (const secret of [random, lower]) {
        assert.equal(high(`https://hooks.example.com/api/deployment/notifications/production/${secret}\n`).length, 1);
    }
    const pathLine = "CONF_DIR=/etc/fleet-worker/BACKUP_JQX";
    assert.ok(shannonEntropy(pathLine) >= 4.3, "the line must be one the entropy rule used to flag");
    assert.deepEqual(high(`${pathLine}\n`), []);
    assert.deepEqual(high(`Environment=${pathLine}\n`), []);
    assert.equal(high(`Environment=API_KEY=/${random}\n`).length, 1);
    for (const secret of [random, lower]) {
        assert.equal(high(`API_KEY=/${secret}\n`).length, 1, "a slash in front does not hide a secret");
        assert.equal(high(`HOOK_PATH=/api/deployment/${secret}\n`).length, 1);
    }
    // Letters of one case have no short "words" to give them away, alone or in dashed groups.
    const letters = ["kqzvbxwj", "hgfdpmtr", "cyulnesx", "oaigqkzb"];
    for (const secret of [letters.join(""), letters.join("").toUpperCase(), letters.join("-")]) {
        assert.equal(high(`https://hooks.example.com/api/deployment/notifications/${secret}\n`).length, 1);
    }
    const base64 = ["wJalrXUt", "nFEMI/K7", "MDENG/bP", "xRfiCYzQ", "9mT4vKe2"].join("");
    assert.deepEqual(high(`value ${base64}\n`), [base64], "slashes in base64 do not make it a path");
});

test("sniffer ignores agent tool and call IDs including toolu_ prefixes", () => {
    const claudeToolId = "toolu_01A5b8GzK2mQ9xR4vN8pL3sT";
    assert.ok(shannonEntropy(claudeToolId) >= 4.3);
    const scan = scanText(`Tool call response: ${claudeToolId}`);
    assert.equal(scan.hasSecrets, false);
    assert.equal(scan.matches.length, 0);
});

test("sniffer redactAndVault replaces raw credentials with secretRef and auto-vaults", () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "hetzer-sniffer-test-"));
    const dataDir = path.join(tempDir, "data");
    fs.mkdirSync(dataDir, { recursive: true });
    const envFile = path.join(tempDir, ".env");
    const masterKey = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
    fs.writeFileSync(envFile, `HETZER_GRIMOIRE_KEY=${masterKey}\n`);

    try {
        const fakeNpm = ["npm_", "x1y2z3a4b5c6d7e8f9g0h1i2j3k4l5m6n7o8"].join("");
        const prompt = `Send publish request with token ${fakeNpm} now.`;

        const res = redactAndVault(prompt, { root: tempDir, envFile, masterKey, autoVault: true });

        assert.equal(res.redactedCount, 1);
        assert.equal(res.vaultedCount, 1);
        assert.deepEqual(res.vaultErrors, []);
        assert.ok(res.text.includes("secretRef:npm-token"));
        assert.ok(!res.text.includes(fakeNpm));
        assert.equal(Number.isFinite(res.latencyMs), true);

        // Exercise scan/redact on an already initialized database.
        const warmRes = redactAndVault("Clean text without secrets.");
        assert.equal(Number.isFinite(warmRes.latencyMs), true);

        // Verify Vault storage
        const vault = new Grimoire({ dbPath: path.join(dataDir, "hetzer-vault.db"), masterKey });
        const entry = vault.find("npm-token");
        assert.ok(entry, "Credential npm-token must be stored in Vault");
        const revealed = vault.resolve("npm-token", {
            targetId: entry.projectId,
            action: "process.start",
        });
        assert.equal(revealed, fakeNpm);
        vault.close();

        // Verify out-of-band restore
        const restored = restoreSecrets(res.text, { root: tempDir, envFile, masterKey });
        assert.equal(restored, prompt);
    } finally {
        fs.rmSync(tempDir, { recursive: true, force: true });
    }
});

test("auto-vaulting a new candidate does not overwrite an existing provider credential", () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "hetzer-sniffer-collision-"));
    const dataDir = path.join(tempDir, "data");
    fs.mkdirSync(dataDir, { recursive: true });
    const envFile = path.join(tempDir, ".env");
    const masterKey = "22334455667788990011aabbccddeeff22334455667788990011aabbccddeeff";
    fs.writeFileSync(envFile, `HETZER_GRIMOIRE_KEY=${masterKey}\n`);

    const first = ["npm_", "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8"].join("");
    const second = ["npm_", "z9y8x7w6v5u4t3s2r1q0p9o8n7m6l5k4j3i2"].join("");
    try {
        const initial = redactAndVault(first, { root: tempDir, envFile, masterKey });
        const next = redactAndVault(second, { root: tempDir, envFile, masterKey });
        assert.equal(initial.detected[0].id, "npm-token");
        assert.notEqual(next.detected[0].id, "npm-token");
        assert.equal(next.vaultedCount, 1);

        const vault = new Grimoire({ dbPath: path.join(dataDir, "hetzer-vault.db"), masterKey });
        assert.equal(vault.resolve("npm-token", { targetId: "sniffed-secrets", action: "process.start" }), first);
        assert.equal(vault.resolve(next.detected[0].id, { targetId: "sniffed-secrets", action: "process.start" }), second);
        vault.close();
    } finally {
        fs.rmSync(tempDir, { recursive: true, force: true });
    }
});
