import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import {
    applyDoctorFixes,
    checkDockerCli,
    checkDockerDaemon,
    checkFilePermissions,
    checkNodeRuntime,
    checkAgentContextHealth,
    checkAgentSandboxSafety,
    getOperatingSystemInfo,
    runDoctor,
} from "./doctor.mjs";

// Runs fn with process.platform faked, so Windows paths are covered on every CI runner.
function withPlatform(platform, fn) {
    const original = Object.getOwnPropertyDescriptor(process, "platform");
    Object.defineProperty(process, "platform", { ...original, value: platform });
    try {
        return fn();
    } finally {
        Object.defineProperty(process, "platform", original);
    }
}

function collect() {
    const sink = { text: "", write: (chunk) => { sink.text += chunk; } };
    return sink;
}

test("getOperatingSystemInfo detects current platform and architecture", () => {
    const info = getOperatingSystemInfo();
    assert.equal(typeof info.platform, "string");
    assert.equal(typeof info.arch, "string");
    assert.equal(typeof info.name, "string");
    assert.equal(typeof info.isUbuntu, "boolean");
});

test("checkNodeRuntime validates current Node.js runtime", () => {
    const check = checkNodeRuntime();
    assert.equal(check.ok, true);
    assert.ok(check.major >= 22);
    assert.match(check.version, /^v\d+/);

    const tooOld = checkNodeRuntime("v22.12.0");
    assert.equal(tooOld.ok, false);
    assert.match(tooOld.message, /Requires Node\.js \^22\.13\.0/);
});

test("checkDockerCli handles success and missing command", () => {
    const successExec = () => ({ status: 0, stdout: "Docker version 27.1.1\n" });
    const success = checkDockerCli(successExec);
    assert.equal(success.ok, true);
    assert.equal(success.version, "Docker version 27.1.1");

    const failExec = () => ({ status: 127, stderr: "docker: command not found\n" });
    const failed = checkDockerCli(failExec);
    assert.equal(failed.ok, false);
    assert.match(failed.error, /command not found/);
});

test("checkDockerDaemon handles permission denied on Linux Ubuntu", () => {
    const permDeniedExec = () => ({
        status: 1,
        stderr: "permission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock",
    });
    const linuxOs = { platform: "linux", arch: "x64", name: "Ubuntu 24.04 LTS", isUbuntu: true };
    const check = checkDockerDaemon(permDeniedExec, linuxOs);
    assert.equal(check.ok, false);
    assert.equal(check.isPermissionDenied, true);
    assert.match(check.guide, /sudo usermod -aG docker/);
});

test("checkDockerDaemon handles stopped docker daemon", () => {
    const stoppedExec = () => ({
        status: 1,
        stderr: "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?",
    });
    const linuxOs = { platform: "linux", arch: "x64", name: "Ubuntu 24.04 LTS", isUbuntu: true };
    const check = checkDockerDaemon(stoppedExec, linuxOs);
    assert.equal(check.ok, false);
    assert.equal(check.isNotRunning, true);
    assert.match(check.guide, /systemctl start docker/);
});

test("checkDockerDaemon reads a missing socket as a stopped daemon, not a permission problem", () => {
    const missingSocketExec = () => ({
        status: 1,
        stderr: "failed to connect to the docker API at unix:///var/run/docker.sock; check if the path is correct and if the daemon is running: dial unix /var/run/docker.sock: connect: no such file or directory",
    });
    const linuxOs = { platform: "linux", arch: "x64", name: "Ubuntu 24.04 LTS", isUbuntu: true };
    const check = checkDockerDaemon(missingSocketExec, linuxOs);
    assert.equal(check.isPermissionDenied, false);
    assert.equal(check.isNotRunning, true);
    assert.match(check.guide, /systemctl start docker/);
    assert.doesNotMatch(check.guide, /usermod/);
});

test("runDoctor reports one sandbox-engine issue, not one per Docker part, and never checks Compose", () => {
    const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "hetzer-doctor-noengine-"));
    let output = "";
    try {
        // A Compose file left over from a release before 0.6.0 must not bring the Compose check back.
        fs.writeFileSync(path.join(tempRoot, "docker-compose.yml"), "services: {}\n");
        const exec = (cmd, args) => {
            assert.equal(args.includes("compose"), false, "doctor does not run docker compose");
            if (cmd === "docker" && args.includes("--version")) return { status: 0, stdout: "Docker version 29.0.0\n" };
            return { status: 1, stdout: "", stderr: "dial unix /var/run/docker.sock: connect: no such file or directory" };
        };
        const result = runDoctor({ root: tempRoot, defaultHome: "", exec, out: { write: (chunk) => { output += chunk; } } });
        const dockerIssues = result.issues.filter((issue) => /Docker|sandbox/i.test(issue.title));
        assert.equal(dockerIssues.length, 1);
        assert.match(dockerIssues[0].title, /No sandbox engine/);
        assert.match(dockerIssues[0].detail, /work without one/);
        if (process.platform !== "win32") assert.match(dockerIssues[0].solution, /sandbox-runtime/);
        assert.doesNotMatch(output, /Compose/);
        assert.equal(result.issues.some((issue) => /Compose/.test(issue.title)), false);
        assert.match(output, /Docker Engine {5}: Not running \[FAIL\]/);
    } finally {
        fs.rmSync(tempRoot, { recursive: true, force: true });
    }
});

test("checkFilePermissions checks file mode", () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "hetzer-doctor-test-"));
    const perm = checkFilePermissions(tempDir);
    assert.equal(typeof perm.ok, "boolean");
    fs.rmSync(tempDir, { recursive: true, force: true });
});

test("runDoctor formats report and returns health status", () => {
    let output = "";
    const mockOut = {
        write: (chunk) => {
            output += chunk;
        },
    };
    const mockExec = (cmd, args) => {
        if (args.includes("--version")) return { status: 0, stdout: "Docker version 27.1.1\n" };
        if (args.includes("info")) return { status: 0, stdout: '"27.1.1"\n' };
        if (args.includes("compose")) return { status: 0, stdout: "Docker Compose version v2.29.1\n" };
        return { status: 0 };
    };

    const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "hetzer-doctor-run-"));
    const result = runDoctor({
        root: tempRoot,
        defaultHome: tempRoot,
        exec: mockExec,
        out: mockOut,
    });
    assert.equal(result.ok, true);
    assert.equal(result.issues.length, 0);
    assert.match(output, /HETZER CORE - COMPATIBILITY & SYSTEM DOCTOR/);
    assert.match(output, /Global User Home/);

    fs.rmSync(tempRoot, { recursive: true, force: true });
});

test("runDoctor treats Docker as optional when the srt sandbox engine is installed (Linux)", () => {
    const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "hetzer-doctor-srt-"));
    try {
        const exec = (cmd) => (cmd === "srt" ? { status: 0, stdout: "0.0.78\n" } : { status: 1, stdout: "", stderr: "not found" });
        const out = collect();
        const result = withPlatform("linux", () => runDoctor({ root: tempRoot, defaultHome: "", exec, out }));
        assert.match(out.text, /Docker CLI {8}: Not detected \[INFO\]/);
        assert.match(out.text, /Sandbox \(srt\) {5}: 0\.0\.78 \[OK\]/);
        assert.equal(result.issues.some((issue) => /Docker|sandbox engine/i.test(issue.title)), false);
    } finally {
        fs.rmSync(tempRoot, { recursive: true, force: true });
    }
});

test("runDoctor does not count an srt that cannot start a sandbox, and names the fix (Linux)", () => {
    const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "hetzer-doctor-srt-refused-"));
    try {
        // `srt --version` works; the trivial sandboxed run is refused the way the Ubuntu 26.04 runner refused it.
        const refused = "apply-seccomp: write /proc/self/setgroups (nested userns is capability-restricted; caller must provide CAP_SYS_ADMIN): Permission denied\n";
        const calls = [];
        const exec = (cmd, args = []) => {
            calls.push([cmd, ...args]);
            if (cmd !== "srt") return { status: 1, stdout: "", stderr: "not found" };
            return args[0] === "--version" ? { status: 0, stdout: "0.0.78\n" } : { status: 1, stdout: "", stderr: refused };
        };
        const out = collect();
        const result = withPlatform("linux", () => runDoctor({ root: tempRoot, defaultHome: "", exec, out }));
        assert.ok(calls.some(([cmd, ...args]) => cmd === "srt" && args.includes("--settings") && args.at(-1) === "true"), "doctor runs a trivial command through srt");
        assert.match(out.text, /Sandbox \(srt\) {5}: 0\.0\.78, but it cannot start a sandbox on this host \[WARN\]/);
        const srtIssue = result.issues.find((issue) => /srt Is Installed but Cannot Start/.test(issue.title));
        assert.ok(srtIssue, "the refused srt is its own issue");
        assert.match(srtIssue.detail, /nested user namespace/);
        assert.match(srtIssue.solution, /kernel\.apparmor_restrict_unprivileged_userns=0/);
        assert.match(srtIssue.solution, /--sandbox-engine docker/);
        const engineIssue = result.issues.find((issue) => /No sandbox engine/.test(issue.title));
        assert.ok(engineIssue, "with no other engine, the sandbox-engine issue stays");
        assert.doesNotMatch(engineIssue.solution, /npm install -g/, "srt is installed, so the fix is not to install it");
    } finally {
        fs.rmSync(tempRoot, { recursive: true, force: true });
    }
});

test("runDoctor on Windows does not count srt, so a missing Docker stays the sandbox-engine issue", () => {
    const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "hetzer-doctor-srt-win-"));
    try {
        const exec = (cmd) => (cmd === "srt" ? { status: 0, stdout: "0.0.78\n" } : { status: 1, stdout: "", stderr: "not found" });
        const out = collect();
        const result = withPlatform("win32", () => runDoctor({ root: tempRoot, defaultHome: "", exec, out }));
        assert.match(out.text, /Docker CLI {8}: Not detected \[FAIL\]/);
        assert.match(out.text, /Sandbox \(srt\) {5}: Not supported on this platform/);
        const sandboxIssue = result.issues.find((issue) => /No sandbox engine/.test(issue.title));
        assert.ok(sandboxIssue, "Windows without Docker reports the missing sandbox engine");
        assert.match(sandboxIssue.solution, /Docker Desktop/);
        assert.doesNotMatch(sandboxIssue.solution, /sandbox-runtime/);
    } finally {
        fs.rmSync(tempRoot, { recursive: true, force: true });
    }
});

test("runDoctor on Windows with no engine and a leftover Compose file reports no sandbox and no Compose failure", () => {
    // The reported case: Windows 10, no Docker, srt unsupported, an agent config and a pre-0.6.0 Compose file.
    const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "hetzer-doctor-win-noengine-"));
    try {
        fs.writeFileSync(path.join(tempRoot, "CLAUDE.md"), "# Project\n");
        fs.writeFileSync(path.join(tempRoot, "docker-compose.yml"), "services: {}\n");
        const calls = [];
        const exec = (cmd, args) => {
            calls.push([cmd, ...args]);
            return { status: 1, stdout: "", stderr: `'${cmd}' is not recognized as an internal or external command` };
        };
        const out = collect();
        const result = withPlatform("win32", () => runDoctor({ root: tempRoot, defaultHome: "", exec, out }));

        assert.doesNotMatch(out.text, /Ephemeral sandbox available/);
        assert.match(out.text, /Agent Containment : .*\[WARN\]/);
        assert.doesNotMatch(out.text, /Agent Containment : .*\[OK\]/);
        assert.doesNotMatch(out.text, /Compose/);
        assert.equal(calls.some((call) => call.includes("compose")), false);
        assert.equal(result.issues.some((issue) => /Compose/.test(issue.title)), false);

        const engineIssues = result.issues.filter((issue) => /No sandbox engine/.test(issue.title));
        assert.equal(engineIssues.length, 1);
        // A Compose file is not containment, so the bare-metal warning is not suppressed by it.
        assert.ok(result.issues.some((issue) => issue.title === "Agent Operating Bare-Metal Without Container Sandbox"));
        assert.equal(result.ok, false);
    } finally {
        fs.rmSync(tempRoot, { recursive: true, force: true });
    }
});

test("runDoctor on Windows says a sandbox is available only when Docker is running", () => {
    const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "hetzer-doctor-win-docker-"));
    try {
        fs.writeFileSync(path.join(tempRoot, "CLAUDE.md"), "# Project\n");
        fs.mkdirSync(path.join(tempRoot, ".hetzer"), { recursive: true });
        fs.writeFileSync(path.join(tempRoot, ".hetzer", "exec-policy.json"), "{}\n");
        const exec = (cmd, args) => {
            if (cmd === "docker" && args.includes("--version")) return { status: 0, stdout: "Docker version 27.1.1\n" };
            if (cmd === "docker" && args.includes("info")) return { status: 0, stdout: '"27.1.1"\n' };
            return { status: 1, stdout: "", stderr: "not found" };
        };
        const out = collect();
        const result = withPlatform("win32", () => runDoctor({ root: tempRoot, defaultHome: "", exec, out }));
        assert.match(out.text, /Agent Containment : Ephemeral sandbox available \(Docker\), 0 raw tokens found \[OK\]/);
        assert.equal(result.issues.some((issue) => /No sandbox engine|Bare-Metal/.test(issue.title)), false);
    } finally {
        fs.rmSync(tempRoot, { recursive: true, force: true });
    }
});

test("runDoctor counts a running Podman as a sandbox engine when Docker is missing", () => {
    const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "hetzer-doctor-podman-"));
    try {
        fs.writeFileSync(path.join(tempRoot, "CLAUDE.md"), "# Project\n");
        const exec = (cmd) => (cmd === "podman" ? { status: 0, stdout: "podman version 5.2.0\n" } : { status: 1, stdout: "", stderr: "not found" });
        const out = collect();
        const result = withPlatform("linux", () => runDoctor({ root: tempRoot, defaultHome: "", exec, out }));
        assert.match(out.text, /Docker CLI {8}: Not detected \[INFO\]/);
        assert.match(out.text, /Podman Engine {5}: Running \[OK\]/);
        assert.match(out.text, /Agent Containment : Ephemeral sandbox available \(Podman\), 0 raw tokens found \[OK\]/);
        assert.equal(result.issues.some((issue) => /No sandbox engine/.test(issue.title)), false);
    } finally {
        fs.rmSync(tempRoot, { recursive: true, force: true });
    }
});

test("runDoctor warns when the master key is stored in the workspace .env", () => {
    const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "hetzer-doctor-key-"));
    const exec = (cmd, args) => {
        if (args.includes("--version")) return { status: 0, stdout: "Docker version 27.1.1\n" };
        if (args.includes("info")) return { status: 0, stdout: '"27.1.1"\n' };
        if (args.includes("compose")) return { status: 0, stdout: "Docker Compose version v2.29.1\n" };
        return { status: 0 };
    };
    const run = () => {
        let output = "";
        const result = runDoctor({ root: tempRoot, defaultHome: "", exec, out: { write: (chunk) => { output += chunk; } } });
        return { result, output };
    };
    try {
        fs.writeFileSync(path.join(tempRoot, ".env"), `HETZER_GRIMOIRE_KEY=${["doctor", "key", "value"].join("-")}\n`);
        const inWorkspace = run();
        assert.match(inWorkspace.output, /Master Key {8}: Stored in the workspace \.env, next to the vault \[WARN\]/);
        assert.ok(inWorkspace.result.issues.some((issue) => issue.title === "Master Key Stored in the Workspace"));

        fs.writeFileSync(path.join(tempRoot, ".env"), "HETZER_INSTANCE_ID=0123456789abcdef0123456789abcdef\nHETZER_GRIMOIRE_KEY=\n");
        const isolated = run();
        assert.match(isolated.output, /Master Key {8}: Not stored in the workspace \[OK\]/);
        assert.equal(isolated.result.issues.some((issue) => issue.title === "Master Key Stored in the Workspace"), false);
    } finally {
        fs.rmSync(tempRoot, { recursive: true, force: true });
    }
});

test("runDoctor does not check or validate a project's Compose file", () => {
    const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "hetzer-doctor-compose-"));
    try {
        fs.writeFileSync(path.join(tempRoot, ".env"), "HETZER_VAULT_PATH=\n");
        fs.writeFileSync(path.join(tempRoot, "docker-compose.yml"), "services: {}\n");
        const composeCalls = [];
        const exec = (cmd, args) => {
            if (args.includes("compose")) {
                composeCalls.push(args);
                return { status: 1, stderr: "docker: 'compose' is not a docker command." };
            }
            if (args.includes("--version")) return { status: 0, stdout: "Docker version 27.1.1\n" };
            if (args.includes("info")) return { status: 0, stdout: '"27.1.1"\n' };
            return { status: 0 };
        };
        const out = collect();
        const result = runDoctor({ root: tempRoot, defaultHome: tempRoot, exec, out });
        assert.equal(composeCalls.length, 0);
        assert.doesNotMatch(out.text, /Compose/);
        assert.equal(result.issues.some((issue) => /Compose/.test(issue.title)), false);
    } finally {
        fs.rmSync(tempRoot, { recursive: true, force: true });
    }
});

test("applyDoctorFixes automatically creates missing data directory", () => {
    const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "hetzer-doctor-fix-"));
    try {
        assert.equal(fs.existsSync(path.join(tempRoot, "data")), false);
        const fixes = applyDoctorFixes({ root: tempRoot, out: { write: () => {} } });
        assert.ok(fixes.some((f) => f.includes("data/")));
        assert.equal(fs.existsSync(path.join(tempRoot, "data")), true);
    } finally {
        fs.rmSync(tempRoot, { recursive: true, force: true });
    }
});

test("checkAgentContextHealth returns audit summary for workspace", () => {
    const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "hetzer-doctor-context-"));
    try {
        const res = checkAgentContextHealth(tempRoot);
        assert.equal(res.configured, false);
        assert.equal(res.ok, true);
        assert.equal(res.summary, "Not configured");
    } finally {
        fs.rmSync(tempRoot, { recursive: true, force: true });
    }
});

test("checkAgentSandboxSafety flags plaintext API keys and bare-metal agent execution", () => {
    const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "hetzer-doctor-sandbox-"));
    try {
        // 1. Clean workspace returns clean report
        const cleanRes = checkAgentSandboxSafety(tempRoot, { homeDir: null });
        assert.equal(cleanRes.ok, true);
        assert.equal(cleanRes.issues.length, 0);

        // 2. Plaintext API key inside agent config triggers issue
        const hermesDir = path.join(tempRoot, ".hermes");
        fs.mkdirSync(hermesDir, { recursive: true });
        const testToken = ["npm_", "0123456789abcdef0123456789abcdef0123"].join("");
        fs.writeFileSync(path.join(hermesDir, "config.yaml"), `api_token: "${testToken}"\nmodel: "claude-3-5"\n`);

        const leakRes = checkAgentSandboxSafety(tempRoot, { homeDir: null });
        assert.equal(leakRes.ok, false);
        assert.ok(leakRes.rawTokensCount >= 1);
        const secretIssue = leakRes.issues.find((i) => i.type === "PLAINTEXT_AGENT_SECRET");
        assert.ok(secretIssue);
        assert.match(secretIssue.detail, /config\.yaml/);
    } finally {
        fs.rmSync(tempRoot, { recursive: true, force: true });
    }
});

test("checkAgentSandboxSafety claims an ephemeral sandbox only when an engine is usable", () => {
    const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "hetzer-doctor-summary-"));
    try {
        fs.writeFileSync(path.join(tempRoot, "CLAUDE.md"), "# Project\n");
        const none = withPlatform("linux", () => checkAgentSandboxSafety(tempRoot, { homeDir: null }));
        assert.equal(none.ok, true);
        assert.equal(none.sandboxAvailable, false);
        assert.equal(none.summary, "No sandbox engine available, 0 raw tokens found");

        const srt = withPlatform("linux", () => checkAgentSandboxSafety(tempRoot, { homeDir: null, sandboxEngine: "srt" }));
        assert.equal(srt.sandboxAvailable, true);
        assert.equal(srt.summary, "Ephemeral sandbox available (srt), 0 raw tokens found");
    } finally {
        fs.rmSync(tempRoot, { recursive: true, force: true });
    }
});

test("checkAgentSandboxSafety on Windows does not treat a Compose file as containment", () => {
    const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "hetzer-doctor-win-compose-"));
    try {
        fs.writeFileSync(path.join(tempRoot, "CLAUDE.md"), "# Project\n");
        fs.writeFileSync(path.join(tempRoot, "docker-compose.yml"), "services: {}\n");
        const withCompose = withPlatform("win32", () => checkAgentSandboxSafety(tempRoot, { homeDir: null, sandboxEngine: "Docker" }));
        assert.equal(withCompose.ok, false);
        assert.ok(withCompose.issues.some((issue) => issue.type === "UNCONTAINED_AGENT_HOST_ACCESS"));

        fs.mkdirSync(path.join(tempRoot, ".hetzer"), { recursive: true });
        fs.writeFileSync(path.join(tempRoot, ".hetzer", "exec-policy.json"), "{}\n");
        const withPolicy = withPlatform("win32", () => checkAgentSandboxSafety(tempRoot, { homeDir: null, sandboxEngine: "Docker" }));
        assert.equal(withPolicy.ok, true);
        assert.equal(withPolicy.summary, "Ephemeral sandbox available (Docker), 0 raw tokens found");
    } finally {
        fs.rmSync(tempRoot, { recursive: true, force: true });
    }
});

test("runDoctor names a vault file this account cannot open and the Windows fix", () => {
    // The reported case: a vault created under an earlier Windows installation, its file limited to that account.
    const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "hetzer-doctor-vault-denied-"));
    try {
        const exec = () => ({ status: 1, stdout: "", stderr: "not found" });
        const vaultFile = path.join(tempRoot, "data", "hetzer-vault.db");
        const seen = [];
        const vaultAccess = (file) => { seen.push(file); return { exists: true, denied: true, code: "EPERM" }; };
        const out = collect();
        const result = withPlatform("win32", () => runDoctor({ root: tempRoot, defaultHome: "", exec, out, vaultAccess }));
        assert.deepEqual(seen, [vaultFile]);
        assert.ok(out.text.includes(`Vault File        : ${vaultFile}, your account cannot open it (EPERM) [FAIL]`), out.text);
        const issue = result.issues.find((entry) => /Cannot Open the Vault File/.test(entry.title));
        assert.ok(issue, "the refused vault is an issue");
        assert.match(issue.detail, /another Windows installation/);
        assert.match(issue.solution, /takeown \/F/);
        assert.match(issue.solution, /icacls .* \/reset/);
        assert.equal(result.ok, false);
    } finally {
        fs.rmSync(tempRoot, { recursive: true, force: true });
    }
});

test("runDoctor shows an openable vault file as OK and says nothing when there is none", () => {
    const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "hetzer-doctor-vault-ok-"));
    try {
        const exec = () => ({ status: 1, stdout: "", stderr: "not found" });
        const withVault = collect();
        const okResult = runDoctor({ root: tempRoot, defaultHome: "", exec, out: withVault, vaultAccess: () => ({ exists: true, denied: false }) });
        assert.match(withVault.text, /Vault File {8}: .*hetzer-vault\.db \[OK\]/);
        assert.equal(okResult.issues.some((entry) => /Vault File/.test(entry.title)), false);
        const noVault = collect();
        runDoctor({ root: tempRoot, defaultHome: "", exec, out: noVault });
        assert.doesNotMatch(noVault.text, /Vault File/);
    } finally {
        fs.rmSync(tempRoot, { recursive: true, force: true });
    }
});
