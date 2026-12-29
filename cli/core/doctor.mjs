import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { auditAgentContext } from "../skills/audit.mjs";
import { checkVaultFileAccess, resolveVaultPath, vaultAccessDeniedReason, vaultAccessFix } from "../vault/hetzer-vault.mjs";
import { detectContainerEngine } from "../vault/sandbox.mjs";
import { scanText } from "../vault/sniffer.mjs";
import { detectSrt, probeSrt, SRT_PACKAGE, SRT_TESTED_VERSION } from "../vault/srt-sandbox.mjs";
import { NODE_ENGINE_RANGE, supportsNodeSqlite } from "./node-version.mjs";

export function getOperatingSystemInfo() {
    const platform = process.platform;
    const arch = process.arch;
    let name = platform;
    let isUbuntu = false;

    if (platform === "linux") {
        name = "Linux";
        if (fs.existsSync("/etc/os-release")) {
            try {
                const osRelease = fs.readFileSync("/etc/os-release", "utf8");
                const match = osRelease.match(/^PRETTY_NAME=["']?([^"'\r\n]+)["']?/m);
                if (match) name = match[1];
                if (/ubuntu/i.test(name) || /ubuntu/i.test(osRelease)) isUbuntu = true;
            } catch {
                /* fallback to Linux */
            }
        }
    } else if (platform === "win32") {
        name = `Windows (${os.release()})`;
    } else if (platform === "darwin") {
        name = `macOS (${os.release()})`;
    }

    return { platform, arch, name, isUbuntu };
}

export function checkNodeRuntime(version = process.version) {
    const match = String(version).match(/^v?(\d+)\./);
    const major = match ? parseInt(match[1], 10) : 0;
    const ok = supportsNodeSqlite(version);
    return {
        version,
        major,
        ok,
        sqliteSupported: ok,
        message: ok ? `${version} (OK)` : `${version} (Requires Node.js ${NODE_ENGINE_RANGE})`,
    };
}

export function checkDockerCli(exec = spawnSync) {
    try {
        const result = exec("docker", ["--version"], { encoding: "utf8", windowsHide: true });
        if (result.status === 0) {
            const versionStr = String(result.stdout || "").trim();
            return { ok: true, version: versionStr };
        }
        return {
            ok: false,
            error: String(result.stderr || result.stdout || "Command 'docker' not found in PATH.").trim(),
        };
    } catch (err) {
        return { ok: false, error: err.message };
    }
}

export function checkDockerDaemon(exec = spawnSync, osInfo = getOperatingSystemInfo()) {
    try {
        const result = exec("docker", ["info", "--format", "{{json .ServerVersion}}"], {
            encoding: "utf8",
            windowsHide: true,
        });
        if (result.status === 0) {
            const version = String(result.stdout || "").trim().replace(/^"|"$/g, "");
            return { ok: true, version: version || "Running" };
        }
        const errText = String(result.stderr || result.stdout || "");
        const errLower = errText.toLowerCase();
        // "dial unix /var/run/docker.sock" appears in both cases; only "permission denied" means a group problem.
        // "no such file or directory" on the socket means the daemon is not running (or not installed).
        const isPermissionDenied = errLower.includes("permission denied");
        const isNotRunning = !isPermissionDenied && (errLower.includes("is the docker daemon running") || errLower.includes("connection refused")
            || errLower.includes("cannot connect") || errLower.includes("no such file or directory"));

        let guide = "";
        let errorSummary = "";

        if (isPermissionDenied) {
            errorSummary = "Docker socket access denied (Permission Denied).";
            let user = "current-user";
            try {
                user = os.userInfo().username || user;
            } catch {
                user = process.env.USERNAME || process.env.USER || user;
            }
            guide = osInfo.platform === "linux"
                ? `On Linux Ubuntu/Debian, user '${user}' needs to be added to the 'docker' group:\n    sudo usermod -aG docker ${user}\n    newgrp docker\n    (or log out and log in again)`
                : "Ensure your user account has permission to access the Docker daemon.";
        } else if (isNotRunning) {
            errorSummary = "Docker daemon / service is not running.";
            guide = osInfo.platform === "linux"
                ? "Start the Docker service on Ubuntu/Debian:\n    sudo systemctl start docker\n    sudo systemctl enable docker"
                : "Please open Docker Desktop and ensure the Engine status is 'Running'.";
        } else {
            errorSummary = errText.trim() || "Cannot connect to Docker daemon.";
            guide = "Ensure the Docker service is running.";
        }

        return {
            ok: false,
            isPermissionDenied,
            isNotRunning,
            error: errorSummary,
            rawError: errText.trim(),
            guide,
        };
    } catch (err) {
        return {
            ok: false,
            error: err.message,
            guide: "Ensure Docker is installed and the service is running.",
        };
    }
}

export function checkFilePermissions(targetPath) {
    if (process.platform === "win32") {
        return { ok: true, mode: "Windows ACL", note: "Managed by Windows ACL" };
    }
    if (!fs.existsSync(targetPath)) {
        return { ok: true, mode: "N/A", note: "File/directory not yet created" };
    }
    try {
        const stat = fs.statSync(targetPath);
        const mode = (stat.mode & 0o777).toString(8);
        const isSecure = ["600", "400", "700"].includes(mode);
        return {
            ok: isSecure,
            mode,
            note: isSecure ? `Secure (${mode})` : `Warning: permission ${mode} is too permissive (recommend 0600 / 0700)`,
        };
    } catch {
        return { ok: true, mode: "unknown", note: "Unable to inspect permissions" };
    }
}

export function applyDoctorFixes({ root, out = process.stdout }) {
    const fixes = [];
    const envFile = path.join(root, ".env");
    const dataDir = path.join(root, "data");

    // 1. Ensure data directory exists with 0700
    if (!fs.existsSync(dataDir)) {
        fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
        try { fs.chmodSync(dataDir, 0o700); } catch { /* Windows */ }
        fixes.push("Created data/ directory with secure permissions (0700)");
    } else if (process.platform !== "win32") {
        try {
            const stat = fs.statSync(dataDir);
            const mode = (stat.mode & 0o777).toString(8);
            if (mode !== "700") {
                fs.chmodSync(dataDir, 0o700);
                fixes.push(`Fixed data/ directory permissions from ${mode} to 0700`);
            }
        } catch { /* ignore */ }
    }

    // 2. Ensure .env permissions are 0600 on Unix
    if (fs.existsSync(envFile) && process.platform !== "win32") {
        try {
            const stat = fs.statSync(envFile);
            const mode = (stat.mode & 0o777).toString(8);
            if (mode !== "600") {
                fs.chmodSync(envFile, 0o600);
                fixes.push(`Fixed .env file permissions from ${mode} to 0600`);
            }
        } catch { /* ignore */ }
    }

    // 3. Ensure root directory permissions on Unix
    if (fs.existsSync(root) && process.platform !== "win32") {
        try {
            const stat = fs.statSync(root);
            const mode = (stat.mode & 0o777).toString(8);
            if (!["700", "750"].includes(mode)) {
                fs.chmodSync(root, 0o700);
                fixes.push(`Fixed workspace root permissions from ${mode} to 0700`);
            }
        } catch { /* ignore */ }
    }

    // 4. Missing .env from .env.example
    const envExample = path.join(root, ".env.example");
    if (!fs.existsSync(envFile) && fs.existsSync(envExample)) {
        fs.copyFileSync(envExample, envFile);
        try { fs.chmodSync(envFile, 0o600); } catch { /* Windows */ }
        fixes.push("Copied .env from .env.example (run 'hetzer init' to generate credentials)");
    }

    if (fixes.length > 0) {
        out.write("--------------------------------------------------------------------------------\n");
        out.write("  AUTOMATIC REPAIRS (--fix):\n");
        for (const f of fixes) {
            out.write(`  [v] ${f}\n`);
        }
        out.write("--------------------------------------------------------------------------------\n\n");
    }

    return fixes;
}

export function checkAgentContextHealth(root) {
    try {
        return auditAgentContext(root);
    } catch {
        return {
            configured: false,
            ok: true,
            pointerTokens: 0,
            cacheFriendly: true,
            summary: "Check skipped",
            issues: [],
        };
    }
}

/**
 * Looks for plaintext secrets in agent configuration and for uncontained agent execution on Windows.
 * `sandboxEngine` names the usable sandbox engine ("Docker", "Podman" or "srt"), or is null when none is;
 * the summary says a sandbox is available only when one is.
 */
export function checkAgentSandboxSafety(root, { homeDir = os.homedir(), fsModule = fs, sandboxEngine = null } = {}) {
    const issues = [];
    let checkedFilesCount = 0;
    let rawTokensCount = 0;

    const candidateFiles = [
        path.join(root, ".hermes", "config.yaml"),
        path.join(root, ".hermes", "config.yml"),
        path.join(root, "hermes.json"),
        path.join(root, ".cursorrules"),
        path.join(root, ".cursor", "rules"),
        path.join(root, "CLAUDE.md"),
        path.join(root, ".openhands", "config.json"),
    ];

    if (homeDir && typeof homeDir === "string") {
        candidateFiles.push(
            path.join(homeDir, ".hermes", "config.yaml"),
            path.join(homeDir, ".hermes", "config.yml")
        );
    }

    let hasAgentConfig = false;

    for (const filePath of candidateFiles) {
        try {
            if (fsModule.existsSync(filePath)) {
                hasAgentConfig = true;
                checkedFilesCount++;
                const content = fsModule.readFileSync(filePath, "utf8");
                const snifferResult = scanText(content);
                if (snifferResult.hasSecrets) {
                    for (const match of snifferResult.matches) {
                        rawTokensCount++;
                        issues.push({
                            type: "PLAINTEXT_AGENT_SECRET",
                            title: `Plaintext API Key In Agent Config: ${path.basename(filePath)}`,
                            detail: `Detected unmediated ${match.label} in '${filePath}'. Raw API keys can be harvested by malicious agent scripts or infostealers.`,
                            solution: `Replace the plaintext token with 'secretRef:${match.defaultId}' and mediate via 'hetzer exec --allow ${match.defaultId}'.`,
                        });
                    }
                }
            }
        } catch {
            // Non-fatal if file is unreadable
        }
    }

    // Windows bare-metal containment boundary check
    if (process.platform === "win32" && hasAgentConfig) {
        // A Compose file does not contain an agent (Hetzer stopped running Compose in 0.6.0); only an exec policy counts.
        const hasExecPolicy = fsModule.existsSync(path.join(root, ".hetzer", "exec-policy.json"));
        if (!hasExecPolicy) {
            issues.push({
                type: "UNCONTAINED_AGENT_HOST_ACCESS",
                title: "Agent Operating Bare-Metal Without Container Sandbox",
                detail: "Autonomous agent execution on Windows inherits full user privileges with access to %LOCALAPPDATA% browser cookies and keystores.",
                solution: "Run untrusted agent commands with 'hetzer exec --sandbox' or define execution boundaries in .hetzer/exec-policy.json.",
            });
        }
    }

    const ok = issues.length === 0;
    const sandboxAvailable = Boolean(sandboxEngine);
    let summary = sandboxAvailable
        ? `Ephemeral sandbox available (${sandboxEngine}), 0 raw tokens found`
        : "No sandbox engine available, 0 raw tokens found";
    if (!ok) {
        if (rawTokensCount > 0) {
            summary = `${rawTokensCount} raw secret(s) found in agent config`;
        } else {
            summary = "Bare-metal agent execution uncontained";
        }
    } else if (!hasAgentConfig) {
        summary = "No uncontained agent configurations detected (Clean)";
    }

    return {
        ok,
        hasAgentConfig,
        sandboxAvailable,
        checkedFilesCount,
        rawTokensCount,
        summary,
        issues,
    };
}

export function runDoctor({ root, defaultHome, exec = spawnSync, out = process.stdout, fix = false, vaultAccess = checkVaultFileAccess }) {
    if (fix) {
        applyDoctorFixes({ root, out });
    }
    const osInfo = getOperatingSystemInfo();
    const nodeCheck = checkNodeRuntime();
    const cliCheck = checkDockerCli(exec);
    const daemonCheck = checkDockerDaemon(exec, osInfo);
    // Same probe and order as 'hetzer exec --sandbox' (auto): Docker, then Podman, then srt.
    const podmanCheck = daemonCheck.ok ? { ok: false, skipped: true } : detectContainerEngine(exec, "podman");
    const srtCheck = detectSrt(exec);
    // A working 'srt --version' does not show that srt can start a sandbox here (on Ubuntu 25.04 and later an
    // AppArmor profile refuses its seccomp step), so doctor runs a trivial command through it.
    const srtProbe = srtCheck.ok ? probeSrt(srtCheck, { exec }) : null;
    const srtUsable = Boolean(srtProbe?.ok);
    const sandboxEngine = daemonCheck.ok ? "Docker" : (podmanCheck.ok ? "Podman" : (srtUsable ? "srt" : null));
    // Docker is only needed for container sandboxes; Podman or srt covers --sandbox without it.
    const dockerOptional = sandboxEngine !== null;

    const isGlobal = Boolean(defaultHome && root === defaultHome);
    const envFile = path.join(root, ".env");
    const envExists = fs.existsSync(envFile);
    const permCheck = envExists ? checkFilePermissions(envFile) : checkFilePermissions(root);

    out.write("================================================================================\n");
    out.write("  HETZER CORE - COMPATIBILITY & SYSTEM DOCTOR\n");
    out.write("================================================================================\n");

    // OS
    out.write(`  Operating System  : ${osInfo.name} (${osInfo.arch}) [OK]\n`);

    // Node.js
    const nodeTag = nodeCheck.ok ? "[OK]" : "[FAIL]";
    out.write(`  Node.js Runtime   : ${nodeCheck.message} ${nodeTag}\n`);

    // Docker is optional: it is one of the sandbox engines. Hetzer does not run Docker Compose (removed in 0.6.0),
    // so doctor does not check for it.
    const dockerTag = dockerOptional ? "[INFO]" : "[FAIL]";
    if (cliCheck.ok) {
        out.write(`  Docker CLI        : ${cliCheck.version} [OK]\n`);
    } else {
        out.write(`  Docker CLI        : Not detected ${dockerTag}\n`);
    }

    if (daemonCheck.ok) {
        out.write(`  Docker Engine     : Running (v${daemonCheck.version}) [OK]\n`);
    } else if (cliCheck.ok) {
        out.write(`  Docker Engine     : ${daemonCheck.isPermissionDenied ? "Permission denied" : "Not running"} ${dockerTag}\n`);
    }

    if (podmanCheck.ok) {
        out.write("  Podman Engine     : Running [OK]\n");
    }

    // Container-free sandbox engine
    const srtVersionLabel = `${srtCheck.version || "installed"}${srtCheck.version && srtCheck.version !== SRT_TESTED_VERSION ? ` (tested with ${SRT_TESTED_VERSION})` : ""}`;
    out.write(srtCheck.ok
        ? (srtUsable
            ? `  Sandbox (srt)     : ${srtVersionLabel} [OK]\n`
            : `  Sandbox (srt)     : ${srtVersionLabel}, but it cannot start a sandbox on this host [WARN]\n`)
        : (srtCheck.unsupported
            ? "  Sandbox (srt)     : Not supported on this platform (macOS and Linux only) [INFO]\n"
            : `  Sandbox (srt)     : Not installed (optional; npm install -g ${SRT_PACKAGE}@${SRT_TESTED_VERSION}) [INFO]\n`));

    // Hetzer Root & Instance
    const rootLabel = isGlobal ? `${root} (Global User Home)` : `${root} (Local Workspace)`;
    out.write(`  Hetzer Root       : ${rootLabel}\n`);

    // Instance Status
    const keyInWorkspace = envExists && /^HETZER_GRIMOIRE_KEY=\s*[^\s#]/m.test(fs.readFileSync(envFile, "utf8"));
    if (envExists) {
        out.write(`  Instance Status   : Initialized (.env active) [OK]\n`);
        out.write(`  File Permissions  : ${permCheck.note} ${permCheck.ok ? "[OK]" : "[WARN]"}\n`);
        out.write(keyInWorkspace
            ? "  Master Key        : Stored in the workspace .env, next to the vault [WARN]\n"
            : "  Master Key        : Not stored in the workspace [OK]\n");
    } else {
        out.write(`  Instance Status   : Not yet initialized (Run 'hetzer init') [INFO]\n`);
    }

    // Vault file access: SQLite reports a refused file only as "unable to open database file".
    const vaultFile = resolveVaultPath(root) || path.join(root, "data", "hetzer-vault.db");
    const vaultCheck = vaultAccess(vaultFile);
    if (vaultCheck.exists) {
        out.write(vaultCheck.denied
            ? `  Vault File        : ${vaultFile}, your account cannot open it (${vaultCheck.code}) [FAIL]\n`
            : `  Vault File        : ${vaultFile} [OK]\n`);
    }

    // Agent Context & Guidance Status
    const agentContextCheck = checkAgentContextHealth(root);
    if (agentContextCheck.configured) {
        const tag = agentContextCheck.ok ? "[OK]" : "[WARN]";
        out.write(`  Agent Guidance    : ${agentContextCheck.summary} ${tag}\n`);
    } else {
        out.write(`  Agent Guidance    : Not configured (Run 'hetzer protect' to arm agents) [INFO]\n`);
    }

    // Agent Containment & Ephemeral Sandbox Status
    const agentSandboxCheck = checkAgentSandboxSafety(root, { sandboxEngine });
    // An agent configuration with no usable engine is the "No sandbox engine" issue below, so it is not [OK] here.
    const sandboxTag = agentSandboxCheck.ok && (sandboxEngine || !agentSandboxCheck.hasAgentConfig) ? "[OK]" : "[WARN]";
    out.write(`  Agent Containment : ${agentSandboxCheck.summary} ${sandboxTag}\n`);

    out.write("================================================================================\n");

    const issues = [];
    if (!nodeCheck.ok) {
        issues.push({
            title: "Node.js Version Does Not Meet Requirements",
            detail: `Current Node version (${nodeCheck.version}) does not load the built-in node:sqlite module without flags (requires ${NODE_ENGINE_RANGE}).`,
            solution: "Update Node.js to the current v22 LTS or v24 LTS (https://nodejs.org).",
        });
    }
    if (srtCheck.ok && !srtUsable) {
        issues.push({
            title: "srt Is Installed but Cannot Start a Sandbox on This Host",
            detail: `${srtProbe.error} 'hetzer agent' and 'hetzer exec --sandbox-engine srt' fail before the command starts.`,
            solution: srtProbe.fix || "Run a trivial command through srt to see its own error:\n    srt -- true\nOr use Docker or Podman.",
        });
    }
    // One issue for a missing sandbox engine, not one per Docker component.
    if (!sandboxEngine) {
        const dockerFix = !cliCheck.ok
            ? (osInfo.platform === "linux"
                ? "Install Docker:\n    sudo apt-get update && sudo apt-get install -y docker.io"
                : "Install Docker Desktop from https://www.docker.com/products/docker-desktop")
            : daemonCheck.guide;
        issues.push({
            title: "No sandbox engine for 'hetzer exec --sandbox' and 'hetzer agent'",
            detail: `${!cliCheck.ok ? "Docker is not installed" : String(daemonCheck.error || "").replace(/\.$/, "")}. The vault, 'hetzer exec' without --sandbox, 'hetzer protect' and the Git hooks work without one.`,
            solution: srtCheck.unsupported
                ? dockerFix
                : srtCheck.ok
                    ? `Fix srt as the srt issue describes, or use Docker or Podman. ${dockerFix}`
                    : `Install the container-free srt engine:\n    npm install -g ${SRT_PACKAGE}@${SRT_TESTED_VERSION}\nOr use Docker or Podman. ${dockerFix}`,
        });
    }
    if (vaultCheck.denied) {
        issues.push({
            title: "Your Account Cannot Open the Vault File",
            detail: `${vaultAccessDeniedReason(osInfo.platform)} Every vault command fails with "unable to open database file".`,
            solution: vaultAccessFix(vaultFile, osInfo.platform),
        });
    }
    if (keyInWorkspace) {
        issues.push({
            title: "Master Key Stored in the Workspace",
            detail: "The workspace .env holds HETZER_GRIMOIRE_KEY, so anything that can read the workspace can decrypt the vault.",
            solution: "Move it to ~/.hetzer/keys/ (outside the workspace):\n    hetzer creds isolate-key",
        });
    }
    if (agentContextCheck.issues && agentContextCheck.issues.length > 0) {
        for (const issue of agentContextCheck.issues) {
            issues.push({
                title: issue.type === "OVERSIZED_POINTER"
                    ? "Agent Context Pointer Exceeds Token Budget"
                    : (issue.type === "DYNAMIC_CACHE_BREAK"
                        ? "Agent Rule Breaks LLM Prompt Caching"
                        : "Agent Rule Configuration Issue"),
                detail: issue.message,
                solution: issue.solution,
            });
        }
    }
    if (agentSandboxCheck.issues && agentSandboxCheck.issues.length > 0) {
        for (const issue of agentSandboxCheck.issues) {
            issues.push({
                title: issue.title,
                detail: issue.detail,
                solution: issue.solution,
            });
        }
    }

    if (issues.length === 0) {
        out.write("[v] STATUS: Your system is fully compatible and ready to run Hetzer Core!\n");
        if (!envExists) {
            out.write("[i] Next step: run 'hetzer init' to create initial credentials.\n");
        }
        return { ok: true, issues: [] };
    }

    out.write(`[!] FOUND ${issues.length} ISSUE(S) THAT NEED RESOLUTION:\n`);
    for (let i = 0; i < issues.length; i += 1) {
        const issue = issues[i];
        out.write(`\n  ${i + 1}. [ISSUE] ${issue.title}\n`);
        if (issue.detail) {
            out.write(`     Detail   : ${issue.detail}\n`);
        }
        out.write(`     Solution :\n`);
        for (const line of issue.solution.split("\n")) {
            out.write(`       ${line}\n`);
        }
    }
    out.write("\n================================================================================\n");
    return { ok: false, issues };
}
