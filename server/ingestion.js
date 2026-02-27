const { insertAuditLog } = require('./db');
const crypto = require('crypto');
const detectionEngine = require('./detection');

// Stateful Correlation Buffer (Simulating a Redis Stream or Flink Window)
// Keeps track of events by source IP to detect multi-step attacks
const stateBuffer = new Map();

function getBuffer(sourceIp) {
    if (!stateBuffer.has(sourceIp)) {
        stateBuffer.set(sourceIp, []);
    }
    return stateBuffer.get(sourceIp);
}

function addToBuffer(sourceIp, event) {
    const buffer = getBuffer(sourceIp);
    buffer.push(event);
    // Keep only the last 50 events per IP for memory efficiency
    if (buffer.length > 50) buffer.shift();
}

/**
 * SHA-256 Integrity Verification (Simulated implementation of Section 4)
 * Returns false if the binary hash doesn't match the trusted signatures.
 */
function verifyIntegrity(filePath, providedHash) {
    // In a real system, this checks the eBPF file hash against a trusted DB.
    const trustedHashes = {
        "/usr/sbin/sshd": "f2ca1bb6c7e907d06dafe4687e579fce76b37e4e93b7605022da52e6ccc26fd2",
        "/bin/bash": "a948904f2f0f479b8f8197694b30184b0d2ed1c1cd2a1ec0fb85d299a192a447"
    };

    // If the path isn't monitored natively, assume OK for this demo
    if (!trustedHashes[filePath]) return true;
    return trustedHashes[filePath] === providedHash;
}

/**
 * The Java-style Heuristics Engine (Implementing Section 2 Rules)
 * Evaluates raw eBPF telemetry JSON objects.
 */
function evaluateRules(event) {
    // Integrity Check Engine
    if (event.syscall === "sys_execve" && event.fileHash) {
        if (!verifyIntegrity(event.command, event.fileHash)) {
            return {
                eventType: 'BINARY_INTEGRITY_FAILURE',
                title: 'ATR-15: Binary Integrity Failure (SHA-256 Mismatch)',
                desc: `Supply chain tamper detected on ${event.command}`
            };
        }
    }

    // RULE 01: Credential Dumping (Memory Injection)
    if (event.syscall === "sys_ptrace" && event.targetProcess === "lsass.exe") {
        return {
            eventType: 'CREDENTIAL_DUMPING',
            title: 'ATR-02: Credential Dumping Attempted',
            desc: `Process ${event.sourceProcess} injected into lsass.exe`
        };
    }

    // RULE 02: Reverse Shell / Unauthorized Bind
    if (event.syscall === "sys_bind" && ![80, 443, 22, 5432].includes(event.port)) {
        if (event.sourceProcess === "python3" || event.sourceProcess === "nc") {
            return {
                eventType: 'UNAUTHORIZED_BIND',
                title: 'ATR-08: Suspicious Network Bind (Reverse Shell)',
                desc: `${event.sourceProcess} bound to unauthorized port ${event.port}`
            };
        }
    }

    // RULE 04: BOLA API Exploit
    if (event.apiPath && event.apiPath.includes("/patient/")) {
        const reqId = event.apiPath.split('/').pop();
        if (reqId !== event.jwtSubjectId) {
            return {
                eventType: 'BOLA_API_EXPLOIT',
                title: 'ATR-05: Broken Object Level Authorization (BOLA)',
                desc: `JWT User ${event.jwtSubjectId} requested unauthorized patient ${reqId}`
            };
        }
    }

    // EVENT-CORRELATION: CORR-01 -> Brute Force followed by Success
    if (event.type === "LOGIN_SUCCESS") {
        const history = getBuffer(event.sourceIp);
        const recentFails = history.filter(e => e.type === "LOGIN_FAIL" && (Date.now() - e.timestamp < 300000)); // 5 mins
        if (recentFails.length > 5) {
            return {
                eventType: 'CREDENTIAL_BRUTE_FORCE_SUCCESS',
                title: 'CORR-01: Successful Authentication Post-Brute Force',
                desc: `${event.userId} authenticated after ${recentFails.length} rapid failures from ${event.sourceIp}`
            };
        }
    }

    // If no rules hit, return null (safe)
    return null;
}

/**
 * Main ingress pipeline called by the Express Router.
 */
function processTelemetryEvent(rawEvent, onAlertDetected) {
    if (!rawEvent || !rawEvent.sourceIp) return; // Drop invalid telemetry

    // 1. Tag event with processing timestamp
    rawEvent.timestamp = Date.now();

    // 2. Add to Stateful Buffer for correlation
    addToBuffer(rawEvent.sourceIp, rawEvent);

    // 3. Evaluate deterministic rules
    let detectedAlert = evaluateRules(rawEvent);

    // Evaluate Session 6 Rules
    if (!detectedAlert) {
        detectedAlert = detectionEngine.processEvent(rawEvent);
    }

    if (detectedAlert) {
        // Construct the final structured payload
        const finalSeverity = detectionEngine.determineSeverity(detectedAlert.eventType);

        const processedEvent = {
            id: `EVT_${Date.now()}_${Math.floor(Math.random() * 10E5)}`,
            time: new Date().toISOString(),
            type: finalSeverity,
            title: detectedAlert.title,
            source: rawEvent.sourceNode || rawEvent.sourceIp,
            desc: detectedAlert.desc
        };

        console.log(`[ALERT TRIGGERED] -> (${finalSeverity}) Rule: ${processedEvent.title}`);

        // Write to Immutable Audit Log DB
        insertAuditLog(processedEvent, (err) => {
            if (!err && typeof onAlertDetected === 'function') {
                // Broadcast to React WebSocket
                onAlertDetected(processedEvent);
            }
        });
    }
}

// Keeping the mock dataset export for the API history seeder
const mockAlertsDataset = [];

module.exports = {
    processTelemetryEvent,
    mockAlertsDataset
};
