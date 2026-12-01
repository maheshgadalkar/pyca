# PQC Remediation Demo Project

A deliberately **quantum-vulnerable** mini codebase (Java + Python) for demoing
Chronos application scanning + AI PQC auto-remediation. Small enough that **every
file is remediated in a single run** within the demo caps.

## Files (8) and the vulnerable crypto in each

| File | Language | Vulnerable crypto |
|------|----------|-------------------|
| `app/keys.py` | Python | RSA-2048 key transport (OAEP) |
| `app/hashing.py` | Python | MD5, SHA-1, HMAC-MD5 |
| `app/legacy_cipher.py` | Python | 3DES (TripleDES), RC4 |
| `app/keyexchange.py` | Python | Finite-field Diffie-Hellman |
| `src/main/java/com/demo/crypto/RsaService.java` | Java | RSA-2048 (`RSA/ECB/OAEPPadding`) |
| `src/main/java/com/demo/crypto/DigestUtil.java` | Java | MD5, SHA-1 |
| `src/main/java/com/demo/crypto/TripleDesCipher.java` | Java | 3DES (`DESede`) |
| `src/main/java/com/demo/crypto/EcSigner.java` | Java | EC P-256 / ECDSA |

Covers the main PQC-relevant families: **RSA, EC/ECDSA, DH** (quantum-vulnerable
public-key) and **MD5, SHA-1, 3DES, RC4** (weak/legacy) — across both languages.

## Recommended caps (remediate ALL 8 files in one run)

Set in the repo-root `.env`, then recreate the orchestrator:
```
REMEDIATION_MAX_FILES=10        # covers all 8 files
OCCURRENCE_PER_FILE_CAP=25      # each file has far fewer flagged lines
TOKEN_BUDGET=400000             # headroom so the run doesn't abort mid-way
```
```powershell
docker compose -f docker-compose-dev.yml up -d pqc-orchestrator
```

## Demo flow

1. **Scan it:** upload `demo-pqc-project.zip` via Application Scanning (local
   upload), or point an application scan at this folder/repo.
2. Open the finished scan in **Successful Scans** → **Auto-remediate project with AI**.
3. Watch **PQC Remediation** console: intake → plan → per-file code (real Claude,
   Opus for RSA/EC/DH, Haiku for MD5/SHA-1/3DES/RC4) → review → **awaiting approval**.
4. Review the proposed per-file, line-by-line diff; **Approve**.
5. Coverage shows **all files / all flagged lines remediated** (git disabled =
   proposed patch, no push/PR).

> Demo uses real Claude tokens (~20k per file). 8 files ≈ a modest, bounded spend.
