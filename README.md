# Secure Boot and Trusted Execution Chain Simulator (REST API)

**Version:** `secureboot_rest_sim v1.0.0` | **Domain:** F – Power, Security & ISA Architecture  
**Course:** Computer Architecture (Internal Assessment) — MSc DFIS (1st Sem), Jain (Deemed-to-be University)  
**Author:** Punit Kumar (`26MSDFR048`) | **Faculty:** Mr. N Vishnu Venkatesh

A Python 3.11 / Flask 3.1 RESTful simulator modeling hardware-anchored firmware verification across a four-stage boot pipeline (**Boot ROM -> FSBL -> SSBL -> OS Kernel**), sequential **SHA-256** digest checks, **HMAC-SHA256** Root of Trust (RoT) signing, **TPM PCR[0..3]** extension, tamper injection, and a live browser dashboard.

## Project Structure

- `app.py` — Flask REST API, RoT provisioning, hashing, PCR extension, and audit logs.
- `templates/index.html` — Browser dashboard (`fetch()`-driven cards, PCR table, and audit stream).
- `firmware/` — Mock firmware binaries (`stage0_bootrom.bin` 57 B, `stage1_fsbl.bin` 54 B, `stage2_ssbl.bin` 59 B, `stage3_kernel.bin` 62 B).
- `README.md` — Setup and execution guide.

## Quickstart

1. Use **Python 3.11** with **Flask 3.1** (`hashlib` and `hmac` are in the standard library).
2. Run `python app.py` from the project root.
3. Open `http://127.0.0.1:5000` (`STATUS: PROVISIONED`).

## REST API Endpoints

| Endpoint | Method | Behaviour |
| :--- | :--- | :--- |
| `/api/status` | `GET` | Expected vs. computed SHA-256 hashes, byte sizes, integrity flags, and `PCR[0..3]` values. |
| `/api/boot/run` | `POST` | Cold-boot verification across Stages 0–3; `200 OK` (`TRUSTED_RUNTIME_ACTIVE`) or `409 Conflict` (`HALTED_AT_<STAGE>`). |
| `/api/firmware/tamper` | `POST` | Appends `::MALICIOUS_ROOTKIT_INJECTION_0xDEADBEEF` (+40 B) to a target stage binary (e.g., `SSBL`). |
| `/api/firmware/restore` | `POST` | Re-provisions golden binaries, clears audit logs, and resets `PCR[0..3]` to 64 zero characters. |
| `/api/logs` | `GET` | Chronological JSON audit events with millisecond timestamps. |

## Verification & Benchmarks

- **PCR extension:** `PCR_new = SHA256(PCR_old || Stage_Hash)` with constant-time `hmac.compare_digest()` checks; failures mark downstream stages `BLOCKED`.
- **TC-01 (`GET /api/status`):** `200 OK`, `PROVISIONED` (initial zeroed `PCR[0..3]`).
- **TC-02 (`POST /api/boot/run`):** `200 OK`, `2.693 ms`, `TRUSTED_RUNTIME_ACTIVE`.
- **TC-03 (`POST /api/firmware/tamper` + `/api/boot/run`):** `409 Conflict`, `1.768 ms`, `HALTED_AT_SSBL` (`stage2_ssbl.bin` 59 B -> 99 B).
- **TC-04 (`POST /api/firmware/restore`):** `200 OK`, `PROVISIONED` (restores 59 B `SSBL` and zeros `PCR[0..3]`).

## Limitations

Software simulation only (no eFuses, TrustZone, or discrete TPM); symmetric in-memory `ROT_MASTER_KEY` HMAC-SHA256 instead of OTP RSA/ECDSA PKI; compact mock binaries; no anti-rollback counters or A/B partitions.
