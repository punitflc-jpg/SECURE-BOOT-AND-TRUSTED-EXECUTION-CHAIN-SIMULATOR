import hashlib
import hmac
import os
import time
from datetime import datetime
from flask import Flask, jsonify, render_template, request

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FIRMWARE_DIR = os.path.join(BASE_DIR, "firmware")

# Immutable Hardware Root of Trust (RoT) Secret Key
ROT_MASTER_KEY = b"JGI_SECURE_BOOT_HARDWARE_ROT_KEY_2026"

# 4-Stage Trusted Execution Chain Definition
STAGES = [
    {
        "stage_id": 0,
        "code": "BOOT_ROM",
        "name": "Stage 0: Boot ROM (Root of Trust)",
        "file": "stage0_bootrom.bin",
        "pcr_index": 0,
        "description": "Immutable silicon RoT; initializes cryptographic engine and verifies FSBL."
    },
    {
        "stage_id": 1,
        "code": "FSBL",
        "name": "Stage 1: First-Stage Bootloader (FSBL)",
        "file": "stage1_fsbl.bin",
        "pcr_index": 1,
        "description": "Initializes DRAM/clocks and verifies Second-Stage Bootloader signature."
    },
    {
        "stage_id": 2,
        "code": "SSBL",
        "name": "Stage 2: Second-Stage Bootloader (SSBL)",
        "file": "stage2_ssbl.bin",
        "pcr_index": 2,
        "description": "Loads device tree and verifies OS Kernel image integrity."
    },
    {
        "stage_id": 3,
        "code": "OS_KERNEL",
        "name": "Stage 3: OS Kernel & Trusted Runtime",
        "file": "stage3_kernel.bin",
        "pcr_index": 3,
        "description": "Mounts trusted root filesystem and launches verified user-space runtime."
    }
]

GOLDEN_MANIFEST = {}
VERIFICATION_LOGS = []
PCR_REGISTERS = {0: "0" * 64, 1: "0" * 64, 2: "0" * 64, 3: "0" * 64}
LAST_BOOT_STATUS = "IDLE"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sign_hash(hex_hash: str) -> str:
    return hmac.new(ROT_MASTER_KEY, hex_hash.encode("utf-8"), hashlib.sha256).hexdigest()


def pcr_extend(old_pcr: str, measurement: str) -> str:
    combined = bytes.fromhex(old_pcr) + bytes.fromhex(measurement)
    return hashlib.sha256(combined).hexdigest()


def log_event(event_type: str, detail: str, stage: str = "SYSTEM", status: str = "INFO"):
    entry = {
        "id": len(VERIFICATION_LOGS) + 1,
        "timestamp": datetime.now().strftime("%H:%M:%S.%f")[:-3],
        "stage": stage,
        "event": event_type,
        "status": status,
        "detail": detail
    }
    VERIFICATION_LOGS.append(entry)
    return entry


def provision_clean_firmware():
    """Creates authentic mock firmware images and signs their golden SHA-256 hashes."""
    global GOLDEN_MANIFEST, PCR_REGISTERS, LAST_BOOT_STATUS
    os.makedirs(FIRMWARE_DIR, exist_ok=True)
    GOLDEN_MANIFEST = {}

    default_payloads = {
        "stage0_bootrom.bin": b"BOOTROM_V1.0::IMMUTABLE_SILICON_ROT::RSA256_PUBKEY_0x9F8A",
        "stage1_fsbl.bin": b"FSBL_V1.2::DDR4_INIT_OK::CLOCK_1.8GHZ::NEXT_STAGE=SSBL",
        "stage2_ssbl.bin": b"SSBL_V2.0::DTB_LOADED::SECURE_MEMORY_MAP::NEXT_STAGE=KERNEL",
        "stage3_kernel.bin": b"KERNEL_V6.8_TRUSTED::SELINUX_ENFORCING::TRUSTED_EXEC_ENV_READY"
    }

    for st in STAGES:
        fpath = os.path.join(FIRMWARE_DIR, st["file"])
        payload = default_payloads[st["file"]]
        with open(fpath, "wb") as f:
            f.write(payload)
        h = sha256_bytes(payload)
        sig = sign_hash(h)
        GOLDEN_MANIFEST[st["code"]] = {
            "file": st["file"],
            "expected_sha256": h,
            "rot_signature": sig,
            "tampered": False
        }

    PCR_REGISTERS = {0: "0" * 64, 1: "0" * 64, 2: "0" * 64, 3: "0" * 64}
    LAST_BOOT_STATUS = "PROVISIONED"
    log_event("SYSTEM_INIT", "Hardware RoT provisioned 4 clean firmware images and signed golden manifest.")


# Initialize clean firmware on startup
provision_clean_firmware()


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/status", methods=["GET"])
def api_status():
    """GET current firmware manifest, TPM PCR registers, and boot status."""
    firmware_state = []
    for st in STAGES:
        fpath = os.path.join(FIRMWARE_DIR, st["file"])
        with open(fpath, "rb") as f:
            raw = f.read()
        current_hash = sha256_bytes(raw)
        expected = GOLDEN_MANIFEST[st["code"]]["expected_sha256"]
        firmware_state.append({
            "stage_id": st["stage_id"],
            "code": st["code"],
            "name": st["name"],
            "file": st["file"],
            "size_bytes": len(raw),
            "expected_sha256": expected,
            "current_sha256": current_hash,
            "integrity_ok": (current_hash == expected),
            "pcr_index": st["pcr_index"],
            "pcr_value": PCR_REGISTERS[st["pcr_index"]],
            "description": st["description"]
        })

    return jsonify({
        "boot_status": LAST_BOOT_STATUS,
        "rot_algorithm": "SHA-256 + HMAC-SHA256 Root of Trust",
        "stages": firmware_state,
        "pcr_registers": PCR_REGISTERS
    })


@app.route("/api/boot/run", methods=["POST"])
def api_run_boot():
    """POST: Execute full 4-stage Secure Boot & Trusted Execution Chain verification."""
    global PCR_REGISTERS, LAST_BOOT_STATUS
    start_ns = time.perf_counter_ns()

    PCR_REGISTERS = {0: "0" * 64, 1: "0" * 64, 2: "0" * 64, 3: "0" * 64}
    log_event("COLD_BOOT", "Hardware Reset asserted. Starting Trusted Execution Chain from RoT.", "BOOT_ROM", "INFO")

    stage_results = []
    chain_valid = True
    halted_stage = None

    for st in STAGES:
        code = st["code"]
        fpath = os.path.join(FIRMWARE_DIR, st["file"])
        with open(fpath, "rb") as f:
            fw_bytes = f.read()

        computed_hash = sha256_bytes(fw_bytes)
        expected_hash = GOLDEN_MANIFEST[code]["expected_sha256"]
        expected_sig = GOLDEN_MANIFEST[code]["rot_signature"]
        recomputed_sig = sign_hash(computed_hash)

        hash_match = hmac.compare_digest(computed_hash, expected_hash)
        sig_match = hmac.compare_digest(recomputed_sig, expected_sig)

        if hash_match and sig_match:
            new_pcr = pcr_extend(PCR_REGISTERS[st["pcr_index"]], computed_hash)
            PCR_REGISTERS[st["pcr_index"]] = new_pcr
            log_event(
                "STAGE_VERIFIED",
                f"{st['name']} PASSED SHA-256 & RoT signature check. PCR[{st['pcr_index']}] extended.",
                code,
                "PASS"
            )
            stage_results.append({
                "stage_id": st["stage_id"],
                "code": code,
                "name": st["name"],
                "status": "PASS",
                "computed_sha256": computed_hash,
                "expected_sha256": expected_hash,
                "pcr_index": st["pcr_index"],
                "pcr_extended": new_pcr
            })
        else:
            chain_valid = False
            halted_stage = code
            LAST_BOOT_STATUS = f"HALTED_AT_{code}"
            log_event(
                "TAMPER_DETECTED",
                f"CRITICAL: {st['name']} SHA-256 mismatch! Expected {expected_hash[:16]}..., got {computed_hash[:16]}... Boot HALTED.",
                code,
                "FAIL"
            )
            stage_results.append({
                "stage_id": st["stage_id"],
                "code": code,
                "name": st["name"],
                "status": "FAIL",
                "computed_sha256": computed_hash,
                "expected_sha256": expected_hash,
                "pcr_index": st["pcr_index"],
                "pcr_extended": PCR_REGISTERS[st["pcr_index"]]
            })
            for rem in STAGES[st["stage_id"] + 1:]:
                stage_results.append({
                    "stage_id": rem["stage_id"],
                    "code": rem["code"],
                    "name": rem["name"],
                    "status": "BLOCKED",
                    "computed_sha256": None,
                    "expected_sha256": GOLDEN_MANIFEST[rem["code"]]["expected_sha256"],
                    "pcr_index": rem["pcr_index"],
                    "pcr_extended": PCR_REGISTERS[rem["pcr_index"]]
                })
            break

    elapsed_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000, 3)

    if chain_valid:
        LAST_BOOT_STATUS = "TRUSTED_RUNTIME_ACTIVE"
        log_event(
            "BOOT_SUCCESS",
            f"All 4 trust-chain stages verified in {elapsed_ms} ms. Trusted Execution Environment active.",
            "OS_KERNEL",
            "PASS"
        )

    return jsonify({
        "success": chain_valid,
        "boot_status": LAST_BOOT_STATUS,
        "halted_stage": halted_stage,
        "execution_time_ms": elapsed_ms,
        "results": stage_results,
        "pcr_registers": PCR_REGISTERS
    }), (200 if chain_valid else 409)


@app.route("/api/firmware/tamper", methods=["POST"])
def api_tamper_firmware():
    """POST: Inject malicious payload into a chosen stage to simulate firmware tampering."""
    body = request.get_json(silent=True) or {}
    target_code = body.get("stage", "SSBL").upper()
    custom_payload = body.get("payload", "MALICIOUS_ROOTKIT_INJECTION_0xDEADBEEF")

    stage_obj = next((s for s in STAGES if s["code"] == target_code), None)
    if not stage_obj:
        return jsonify({"error": f"Unknown stage '{target_code}'. Use BOOT_ROM, FSBL, SSBL, or OS_KERNEL."}), 400

    fpath = os.path.join(FIRMWARE_DIR, stage_obj["file"])
    with open(fpath, "ab") as f:
        f.write(b"::" + custom_payload.encode("utf-8"))

    GOLDEN_MANIFEST[target_code]["tampered"] = True
    log_event(
        "TAMPER_INJECTED",
        f"Simulated adversary modified {stage_obj['file']} ({target_code}) with unauthorized bytes.",
        target_code,
        "WARN"
    )

    return jsonify({
        "message": f"Tampered with {stage_obj['name']} ({stage_obj['file']})",
        "stage": target_code,
        "file": stage_obj["file"]
    })


@app.route("/api/firmware/restore", methods=["POST"])
def api_restore_firmware():
    """POST: Restore factory-signed clean firmware images and clear logs."""
    VERIFICATION_LOGS.clear()
    provision_clean_firmware()
    return jsonify({
        "message": "All firmware stages restored to factory-signed golden images.",
        "boot_status": LAST_BOOT_STATUS
    })


@app.route("/api/logs", methods=["GET"])
def api_get_logs():
    """GET: Retrieve structured verification log entries."""
    return jsonify({"count": len(VERIFICATION_LOGS), "logs": VERIFICATION_LOGS})


if __name__ == "__main__":
    print("Starting Secure Boot & Trusted Execution Chain REST Simulator on http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000, debug=False)
