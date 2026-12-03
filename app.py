import json
import os
import subprocess
from flask import Flask, jsonify, request, send_from_directory

app = Flask(__name__, static_folder="static")
ENDPOINT = "https://beessoftware.cloud/CoreAPI/CloudilyaMobileAPP/StudentPersonalDetalisDisplay"

HALL_TICKET = os.environ.get("TEST_HALLTICKET_NO", "")
BEARER_TOKEN = os.environ.get("CLOUDILYA_BEARER_TOKEN", "")
ACCESS_KEY = os.environ.get("ACCESS_KEY", "")
FRONTEND_ORIGIN = os.environ.get("FRONTEND_ORIGIN", "").rstrip("/")

SENSITIVE_KEYS = {
    "name", "fathername", "mothername", "mobile", "studmobile",
    "mothermobile", "studentemail", "email", "dob", "dateofbirth",
    "aadharno", "fatheraadharno", "motheraadharno", "nationalidentityno",
    "bankaccountno", "panno", "voterid", "rationcardno", "passportno",
    "drivinglicenceno", "address", "photo", "photourl"
}

def redact(value):
    if isinstance(value, dict):
        return {
            k: ("[REDACTED]" if str(k).replace("_", "").lower() in SENSITIVE_KEYS else redact(v))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value

@app.after_request
def cors_headers(response):
    origin = request.headers.get("Origin", "").rstrip("/")
    if FRONTEND_ORIGIN and origin == FRONTEND_ORIGIN:
        response.headers["Access-Control-Allow-Origin"] = FRONTEND_ORIGIN
        response.headers["Vary"] = "Origin"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type, X-Access-Key"
        response.headers["Access-Control-Allow-Methods"] = "POST, OPTIONS"
    return response

@app.route("/send", methods=["POST", "OPTIONS"])
def send_request():
    if request.method == "OPTIONS":
        return ("", 204)

    if not ACCESS_KEY or request.headers.get("X-Access-Key") != ACCESS_KEY:
        return jsonify({"ok": False, "message": "Unauthorized"}), 401

    supplied = request.get_json(silent=True) or {}
    grp_code = str(supplied.get("GrpCode", "")).strip()
    col_code = str(supplied.get("ColCode", "")).strip()
    student_id = str(supplied.get("StudentId", "")).strip()

    if not all((grp_code, col_code, student_id)):
        return jsonify({"ok": False, "message": "GrpCode, ColCode and StudentId are required."}), 400

    # Restrict use to IDs explicitly authorized for testing.
    allowed_ids = {
        item.strip() for item in os.environ.get("AUTHORIZED_TEST_STUDENT_IDS", "").split(",")
        if item.strip()
    }
    if not allowed_ids or student_id not in allowed_ids:
        return jsonify({
            "ok": False,
            "message": "StudentId is not in AUTHORIZED_TEST_STUDENT_IDS. Add only test IDs you are authorized to assess."
        }), 403

    if not HALL_TICKET:
        return jsonify({"ok": False, "message": "Configure TEST_HALLTICKET_NO for the authorized test account."}), 400

    payload = {
        "GrpCode": grp_code, "ColCode": col_code, "CollegeId": "1",
        "StudentId": student_id, "HallTicketNo": HALL_TICKET,
        "Name": "", "Gender": "0", "DateOfBirth": "",
        "FatherName": "", "FatherOccupation": "",
        "MotherName": "", "MotherOccupation": "",
        "MotherTongue": "0", "Nationality": "0", "Religion": "0",
        "CasteCategory": "0", "Caste": "", "BloodGroupId": "0",
        "ProgramName": "", "AdmissionTypeId": "0", "Mobile": "",
        "StudentEmail": "", "StudMobile": "", "Mole1": "", "Mole2": "",
        "RationCardNo": "", "PassPortNo": "", "PANCardNo": "",
        "BankAccountNo": "", "VoterId": "", "Bank": "0", "BankBranch": "",
        "IFSCCode": "", "DrivingLicenceNo": "", "AadharNo": "",
        "FatherAadharNo": "", "MotherAadharNo": "", "NationalIdentityNo": "",
        "ChangeReason": "", "MotherMobile": "", "AnnIncome": 0.0,
        "FeeReimbursement": 0, "ScholarShip": 0, "Flag": "VIEW"
    }

    command = [
        "curl", "--silent", "--show-error", "--max-time", "25",
        "--request", "POST", ENDPOINT,
        "--header", "Content-Type: application/json",
        "--header", "X-Device-Type: Android",
        "--header", "Accept: application/json",
        "--data-binary", json.dumps(payload),
        "--write-out", "\n__HTTP_STATUS__:%{http_code}"
    ]
    if BEARER_TOKEN:
        command[1:1] = ["--header", f"Authorization: Bearer {BEARER_TOKEN}"]

    try:
        proc = subprocess.run(command, capture_output=True, text=True, timeout=30)
        output = proc.stdout
        marker = "\n__HTTP_STATUS__:"
        if marker in output:
            body, status_text = output.rsplit(marker, 1)
            status = int(status_text.strip() or 0)
        else:
            body, status = output, 0

        try:
            parsed = json.loads(body) if body else {}
            safe_body = redact(parsed)
        except json.JSONDecodeError:
            safe_body = {"response": "[Non-JSON response omitted]", "body_length": len(body)}

        return jsonify({
            "ok": 200 <= status < 300,
            "http_status": status,
            "curl_exit_code": proc.returncode,
            "response_redacted": safe_body,
            "stderr": proc.stderr[:1000]
        })
    except subprocess.TimeoutExpired:
        return jsonify({"ok": False, "message": "Upstream request timed out"}), 504
    except FileNotFoundError:
        return jsonify({"ok": False, "message": "curl is unavailable on the server"}), 500

@app.get("/")
def home():
    return send_from_directory("static", "index.html")

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "10000")))
