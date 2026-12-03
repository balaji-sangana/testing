
import os
import json
import hmac
import subprocess

from flask import Flask, request, jsonify, make_response

app = Flask(__name__)

# --------------------------------------------------
# Configuration
# --------------------------------------------------

API_URL = (
    "https://beessoftware.cloud/"
    "CoreAPI/CloudilyaMobileAPP/StudentPersonalDetalisDisplay"
)

ACCESS_KEY = os.environ.get("ACCESS_KEY", "")
BEARER_TOKEN = os.environ.get("CLOUDILYA_BEARER_TOKEN", "")
TEST_HALLTICKET_NO = os.environ.get("TEST_HALLTICKET_NO", "")

FRONTEND_ORIGIN = os.environ.get("FRONTEND_ORIGIN", "").rstrip("/")

AUTHORIZED_TEST_STUDENT_IDS = {
    item.strip()
    for item in os.environ.get(
        "AUTHORIZED_TEST_STUDENT_IDS", ""
    ).split(",")
    if item.strip()
}

# --------------------------------------------------
# CORS
# --------------------------------------------------

@app.after_request
def add_cors_headers(response):
    origin = request.headers.get("Origin", "").rstrip("/")

    if FRONTEND_ORIGIN and origin == FRONTEND_ORIGIN:
        response.headers["Access-Control-Allow-Origin"] = FRONTEND_ORIGIN
        response.headers["Vary"] = "Origin"
        response.headers["Access-Control-Allow-Headers"] = (
            "Content-Type, X-Access-Key"
        )
        response.headers["Access-Control-Allow-Methods"] = (
            "POST, OPTIONS"
        )

    return response


# --------------------------------------------------
# Helpers
# --------------------------------------------------

def mask_phone(value):
    if not value:
        return value

    digits = "".join(c for c in str(value) if c.isdigit())

    if len(digits) <= 4:
        return "XXXX"

    return "XXXXXX" + digits[-4:]


def mask_email(value):
    if not value or "@" not in str(value):
        return value

    username, domain = str(value).split("@", 1)

    return username[:1] + "****@" + domain


def mask_aadhaar(value):
    if not value:
        return value

    digits = "".join(c for c in str(value) if c.isdigit())

    if len(digits) < 4:
        return "XXXX XXXX"

    return "XXXX XXXX " + digits[-4:]


def redact_student_data(data):
    """
    Recursively mask sensitive information before returning
    API responses to the frontend.
    """

    if isinstance(data, list):
        return [redact_student_data(item) for item in data]

    if isinstance(data, dict):
        result = {}

        for key, value in data.items():
            normalized_key = key.lower()

            if normalized_key in {
                "studmobile",
                "mobile",
                "mothermobile",
                "phone",
                "phonenumber",
            }:
                result[key] = mask_phone(value)

            elif normalized_key in {
                "studentemail",
                "parentemail",
                "studentaltemail",
                "email",
            }:
                result[key] = mask_email(value)

            elif normalized_key in {
                "aadharno",
                "fatheraadharno",
                "motheraadharno",
                "aadhaar",
                "aadhaarnumber",
            }:
                result[key] = mask_aadhaar(value)

            elif normalized_key in {
                "bankaccountno",
                "pancardno",
                "passportno",
                "passportnumber",
                "voterid",
                "drivinglicenceno",
                "nationalidentityno",
                "rationcardno",
            }:
                result[key] = (
                    "Present (masked)" if value else value
                )

            else:
                result[key] = redact_student_data(value)

        return result

    return data


# --------------------------------------------------
# Health check
# --------------------------------------------------

@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "status": "running",
        "service": "Cloudilya API Tester"
    })


# --------------------------------------------------
# API endpoint
# --------------------------------------------------

@app.route("/send", methods=["POST", "OPTIONS"])
def send_request():

    # Handle browser CORS preflight.
    if request.method == "OPTIONS":
        return make_response("", 204)

    # Verify required server configuration.
    if not ACCESS_KEY:
        return jsonify({
            "error": "Server access key is not configured."
        }), 500

    if not TEST_HALLTICKET_NO:
        return jsonify({
            "error": "Test hall ticket is not configured."
        }), 500

    if not AUTHORIZED_TEST_STUDENT_IDS:
        return jsonify({
            "error": "Authorized test student IDs are not configured."
        }), 500

    # Verify access key.
    supplied_key = request.headers.get("X-Access-Key", "")

    if not hmac.compare_digest(supplied_key, ACCESS_KEY):
        return jsonify({
            "error": "Unauthorized. Invalid access key."
        }), 401

    # Parse input.
    incoming = request.get_json(silent=True)

    if not isinstance(incoming, dict):
        return jsonify({
            "error": "Invalid JSON request."
        }), 400

    grp_code = incoming.get("GrpCode")
    col_code = incoming.get("ColCode")
    student_id = incoming.get("StudentId")

    if not grp_code or not col_code or student_id is None:
        return jsonify({
            "error": "GrpCode, ColCode and StudentId are required."
        }), 400

    try:
        student_id = str(int(student_id))
    except (TypeError, ValueError):
        return jsonify({
            "error": "StudentId must be a valid integer."
        }), 400

    # Enforce explicit test-account allowlist.
    if student_id not in AUTHORIZED_TEST_STUDENT_IDS:
        return jsonify({
            "error": "This Student ID is not authorized for testing."
        }), 403

    # Construct a fixed API payload.
    # Only the configured authorized test account can be used.
    payload = {
        "GrpCode": str(grp_code),
        "ColCode": str(col_code),
        "CollegeId": 1,
        "StudentId": int(student_id),
        "HallTicketNo": TEST_HALLTICKET_NO,
        "Flag": "VIEW"
    }

    headers = [
        "Content-Type: application/json",
        "X-Device-Type: Android",
        "User-Agent: Dart/3.13 (dart:io)"
    ]

    if BEARER_TOKEN:
        headers.append(
            "Authorization: Bearer " + BEARER_TOKEN
        )

    command = [
        "curl",
        "--silent",
        "--show-error",
        "--connect-timeout", "10",
        "--max-time", "30",
        "--request", "POST",
        "--url", API_URL,
        "--write-out", "\n__HTTP_STATUS__:%{http_code}"
    ]

    for header in headers:
        command.extend(["--header", header])

    command.extend([
        "--data-binary", "@-"
    ])

    try:
        result = subprocess.run(
            command,
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            timeout=35,
            check=False
        )

        if result.returncode != 0:
            app.logger.warning(
                "Upstream curl failed with exit code %s",
                result.returncode
            )

            return jsonify({
                "error": "Unable to connect to the upstream API."
            }), 502

        output = result.stdout

        marker = "\n__HTTP_STATUS__:"

        if marker not in output:
            return jsonify({
                "error": "Invalid response from upstream API."
            }), 502

        response_body, status_text = output.rsplit(marker, 1)

        try:
            upstream_status = int(status_text.strip())
        except ValueError:
            return jsonify({
                "error": "Unable to determine upstream HTTP status."
            }), 502

        try:
            api_response_json = json.loads(response_body)
        except json.JSONDecodeError:
            return jsonify({
                "error": "Upstream API returned a non-JSON response.",
                "upstream_status": upstream_status
            }), 502

        # Mask personal information before returning data.
        safe_response = redact_student_data(api_response_json)

        if upstream_status < 200 or upstream_status >= 300:
            return jsonify({
                "success": False,
                "upstream_status": upstream_status,
                "response": safe_response
            }), 502

        return jsonify({
            "success": True,
            "upstream_status": upstream_status,
            "response": safe_response
        }), 200

    except subprocess.TimeoutExpired:
        return jsonify({
            "error": "Upstream API request timed out."
        }), 504

    except Exception:
        app.logger.exception("Unexpected API tester error")

        return jsonify({
            "error": "An unexpected server error occurred."
        }), 500


# --------------------------------------------------
# Local development
# --------------------------------------------------

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000)),
        debug=False
    )
