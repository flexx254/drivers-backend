import os
import re
import random
import bcrypt
import cloudinary
import cloudinary.uploader
from datetime import datetime, timedelta, date, timezone
from zoneinfo import ZoneInfo
from io import BytesIO
import logging
import json
import threading
import time

from flask import Flask, request, jsonify
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.datastructures import FileStorage
from dotenv import load_dotenv
from google import genai

# Supabase
from supabase import create_client, Client

# Pillow
from PIL import Image, ImageOps

# JWT
from flask_jwt_extended import (
    JWTManager,
    create_access_token,
    jwt_required,
    get_jwt_identity
)

from mailjet_rest import Client as MailjetClient


# -----------------------------
# TIMEZONE
# -----------------------------

KENYA_TZ = ZoneInfo("Africa/Nairobi")


# -----------------------------
# LOAD ENVIRONMENT VARIABLES
# -----------------------------

load_dotenv()

DEVICE_SECRET = os.environ.get("MACRO_DEVICE_SECRET")

if not DEVICE_SECRET:
    raise RuntimeError(
        "MACRO_DEVICE_SECRET missing from environment variables"
    )


# -----------------------------
# LOGGING
# -----------------------------

logging.basicConfig(level=logging.INFO)

logger = logging.getLogger(__name__)


# -----------------------------
# MAILJET CONFIGURATION
# -----------------------------

MAILJET_API_KEY = os.getenv("MAILJET_API_KEY")
MAILJET_SECRET_KEY = os.getenv("MAILJET_SECRET_KEY")

mailjet = None

if MAILJET_API_KEY and MAILJET_SECRET_KEY:

    mailjet = MailjetClient(
        auth=(MAILJET_API_KEY, MAILJET_SECRET_KEY),
        version="v3.1"
    )


def send_mailjet_html(to_email: str, subject: str, html: str) -> bool:

    try:

        if mailjet is None:
            logger.warning(
                "Mailjet not configured. Email skipped."
            )
            return False

        sender_email = os.getenv("MAILJET_SENDER_EMAIL")

        sender_name = os.getenv(
            "MAILJET_SENDER_NAME",
            "Strategic Drivers"
        )

        if not sender_email:
            raise RuntimeError(
                "Mailjet sender email missing"
            )

        data = {
            "Messages": [
                {
                    "From": {
                        "Email": sender_email,
                        "Name": sender_name
                    },
                    "To": [
                        {
                            "Email": to_email
                        }
                    ],
                    "Subject": subject,
                    "HTMLPart": html
                }
            ]
        }

        result = mailjet.send.create(data=data)

        if result.status_code not in (200, 201):

            logger.error(
                "Mailjet send failed: %s",
                result.json()
            )

            return False

        return True

    except Exception as e:

        logger.exception(
            "Mailjet send error: %s",
            str(e)
        )

        return False


# -----------------------------
# DATE VALIDATION
# -----------------------------

def validate_date(date_str):

    try:

        datetime.strptime(
            date_str,
            "%Y-%m-%d"
        )

        return True

    except (ValueError, TypeError):

        return False


def parse_date(date_str: str):

    try:

        return datetime.strptime(
            date_str,
            "%Y-%m-%d"
        ).date()

    except (ValueError, TypeError):

        return None


# -----------------------------
# PASSWORD HASHING
# -----------------------------

def hash_password(password: str) -> str:

    if not isinstance(password, str) or not password:
        raise ValueError(
            "Invalid password"
        )

    password_bytes = password.encode("utf-8")

    # Standard bcrypt supports a maximum of 72 bytes.
    if len(password_bytes) > 72:
        raise ValueError(
            "Password exceeds bcrypt's 72-byte limit"
        )

    hashed = bcrypt.hashpw(
        password_bytes,
        bcrypt.gensalt(rounds=12)
    )

    return hashed.decode("utf-8")


# -----------------------------
# LOGIN SECURITY CONFIGURATION
# -----------------------------

# Dummy bcrypt hash.
# Generated once per application worker.
# Used to reduce timing differences during login.

D4D_DUMMY_PASSWORD_HASH = bcrypt.hashpw(
    b"D4D-dummy-password",
    bcrypt.gensalt(rounds=12)
)


# Validate standard bcrypt hash formats.

BCRYPT_HASH_PATTERN = re.compile(
    r"^\$2[aby]\$(0[4-9]|[12][0-9]|3[01])\$[./A-Za-z0-9]{53}$"
)


# -----------------------------
# FLASK APPLICATION
# -----------------------------

app = Flask(__name__)


# -----------------------------
# APP CONFIGURATION
# -----------------------------

# Preserve image upload functionality.
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024

# Flask secret key.
app.config["SECRET_KEY"] = os.getenv(
    "FLASK_SECRET_KEY"
)

if not app.config["SECRET_KEY"]:

    raise RuntimeError(
        "FLASK_SECRET_KEY missing from environment variables"
    )


# -----------------------------
# JWT CONFIGURATION
# -----------------------------

app.config["JWT_SECRET_KEY"] = os.getenv(
    "JWT_SECRET_KEY"
)

app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(
    hours=12
)

if not app.config["JWT_SECRET_KEY"]:

    raise RuntimeError(
        "JWT_SECRET_KEY missing from environment variables"
    )


jwt = JWTManager(app)


# -----------------------------
# CORS CONFIGURATION
# -----------------------------

# Preserving your existing CORS behaviour for now.
# We will restrict allowed origins after verifying
# all D4D frontend domains and API requests.

CORS(app)


# -----------------------------
# RATE LIMITER
# -----------------------------

# Only ONE limiter instance.
# Retains your existing in-memory storage.

limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=[
        "200 per day",
        "10 per minute"
    ],
    storage_uri="memory://"
)


# -----------------------------
# SUPABASE CONFIGURATION
# -----------------------------

SUPABASE_URL = os.getenv("SUPABASE_URL")

SUPABASE_SECRET_KEY = os.getenv("SUPABASE_SECRET_KEY")
SUPABASE_KEY = os.getenv("SUPABASE_KEY")

# Prefer Secret key; fall back to existing key
ACTIVE_SUPABASE_KEY = SUPABASE_SECRET_KEY or SUPABASE_KEY

if not SUPABASE_URL or not ACTIVE_SUPABASE_KEY:

    logger.warning(
        "Supabase URL or API key missing from environment variables."
    )


# Create Supabase client.

supabase: Client = None

try:

    if SUPABASE_URL and ACTIVE_SUPABASE_KEY:

        supabase = create_client(
            SUPABASE_URL,
            ACTIVE_SUPABASE_KEY
        )

except Exception as e:

    logger.exception(
        "Failed to create Supabase client: %s",
        str(e)
)

# -----------------------------
# GEMINI CONFIGURATION
# -----------------------------

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")

if not GEMINI_API_KEY:

    raise RuntimeError(
        "GEMINI_API_KEY missing from environment variables"
    )

client = genai.Client(
    api_key=GEMINI_API_KEY
)


# -----------------------------
# CLOUDINARY CONFIGURATION
# -----------------------------

cloudinary.config(
    cloud_name=os.getenv("CLOUDINARY_CLOUD_NAME"),
    api_key=os.getenv("CLOUDINARY_API_KEY"),
    api_secret=os.getenv("CLOUDINARY_API_SECRET")
)


# -----------------------------
# ALLOWED FILES
# -----------------------------

ALLOWED_EXT = {
    "jpg",
    "jpeg",
    "png"
}

ALLOWED_MIME = {
    "image/png",
    "image/jpeg"
}


def allowed_file(file: FileStorage):

    if not file or not getattr(file, "filename", None):
        return False

    ext = file.filename.rsplit(".", 1)[-1].lower()

    if ext not in ALLOWED_EXT:
        return False

    if file.mimetype not in ALLOWED_MIME:
        return False

    try:
        file.stream.seek(0)

        with Image.open(file.stream) as img:

            if img.format not in ("JPEG", "PNG"):
                return False

            # Reject images exceeding 20 megapixels
            if img.width * img.height > 20_000_000:
                return False

            img.verify()

        file.stream.seek(0)

        return True

    except Exception:
        return False
# -----------------------------
# REGEX VALIDATIONS
# -----------------------------

PHONE_REGEX = re.compile(
    r"^\+2547\d{8}$"
)

PLATE_REGEX = re.compile(
    r"^[A-Z]{1,3}\d{3,4}[A-Z]?$"
)


def normalize_plate(plate: str) -> str:

    return plate.replace(" ", "").upper()


def valid_plate(plate: str) -> bool:

    return bool(
        PLATE_REGEX.fullmatch(plate)
    )


def normalize_phone(number: str):

    number = number.strip().replace(" ", "").replace("+", "")

    if number.startswith("0") and len(number) == 10:

        return "254" + number[1:]

    elif number.startswith("7") and len(number) == 9:

        return "254" + number

    elif number.startswith("254") and len(number) == 12:

        return number

    return number


# -----------------------------
# PASSWORD STRENGTH VALIDATION
# -----------------------------

def check_password_strength(password):

    if not isinstance(password, str):
        return False, "Invalid password."

    if len(password) < 8:
        return False, "Password must be at least 8 characters."

    if len(password.encode("utf-8")) > 72:
        return False, "Password is too long."

    if not re.search(r"[A-Z]", password):
        return False, "Add at least one uppercase letter."

    if not re.search(r"[a-z]", password):
        return False, "Add at least one lowercase letter."

    if not re.search(r"[0-9]", password):
        return False, "Add at least one number."

    if not re.search(
        r"[!@#$%^&*(),.?\":{}|<>]",
        password
    ):
        return False, "Add at least one special character."

    return True, "Strong."


# -----------------------------
# DRIVER ID GENERATION
# -----------------------------

def generate_driver_id():

    return f"{random.randint(100000, 999999)}"


# -----------------------------
# IMAGE RESIZE FUNCTION
# -----------------------------


def resize_image(
    file: FileStorage,
    max_size=(1024, 1024)
):
    try:
        file.stream.seek(0)

        with Image.open(file.stream) as img:

            # Correct image orientation
            img = ImageOps.exif_transpose(img)

            # Load image data
            img.load()

            # Resize while preserving aspect ratio
            img.thumbnail(max_size, Image.Resampling.LANCZOS)

            # Convert to RGB for JPEG compatibility
            if img.mode != "RGB":
                img = img.convert("RGB")

            # Save optimized JPEG
            buffer = BytesIO()

            img.save(
                buffer,
                format="JPEG",
                quality=85,
                optimize=True
            )

            buffer.seek(0)

            return buffer

    except Exception:
        logger.exception("Image resizing failed")
        raise ValueError("Invalid or unsupported image")

# -----------------------------
# HEARTBEAT ROUTE
# -----------------------------

@app.route("/", methods=["GET"])
def index():

    return jsonify({
        "status": "ok",
        "message": "drivers-backend running"
    }), 200

# ==========================================================
# ROUTE: REGISTER NAME ONLY (TABLE: dere)
# ==========================================================

@app.route("/register", methods=["POST"])
def register():

    # =========================
    # REQUEST VALIDATION
    # =========================

    if not request.is_json:
        return jsonify({
            "success": False,
            "error": "Content-Type must be application/json"
        }), 415

    try:
        data = request.get_json(silent=True)

    except Exception:
        data = None

    if not isinstance(data, dict):
        return jsonify({
            "success": False,
            "error": "Invalid JSON body"
        }), 400

    # =========================
    # FIELD TYPE VALIDATION
    # =========================

    fields = [
        "name",
        "email",
        "phone_number",
        "sacco",
        "password",
        "confirm"
    ]

    for field in fields:
        if field not in data or not isinstance(data[field], str):
            return jsonify({
                "success": False,
                "error": f"Invalid or missing {field} field"
            }), 400

    # =========================
    # NORMALIZE INPUT
    # =========================

    name = data["name"].strip()
    email = data["email"].strip().lower()
    phone = data["phone_number"].strip()
    sacco = data["sacco"].strip()

    password = data["password"]
    confirm = data["confirm"]

    # =========================
    # REQUIRED FIELDS
    # =========================

    if not name:
        return jsonify({
            "success": False,
            "error": "Name is required"
        }), 400

    if not email:
        return jsonify({
            "success": False,
            "error": "Email is required"
        }), 400

    if not phone:
        return jsonify({
            "success": False,
            "error": "Phone number is required"
        }), 400

    if not sacco:
        return jsonify({
            "success": False,
            "error": "Sacco is required"
        }), 400

    if not password:
        return jsonify({
            "success": False,
            "error": "Password is required"
        }), 400

    if not confirm:
        return jsonify({
            "success": False,
            "error": "Confirm password is required"
        }), 400

    # =========================
    # FIELD LENGTH VALIDATION
    # =========================

    if len(name) > 100:
        return jsonify({
            "success": False,
            "error": "Name cannot exceed 100 characters"
        }), 400

    if len(email) > 254:
        return jsonify({
            "success": False,
            "error": "Email cannot exceed 254 characters"
        }), 400

    if len(phone) != 13:
        return jsonify({
            "success": False,
            "error": "Invalid phone number length"
        }), 400

    if len(sacco) > 100:
        return jsonify({
            "success": False,
            "error": "Sacco name cannot exceed 100 characters"
        }), 400

    # =========================
    # EMAIL FORMAT
    # =========================

    if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
        return jsonify({
            "success": False,
            "error": "Invalid email address"
        }), 400

    # =========================
    # PHONE FORMAT
    # =========================

    if not re.match(r"^\+254\d{9}$", phone):
        return jsonify({
            "success": False,
            "error": "Phone must be in +254XXXXXXXXX format"
        }), 400

    # =========================
    # PASSWORD VALIDATION
    # =========================

    if password != confirm:
        return jsonify({
            "success": False,
            "error": "Passwords do not match"
        }), 400

    if len(password.encode("utf-8")) > 72:
        return jsonify({
            "success": False,
            "error": "Password exceeds the maximum supported length"
        }), 400

    ok, msg = check_password_strength(password)

    if not ok:
        return jsonify({
            "success": False,
            "error": msg
        }), 400

    # =========================
    # HASH PASSWORD
    # =========================

    try:
        hashed = bcrypt.hashpw(
            password.encode("utf-8"),
            bcrypt.gensalt()
        ).decode("utf-8")

    except Exception:
        logger.exception("Password hashing failed")

        return jsonify({
            "success": False,
            "error": "Server error hashing password"
        }), 500

    # =========================
    # DATABASE CLIENT CHECK
    # =========================

    if supabase is None:
        logger.error("Supabase client is unavailable")

        return jsonify({
            "success": False,
            "error": "Database service unavailable"
        }), 500

    # =========================
    # INSERT INTO DERE
    # =========================

    try:
        response = supabase.table("dere").insert({
            "full_name": name,
            "email": email,
            "password": hashed,
            "phone_number": phone,
            "sacco": sacco
        }).execute()

        resp_error = getattr(response, "error", None)

        if resp_error:
            logger.error("Supabase insert error: %s", resp_error)

            return jsonify({
                "success": False,
                "error": "Database insert failed"
            }), 500

        return jsonify({
            "success": True,
            "message": "Registration successful. Check your email to continue."
        }), 200

    except Exception:
        logger.exception("Unexpected Supabase registration error")

        return jsonify({
            "success": False,
            "error": "Internal server error during registration"
        }), 500
# ============================================================
# ROUTE: SEND CONTINUE REGISTRATION EMAIL
# ============================================================
@app.route("/continue-reg", methods=["POST"])
def continue_reg():
    if supabase is None:
        return jsonify({"success": False, "error": "Database client missing"}), 500

    try:
        data = request.get_json(force=True, silent=False) or {}
    except Exception:
        return jsonify({"success": False, "error": "Invalid JSON body"}), 400

    email = (data.get("email") or "").strip().lower()
    if not email:
        return jsonify({"success": False, "error": "Email is required"}), 400

    # 1️⃣ FIND USER
    try:
        lookup = (
            supabase
            .table("dere")
            .select("email")
            .eq("email", email)
            .single()
            .execute()
        )
    except Exception:
        return jsonify({"success": False, "error": "Database lookup failed"}), 500

    if not lookup.data:
        return jsonify({"success": False, "error": "Email not found"}), 404

    # 2️⃣ CREATE TOKEN
    token = f"{random.randint(10000000, 99999999)}"

    # 3️⃣ SAVE TOKEN
    try:
        supabase.table("dere").update({
            "continue_token": token
        }).eq("email", email).execute()
    except Exception:
        return jsonify({"success": False, "error": "Database update failed"}), 500

    # 4️⃣ EMAIL CONTENT
    continue_url = (
        "https://flexx254.github.io/drivers-frontend/"
        f"continue-form.html?token={token}"
    )

    html = f"""
    <div style="font-family:Arial,sans-serif;max-width:520px;margin:auto">
        <h2 style="color:#1b8f2a">Continue Registration</h2>
        <p>Hello,</p>
        <p>Click the button below to continue your registration:</p>

        <p style="text-align:center;margin:30px 0">
            <a href="{continue_url}"
               style="background:#1b8f2a;color:#fff;padding:14px 22px;
               text-decoration:none;border-radius:6px;display:inline-block">
               Continue Registration
            </a>
        </p>

        <p style="font-size:12px;color:#666">
            If you did not request this, please ignore this email.
        </p>
    </div>
    """

    # 5️⃣ SEND EMAIL (GMAIL SMTP)
    sent = send_mailjet_html(
        email,
        "Continue Your Registration",
        html
    )

    if not sent:
        return jsonify({"success": False, "error": "Failed to send email"}), 500

    # 6️⃣ SUCCESS
    return jsonify({
        "success": True,
        "message": "Email sent. Check your inbox to continue registration.",
        "token": token
    }), 200







@app.route("/upload-documents", methods=["POST"])
@jwt_required()  # require JWT authentication
def upload_documents():
    try:
        # -----------------------------
        # 1. Get current user from JWT
        # -----------------------------
        email = get_jwt_identity()
        if not email:
            return jsonify({"success": False, "error": "Unauthorized"}), 401

        # -----------------------------
        # 2. Get form fields
        # -----------------------------
        id_number = request.form.get("id_number")
        license_exp = request.form.get("license_expiry")
        psv_exp = request.form.get("psv_badge_expiry")
        gc_exp = request.form.get("good_conduct_expiry")

        # -----------------------------
        # 3. Get uploaded files
        # -----------------------------
        profile_file = request.files.get("profile_pic")
        license_file = request.files.get("license")
        psv_file = request.files.get("psv_badge")
        good_conduct_file = request.files.get("good_conduct")

        # -----------------------------
        # 4. Helper: upload & resize
        # -----------------------------
        def process_file(file, folder):
            if not file:
                return None
            if not allowed_file(file):
                raise ValueError(f"Invalid file format for {file.filename}. Allowed: JPG/PNG")
            resized = resize_image(file)
            uploaded = cloudinary.uploader.upload(resized, folder=folder)
            return uploaded.get("secure_url")

        # -----------------------------
        # 5. Upload files
        # -----------------------------
        profile_url = process_file(profile_file, "driver_profile") if profile_file else None
        license_url = process_file(license_file, "driver_docs") if license_file else None
        psv_url = process_file(psv_file, "driver_docs") if psv_file else None
        gc_url = process_file(good_conduct_file, "driver_docs") if good_conduct_file else None

        # -----------------------------
        # 6. Build update data
        # -----------------------------
        update_data = {}
        if id_number: update_data["id_number"] = id_number
        if license_exp: update_data["license_expiry"] = license_exp
        if psv_exp: update_data["psv_badge_expiry"] = psv_exp
        if gc_exp: update_data["good_conduct_expiry"] = gc_exp
        if profile_url: update_data["profile_pic_url"] = profile_url
        if license_url: update_data["license_url"] = license_url
        if psv_url: update_data["psv_badge_url"] = psv_url
        if gc_url: update_data["good_conduct_url"] = gc_url

        if not update_data:
            return jsonify({"success": False, "error": "No data or files to update"}), 400

        # -----------------------------
        # 7. Save to database
        # -----------------------------
        response = supabase.table("dere").update(update_data).eq("email", email).execute()
        if getattr(response, "error", None):
            return jsonify({"success": False, "error": str(response.error)}), 500

        return jsonify({
            "success": True,
            "message": "Documents uploaded successfully.",
            "updated_fields": list(update_data.keys())
        }), 200

    except ValueError as ve:
        return jsonify({"success": False, "error": str(ve)}), 400
    except Exception as e:
        logger.exception("Document upload error: %s", str(e))
        return jsonify({"success": False, "error": "Server error"}), 500


    

# ============================================================
# ROUTE: UPDATE DRIVING LICENSE (JWT SECURE)
# ============================================================
@app.route("/update-driving-license", methods=["POST"])
@jwt_required()
def update_driving_license():
    try:
        # -----------------------------
        # 1. Get email from JWT
        # -----------------------------
        email = get_jwt_identity()
        if not email:
            return jsonify({"success": False, "error": "Unauthorized"}), 401

        # -----------------------------
        # 2. Get form data
        # -----------------------------
        license_expiry = request.form.get("license_expiry", "").strip()
        
        # Validate expiry date
        if license_expiry:
            try:
                datetime.strptime(license_expiry, "%Y-%m-%d")
            except ValueError:
                return jsonify({
                    "success": False,
                    "error": "Invalid licence expiry date. Use YYYY-MM-DD."
                }), 400

        file = request.files.get("license")

        if not file:
            return jsonify({"success": False, "error": "No file uploaded"}), 400

        if not allowed_file(file):
            return jsonify({"success": False, "error": "Invalid file format. Use JPG or PNG"}), 400

        # -----------------------------
        # 3. Resize & upload
        # -----------------------------
        try:
            resized_buffer = resize_image(file)
            upload_resp = cloudinary.uploader.upload(
                resized_buffer,
                folder="driver_docs"
            )
            license_url = upload_resp.get("secure_url")
        except Exception as e:
            logger.exception("Driving license upload error: %s", e)
            return jsonify({"success": False, "error": "File upload failed"}), 500

        if not license_url:
            return jsonify({"success": False, "error": "Cloudinary did not return a URL"}), 500

        # -----------------------------
        # 4. Save to Supabase
        # -----------------------------
        update_data = {
            "license_url": license_url
        }

        if license_expiry:
            update_data["license_expiry"] = license_expiry

        update_resp = supabase.table("dere")\
            .update(update_data)\
            .eq("email", email)\
            .execute()

        if getattr(update_resp, "error", None):
            return jsonify({"success": False, "error": "Database update failed"}), 500

        # -----------------------------
        # 5. SUCCESS
        # -----------------------------
        return jsonify({
            "success": True,
            "license_url": license_url,
            "message": "Driving license uploaded successfully."
        }), 200

    except Exception as e:
        logger.exception("Driving license update error: %s", str(e))
        return jsonify({"success": False, "error": "Server error"}), 500
# ============================================================
# ROUTE: UPDATE NUMBER PLATE (JWT SECURE)
# ============================================================
@app.route("/update-number-plate", methods=["POST"])
@jwt_required()
def update_number_plate():
    try:
        # -----------------------------
        # 1. Get email from JWT
        # -----------------------------
        email = get_jwt_identity()

        if not email:
            return jsonify({
                "success": False,
                "error": "Unauthorized"
            }), 401

        # -----------------------------
        # 2. Check database connection
        # -----------------------------
        if supabase is None:
            return jsonify({
                "success": False,
                "error": "Database service unavailable"
            }), 500

        # -----------------------------
        # 3. Get number plate from request
        # -----------------------------
        plate = request.form.get("number_plate", "").strip()

        if not plate:
            return jsonify({
                "success": False,
                "error": "Number plate is required"
            }), 400

        # Normalize input
        normalized = normalize_plate(plate)

        # -----------------------------
        # 4. Verify account exists in DERE
        # -----------------------------
        account = (
            supabase.table("dere")
            .select("email")
            .eq("email", email)
            .limit(1)
            .execute()
        )

        if not account.data:
            return jsonify({
                "success": False,
                "error": "Account not found"
            }), 404

        # -----------------------------
        # 5. HANDLE NO CAR (NONE)
        # -----------------------------
        if normalized == "NONE":

            # Check whether this account is an owner
            owner = (
                supabase.table("owner")
                .select("email")
                .eq("email", email)
                .limit(1)
                .execute()
            )

            if owner.data:
                return jsonify({
                    "success": False,
                    "error": "Owners must provide a valid number plate"
                }), 403

            # Save NONE for driver
            update_resp = (
                supabase.table("dere")
                .update({"number_plate": "NONE"})
                .eq("email", email)
                .execute()
            )

            if not update_resp.data:
                return jsonify({
                    "success": False,
                    "error": "Unable to update number plate"
                }), 500

            return jsonify({
                "success": True,
                "number_plate": "NONE",
                "message": "Car availability saved successfully"
            }), 200

        # -----------------------------
        # 6. VALIDATE ACTUAL NUMBER PLATE
        # -----------------------------
        if not valid_plate(normalized):
            return jsonify({
                "success": False,
                "error": "Invalid number plate format"
            }), 400

        # -----------------------------
        # 7. CHECK DUPLICATE NUMBER PLATE
        #    Across shared DERE table
        # -----------------------------
        duplicate = (
            supabase.table("dere")
            .select("email")
            .eq("number_plate", normalized)
            .neq("email", email)
            .limit(1)
            .execute()
        )

        if duplicate.data:
            return jsonify({
                "success": False,
                "error": "Number plate already exists"
            }), 409

        # -----------------------------
        # 8. UPDATE NUMBER PLATE
        # -----------------------------
        update_resp = (
            supabase.table("dere")
            .update({"number_plate": normalized})
            .eq("email", email)
            .execute()
        )

        if not update_resp.data:
            return jsonify({
                "success": False,
                "error": "Unable to update number plate"
            }), 500

        return jsonify({
            "success": True,
            "number_plate": normalized
        }), 200

    except Exception:
        logger.exception("Number plate update error")

        return jsonify({
            "success": False,
            "error": "Server error while updating number plate"
        }), 500

@app.route("/update-id", methods=["POST"])
@jwt_required()
def update_id():
    try:
        # 1. Get authenticated user's email
        email = get_jwt_identity()

        if not email:
            return jsonify({
                "success": False,
                "error": "Unauthorized"
            }), 401

        # 2. Validate ID number
        id_number = request.form.get("id_number", "").strip()

        if not id_number:
            return jsonify({
                "success": False,
                "error": "ID number is required"
            }), 400

        if not id_number.isdigit() or len(id_number) not in (8, 9):
            return jsonify({
                "success": False,
                "error": "Enter a valid 8-digit National ID or 9-digit Maisha Namba"
            }), 400

        # 3. Check whether ID belongs to another account
        existing = (
            supabase
            .table("dere")
            .select("email")
            .eq("id_number", id_number)
            .neq("email", email)
            .limit(1)
            .execute()
        )

        if existing.data:
            return jsonify({
                "success": False,
                "error": "This ID number is already registered"
            }), 409

        # 4. Update authenticated user's record
        update_resp = (
            supabase
            .table("dere")
            .update({"id_number": id_number})
            .eq("email", email)
            .execute()
        )

        if not update_resp.data:
            return jsonify({
                "success": False,
                "error": "Unable to update ID number. User record not found."
            }), 404

        # 5. Success
        return jsonify({
            "success": True,
            "message": "ID number saved successfully."
        }), 200

    except Exception:
        logger.exception("ID update error")

        return jsonify({
            "success": False,
            "error": "An unexpected error occurred while saving your ID number."
        }), 500

# ============================================================
# ROUTE: UPDATE PROFILE PICTURE (JWT SECURE)
# ============================================================
@app.route("/update-profile-picture", methods=["POST"])
@jwt_required()
def update_profile_picture():
    try:
        # -----------------------------
        # 1. Get email from JWT
        # -----------------------------
        email = get_jwt_identity()
        if not email:
            return jsonify({"success": False, "error": "Unauthorized"}), 401

        # -----------------------------
        # 2. Get uploaded file
        # -----------------------------
        file = request.files.get("profile_picture")
        if not file:
            return jsonify({"success": False, "error": "No image uploaded"}), 400

        # Validate file
        if not allowed_file(file):
            return jsonify({"success": False, "error": "Invalid image format. Use JPG or PNG."}), 400

        # -----------------------------
        # 3. Resize image using Pillow
        # -----------------------------
        try:
            resized_buffer = resize_image(file)
        except Exception as e:
            return jsonify({"success": False, "error": f"Image processing failed: {str(e)}"}), 500

        # -----------------------------
        # 4. Upload to Cloudinary
        # -----------------------------
        try:
            upload_resp = cloudinary.uploader.upload(
                resized_buffer,
                folder="driver_profile"
            )
            image_url = upload_resp.get("secure_url")
        except Exception as e:
            logger.exception("Cloudinary upload error: %s", str(e))
            return jsonify({"success": False, "error": "Failed to upload image"}), 500

        if not image_url:
            return jsonify({"success": False, "error": "Cloudinary did not return a URL"}), 500

        # -----------------------------
        # 5. Save URL to Supabase
        # -----------------------------
        update_resp = supabase.table("dere")\
            .update({"profile_pic_url": image_url})\
            .eq("email", email)\
            .execute()

        if getattr(update_resp, "error", None):
            return jsonify({"success": False, "error": "Database update failed"}), 500

        # -----------------------------
        # 6. SUCCESS
        # -----------------------------
        return jsonify({
            "success": True,
            "profile_pic_url": image_url,
            "message": "Profile picture uploaded successfully."
        }), 200

    except Exception as e:
        logger.exception("Profile picture update error: %s", str(e))
        return jsonify({"success": False, "error": "Server error"}), 500




# ============================================================
# ROUTE: UPDATE PSV BADGE (JWT SECURE)
# ============================================================
@app.route("/update-psv-badge", methods=["POST"])
@jwt_required()
def update_psv_badge():
    try:
        # -----------------------------
        # 1. Get user email from JWT
        # -----------------------------
        email = get_jwt_identity()
        if not email:
            return jsonify({"success": False, "error": "Unauthorized"}), 401

        # -----------------------------
        # 2. Get file and expiry date
        # -----------------------------
        file = request.files.get("psv_badge")
        psv_expiry = request.form.get("psv_badge_expiry", "").strip()

        if not file:
            return jsonify({"success": False, "error": "No file uploaded"}), 400

        # -----------------------------
        # 3. Validate expiry date
        # -----------------------------
        if not psv_expiry:
            return jsonify({
                "success": False,
                "error": "PSV badge expiry date is required"
            }), 400

        try:
            datetime.strptime(psv_expiry, "%Y-%m-%d")
        except ValueError:
            return jsonify({
                "success": False,
                "error": "Invalid PSV badge expiry date. Use YYYY-MM-DD."
            }), 400

        # -----------------------------
        # 4. Validate uploaded file
        # -----------------------------
        if not allowed_file(file):
            return jsonify({"success": False, "error": "Invalid file format. Use JPG or PNG"}), 400

        # -----------------------------
        # 5. Resize & upload
        # -----------------------------
        try:
            resized_buffer = resize_image(file)
            upload_resp = cloudinary.uploader.upload(
                resized_buffer,
                folder="driver_docs"
            )
            psv_url = upload_resp.get("secure_url")

        except Exception as e:
            logger.exception("PSV badge processing/upload error: %s", e)
            return jsonify({"success": False, "error": "File upload failed"}), 500

        if not psv_url:
            return jsonify({"success": False, "error": "Cloudinary did not return a URL"}), 500

        # -----------------------------
        # 6. Save to Supabase
        # -----------------------------
        update_resp = supabase.table("dere").update({
            "psv_badge_url": psv_url,
            "psv_badge_expiry": psv_expiry
        }).eq("email", email).execute()

        if getattr(update_resp, "error", None):
            return jsonify({"success": False, "error": "Database update failed"}), 500

        # -----------------------------
        # 7. SUCCESS
        # -----------------------------
        return jsonify({
            "success": True,
            "psv_badge_url": psv_url,
            "message": "PSV badge uploaded successfully."
        }), 200

    except Exception as e:
        logger.exception("PSV badge upload error: %s", e)
        return jsonify({"success": False, "error": "Server error"}), 500



# ============================================================
# ROUTE: UPDATE GOOD CONDUCT CERTIFICATE (JWT SECURE)
# ============================================================
@app.route("/update-good-conduct", methods=["POST"])
@jwt_required()
def update_good_conduct():
    try:
        # -----------------------------
        # 1. Get user email from JWT
        # -----------------------------
        email = get_jwt_identity()
        if not email:
            return jsonify({"success": False, "error": "Unauthorized"}), 401

        # -----------------------------
        # 2. Get file and expiry date
        # -----------------------------
        file = request.files.get("good_conduct")
        gc_expiry = request.form.get("good_conduct_expiry", "").strip()

        if not file:
            return jsonify({"success": False, "error": "No file uploaded"}), 400

        # -----------------------------
        # 3. Validate expiry date
        # -----------------------------
        if not gc_expiry:
            return jsonify({
                "success": False,
                "error": "Good conduct certificate expiry date is required"
            }), 400

        try:
            datetime.strptime(gc_expiry, "%Y-%m-%d")
        except ValueError:
            return jsonify({
                "success": False,
                "error": "Invalid good conduct expiry date. Use YYYY-MM-DD."
            }), 400

        # -----------------------------
        # 4. Validate uploaded file
        # -----------------------------
        if not allowed_file(file):
            return jsonify({"success": False, "error": "Invalid file format. Use JPG or PNG"}), 400

        # -----------------------------
        # 5. Resize & upload
        # -----------------------------
        try:
            resized_buffer = resize_image(file)
            upload_resp = cloudinary.uploader.upload(
                resized_buffer,
                folder="driver_docs"
            )
            gc_url = upload_resp.get("secure_url")

        except Exception as e:
            logger.exception("Good conduct processing/upload error: %s", e)
            return jsonify({"success": False, "error": "File upload failed"}), 500

        if not gc_url:
            return jsonify({"success": False, "error": "Cloudinary did not return a URL"}), 500

        # -----------------------------
        # 6. Save to Supabase
        # -----------------------------
        update_resp = supabase.table("dere").update({
            "good_conduct_url": gc_url,
            "good_conduct_expiry": gc_expiry
        }).eq("email", email).execute()

        if getattr(update_resp, "error", None):
            return jsonify({"success": False, "error": "Database update failed"}), 500

        # -----------------------------
        # 7. SUCCESS
        # -----------------------------
        return jsonify({
            "success": True,
            "good_conduct_url": gc_url,
            "message": "Good conduct certificate uploaded successfully."
        }), 200

    except Exception as e:
        logger.exception("Good conduct upload error: %s", e)
        return jsonify({"success": False, "error": "Server error"}), 500



@app.route("/login", methods=["POST"])
@limiter.limit("5 per minute")
def login():

    # 1. Require JSON
    if not request.is_json:
        return jsonify({
            "success": False,
            "error": "Content-Type must be application/json"
        }), 400

    # 2. Parse JSON safely
    try:
        data = request.get_json(silent=False)

    except Exception:
        return jsonify({
            "success": False,
            "error": "Invalid JSON body"
        }), 400

    # 3. Validate JSON structure
    if not isinstance(data, dict):
        return jsonify({
            "success": False,
            "error": "Invalid request data"
        }), 400

    # 4. Validate email type
    email = data.get("email")

    if not isinstance(email, str):
        return jsonify({
            "success": False,
            "error": "Email is required"
        }), 400

    email = email.strip().lower()

    if not email:
        return jsonify({
            "success": False,
            "error": "Email is required"
        }), 400

    # 5. Validate email format
    email_pattern = (
        r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+"
        r"@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+"
    )

    if (
        len(email) > 254
        or not re.fullmatch(email_pattern, email)
    ):
        return jsonify({
            "success": False,
            "error": "Enter a valid email address"
        }), 400

    # 6. Validate password
    password = data.get("password")

    if not isinstance(password, str) or not password:
        return jsonify({
            "success": False,
            "error": "Password is required"
        }), 400

    # 7. Encode password safely
    try:
        password_bytes = password.encode("utf-8")

    except UnicodeError:
        return jsonify({
            "success": False,
            "error": "Invalid email or password"
        }), 401

    # 8. Enforce bcrypt's 72-byte limit
    if len(password_bytes) > 72:
        return jsonify({
            "success": False,
            "error": "Invalid email or password"
        }), 401

    # 9. Check database availability
    if supabase is None:
        return jsonify({
            "success": False,
            "error": "Login could not be completed. Please try again."
        }), 500

    # 10. Retrieve account
    try:
        response = (
            supabase
            .table("dere")
            .select("email, password")
            .eq("email", email)
            .limit(1)
            .execute()
        )

        user = response.data[0] if response.data else None

    except Exception:
        logger.exception("Supabase login lookup failed")

        return jsonify({
            "success": False,
            "error": "Login could not be completed. Please try again."
        }), 500

    # 11. Unknown account: perform dummy bcrypt verification
    if not user:

        try:
            bcrypt.checkpw(
                password_bytes,
                D4D_DUMMY_PASSWORD_HASH
            )

        except Exception:
            logger.exception("Dummy bcrypt verification failed")

            return jsonify({
                "success": False,
                "error": "Login could not be completed. Please try again."
            }), 500

        return jsonify({
            "success": False,
            "error": "Invalid email or password"
        }), 401

    # 12. Retrieve stored password hash
    hashed = user.get("password")

    # 13. Validate stored bcrypt hash
    if (
        not isinstance(hashed, str)
        or not BCRYPT_HASH_PATTERN.fullmatch(hashed)
    ):

        logger.error(
            "Login rejected: invalid or missing stored password hash."
        )

        # Perform dummy verification to reduce timing differences.
        try:
            bcrypt.checkpw(
                password_bytes,
                D4D_DUMMY_PASSWORD_HASH
            )

        except Exception:
            logger.exception("Dummy bcrypt verification failed")

            return jsonify({
                "success": False,
                "error": "Login could not be completed. Please try again."
            }), 500

        return jsonify({
            "success": False,
            "error": "Invalid email or password"
        }), 401

    # 14. Verify password
    try:
        password_valid = bcrypt.checkpw(
            password_bytes,
            hashed.encode("ascii")
        )

    except Exception:
        logger.exception("Bcrypt password verification failed")

        return jsonify({
            "success": False,
            "error": "Login could not be completed. Please try again."
        }), 500

    if not password_valid:
        return jsonify({
            "success": False,
            "error": "Invalid email or password"
        }), 401

    # 15. Generate JWT
    try:
        access_token = create_access_token(
            identity=email
        )

    except Exception:
        logger.exception("JWT generation failed")

        return jsonify({
            "success": False,
            "error": "Login could not be completed. Please try again."
        }), 500

    # 16. Successful login
    return jsonify({
        "success": True,
        "access_token": access_token,
        "message": "Login successful"
    }), 200



          



# ==========================================================
# ROUTE: CHANGE PASSWORD
# ==========================================================

@app.route("/change-password", methods=["POST"])
@jwt_required()
@limiter.limit("5 per minute")
def change_password():

    # =========================
    # REQUEST VALIDATION
    # =========================

    if not request.is_json:
        return jsonify({
            "success": False,
            "error": "Content-Type must be application/json"
        }), 415

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "success": False,
            "error": "Invalid JSON body"
        }), 400

    current_password = data.get("current_password")
    new_password = data.get("new_password")
    confirm_password = data.get("confirm_password")

    if not all(isinstance(value, str) for value in (
        current_password,
        new_password,
        confirm_password
    )):
        return jsonify({
            "success": False,
            "error": "All password fields must be provided as text"
        }), 400

    # =========================
    # GET LOGGED-IN USER
    # =========================

    email = get_jwt_identity()

    if not isinstance(email, str) or not email.strip():
        return jsonify({
            "success": False,
            "error": "Invalid authentication identity"
        }), 401

    email = email.strip().lower()

    # =========================
    # PASSWORD VALIDATION
    # =========================

    if not current_password:
        return jsonify({
            "success": False,
            "error": "Current password is required"
        }), 400

    if not new_password:
        return jsonify({
            "success": False,
            "error": "New password is required"
        }), 400

    if new_password != confirm_password:
        return jsonify({
            "success": False,
            "error": "New passwords do not match"
        }), 400

    if len(new_password) < 8:
        return jsonify({
            "success": False,
            "error": "Password must be at least 8 characters"
        }), 400

    if not re.search(r"[A-Z]", new_password):
        return jsonify({
            "success": False,
            "error": "Password must contain at least one capital letter"
        }), 400

    if not re.search(r"[a-z]", new_password):
        return jsonify({
            "success": False,
            "error": "Password must contain at least one lowercase letter"
        }), 400

    if not re.search(r"[0-9]", new_password):
        return jsonify({
            "success": False,
            "error": "Password must contain at least one number"
        }), 400

    if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", new_password):
        return jsonify({
            "success": False,
            "error": "Password must contain at least one special character"
        }), 400

    # =========================
    # DATABASE AND PASSWORD CHECK
    # =========================

    try:

        # Find logged-in user in dere table
        response = (
            supabase
            .table("dere")
            .select("email,password")
            .eq("email", email)
            .single()
            .execute()
        )

        user = response.data

        if not user:
            return jsonify({
                "success": False,
                "error": "User account not found"
            }), 404

        old_hash = user.get("password")

        if not old_hash:
            return jsonify({
                "success": False,
                "error": "Current password is not set"
            }), 500

        # Verify current password
        if not bcrypt.checkpw(
            current_password.encode("utf-8"),
            old_hash.encode("utf-8")
        ):
            return jsonify({
                "success": False,
                "error": "Current password is incorrect"
            }), 401

        # Prevent reusing current password
        if bcrypt.checkpw(
            new_password.encode("utf-8"),
            old_hash.encode("utf-8")
        ):
            return jsonify({
                "success": False,
                "error": "New password must be different from your current password"
            }), 400

        # =========================
        # HASH NEW PASSWORD
        # =========================

        new_hash = bcrypt.hashpw(
            new_password.encode("utf-8"),
            bcrypt.gensalt()
        ).decode("utf-8")

        # =========================
        # UPDATE DATABASE
        # =========================

        update_response = (
            supabase
            .table("dere")
            .update({"password": new_hash})
            .eq("email", email)
            .execute()
        )

        if not update_response.data:
            return jsonify({
                "success": False,
                "error": "Password update could not be confirmed"
            }), 500

        # =========================
        # SUCCESS
        # =========================

        return jsonify({
            "success": True,
            "message": "Password changed successfully"
        }), 200

    except Exception as e:

        logger.exception("Change password error: %s", str(e))

        return jsonify({
            "success": False,
            "error": "Unable to change password"
        }), 500
            
            

        
@app.route("/search-driver", methods=["GET"])
def search_driver():
    try:
        plate = (request.args.get("number_plate") or "").strip().upper().replace(" ", "")
        if not plate:
            return jsonify({"success": False, "error": "Number plate is required"}), 400

        # Lookup in Supabase
        lookup = supabase.table("dere")\
            .select("full_name, profile_pic_url, number_plate")\
            .eq("number_plate", plate)\
            .single()\
            .execute()

        if not lookup.data:
            return jsonify({"success": False, "error": "Driver not found"}), 404

        return jsonify({"success": True, "driver": lookup.data}), 200

    except Exception as e:
        logger.exception("Search driver error: %s", str(e))
        return jsonify({"success": False, "error": "Server error"}), 500




@app.route("/update-phone-number", methods=["POST"])
def update_phone_number():
    try:
        token = request.form.get("token", "").strip()
        phone = request.form.get("phone_number", "").strip()

        if not token:
            return jsonify({"success": False, "error": "Missing token"}), 400
        if not phone:
            return jsonify({"success": False, "error": "Phone number is required"}), 400

        # Update in Supabase
        update = supabase.table("dere") \
            .update({"phone_number": phone}) \
            .eq("token", token) \
            .execute()

        if not update.data:
            return jsonify({"success": False, "error": "Driver not found"}), 404

        return jsonify({"success": True, "message": "Phone number updated successfully"}), 200

    except Exception as e:
        logger.exception("Phone number update error: %s", str(e))
        return jsonify({"success": False, "error": "Server error"}), 500                   



@app.route("/update-sacco", methods=["POST"])
def update_sacco():
    try:
        token = request.form.get("token", "").strip()
        sacco = request.form.get("sacco", "").strip()

        if not token:
            return jsonify({"success": False, "error": "Missing token"}), 400
        if not sacco:
            return jsonify({"success": False, "error": "Sacco name is required"}), 400

        # Update in Supabase
        update = supabase.table("dere") \
            .update({"sacco": sacco}) \
            .eq("token", token) \
            .execute()

        if not update.data:
            return jsonify({"success": False, "error": "Driver not found"}), 404

        return jsonify({"success": True, "message": "Sacco updated successfully"}), 200

    except Exception as e:
        logger.exception("Sacco update error: %s", str(e))
        return jsonify({"success": False, "error": "Server error"}), 500



 
        



@app.route("/register-owner", methods=["POST"])
def register_owner():
    try:
        # -----------------------------
        # 1. Read inputs ONCE
        # -----------------------------
        form = request.form
        files = request.files

        plate = (form.get("number_plate") or "").strip()
        car_make = (form.get("car_make") or "").strip()
        car_model = (form.get("car_model") or "").strip()

        car_image = files.get("car_image")
        logbook = files.get("logbook")
        inspection = files.get("inspection_report")
        uber_report = files.get("uber_report")

        # -----------------------------
        # 2. Required field validation
        # -----------------------------
        if not plate:
            return jsonify({"success": False, "error": "Number plate is required"}), 400

        if not car_make or not car_model:
            return jsonify({"success": False, "error": "Car make and model are required"}), 400

        if not car_image or not logbook or not inspection:
            return jsonify({"success": False, "error": "Missing required documents"}), 400

        # -----------------------------
        # 3. Plate validation
        # -----------------------------
        normalized_plate = normalize_plate(plate)
        if not valid_plate(normalized_plate):
            return jsonify({"success": False, "error": "Invalid number plate"}), 400

        # -----------------------------
        # 4. Upload helper
        # -----------------------------
        def upload_doc(file, folder):
            if not allowed_file(file):
                raise ValueError("Invalid file format")

            image = Image.open(file)
            if image.mode in ("RGBA", "P"):
                image = image.convert("RGB")

            image.thumbnail((1200, 1200))
            buffer = BytesIO()
            image.save(buffer, format="JPEG", quality=85)
            buffer.seek(0)

            result = cloudinary.uploader.upload(
                buffer,
                folder=folder,
                resource_type="image"
            )
            return result.get("secure_url")

        car_image_url = upload_doc(car_image, "owner/car")
        logbook_url = upload_doc(logbook, "owner/logbook")
        inspection_url = upload_doc(inspection, "owner/inspection")
        uber_url = upload_doc(uber_report, "owner/uber") if uber_report else None

        # -----------------------------
        # 5. Build INSERT payload
        # -----------------------------
        payload = {
            "number_plate": normalized_plate,
            "car_make": car_make,
            "car_model": car_model,
            "car_image_url": car_image_url,
            "logbook_url": logbook_url,
            "inspection_report_url": inspection_url,
            "uber_report_url": uber_url
        }

        logger.info("INSERT PAYLOAD KEYS: %s", list(payload.keys()))

        # -----------------------------
        # 6. Insert into Supabase
        # -----------------------------
        response = supabase.table("owner").insert(payload).execute()

        if getattr(response, "error", None):
            logger.error("Supabase insert error: %s", response.error)
            return jsonify({"success": False, "error": "Database insert failed"}), 500

        if not response.data:
            return jsonify({"success": False, "error": "Insert returned no data"}), 500

        return jsonify({
            "success": True,
            "message": "Car owner registered successfully"
        }), 200

    except ValueError as ve:
        return jsonify({"success": False, "error": str(ve)}), 400

    except Exception as e:
        logger.exception("Owner registration error: %s", e)
        return jsonify({"success": False, "error": "Server error"}), 500



@app.route("/partner-reg", methods=["POST"])
def partner_reg():
    try:
        data = request.get_json(force=True, silent=False) or {}
    except Exception as e:
        logger.exception("Failed to parse JSON body: %s", str(e))
        return jsonify({"success": False, "error": "Invalid JSON body"}), 400

    # -----------------------------
    # FIELDS
    # -----------------------------
    name = (data.get("name") or "").strip()
    email = (data.get("email") or "").strip().lower()
    phone = (data.get("phone_number") or "").strip()
    password = data.get("password") or ""
    confirm = data.get("confirm") or ""

    # -----------------------------
    # REQUIRED FIELDS
    # -----------------------------
    if not name:
        return jsonify({"success": False, "error": "Name is required"}), 400

    if not email:
        return jsonify({"success": False, "error": "Email is required"}), 400

    if not phone:
        return jsonify({"success": False, "error": "Phone number is required"}), 400

    # -----------------------------
    # EMAIL FORMAT
    # -----------------------------
    if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
        return jsonify({"success": False, "error": "Invalid email address"}), 400

    # -----------------------------
    # PHONE FORMAT (+254XXXXXXXXX)
    # -----------------------------
    if not re.match(r"^\+254\d{9}$", phone):
        return jsonify(
            {"success": False, "error": "Phone must be in +254XXXXXXXXX format"}), 400

    # -----------------------------
    # PASSWORD VALIDATION
    # -----------------------------
    if not password:
        return jsonify({"success": False, "error": "Password is required"}), 400

    if not confirm:
        return jsonify({"success": False, "error": "Confirm password is required"}), 400

    if password != confirm:
        return jsonify({"success": False, "error": "Passwords do not match"}), 400

    ok, msg = check_password_strength(password)
    if not ok:
        return jsonify({"success": False, "error": msg}), 400

    # -----------------------------
    # HASH PASSWORD
    # -----------------------------
    try:
        hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
    except Exception as e:
        logger.exception("Password hashing failed: %s", str(e))
        return jsonify({"success": False, "error": "Server error hashing password"}), 500

    # -----------------------------
    # DB CLIENT CHECK
    # -----------------------------
    if supabase is None:
        return jsonify({"success": False, "error": "Database client missing"}), 500

    # -----------------------------
    # INSERT INTO partners table
    # -----------------------------
    try:
        response = supabase.table("partner").insert({
            "full_name": name,
            "email": email,
            "password_hash": hashed,
            "phone_number": phone
        }).execute()

        resp_error = getattr(response, "error", None)
        if resp_error:
            logger.error("Supabase insert error: %s", resp_error)
            return jsonify({"success": False, "error": "Database insert failed"}), 500

        return jsonify({
            "success": True,
            "message": "Registration successful. Check your email to continue."
        }), 200

    except Exception as e:
        logger.exception("Unexpected supabase insert error: %s", str(e))
        return jsonify(
            {"success": False, "error": "Internal server error during registration"}), 500

@app.route("/available-cars", methods=["GET"])
def available_cars():
    try:
        # Get query params
        page = int(request.args.get("page", 1))
        limit = int(request.args.get("limit", 4))

        # Safety limits (prevent abuse)
        if limit > 20:
            limit = 20

        start = (page - 1) * limit
        end = start + limit - 1

        # Fetch paginated data
        response = supabase.table("owner") \
            .select("car_image_url, car_make, car_model, number_plate", count="exact") \
            .range(start, end) \
            .execute()

        if getattr(response, "error", None):
            return jsonify({"success": False, "error": "Failed to fetch cars"}), 500

        cars = response.data
        total = response.count if response.count is not None else 0

        return jsonify({
            "success": True,
            "cars": cars,
            "pagination": {
                "page": page,
                "limit": limit,
                "total": total,
                "total_pages": (total + limit - 1) // limit
            }
        }), 200

    except Exception as e:
        logger.exception("Fetching available cars error: %s", str(e))
        return jsonify({"success": False, "error": "Server error"}), 500

@app.route("/connect-owner", methods=["POST"])
def connect_owner():
    try:
        data = request.get_json()

        number_plate = (data.get("number_plate") or "").strip()
        location = (data.get("location") or "").strip()

        if not number_plate or not location:
            return jsonify({
                "success": False,
                "error": "Number plate and location are required"
            }), 400

        # Insert into dere table
        result = supabase.table("dere").insert({
            "number_plate": number_plate,
            "location": location
        }).execute()

        return jsonify({
            "success": True,
            "message": "Connection request saved"
        })

    except Exception as e:
        return jsonify({
            "success": False,
            "error": str(e)
        }), 500


@app.route("/update-location", methods=["POST"])
@jwt_required()
def update_location():

    if supabase is None:
        return jsonify({
            "success": False,
            "error": "Database client missing"
        }), 500

    try:
        user_email = get_jwt_identity()   # now this is email
        data = request.get_json() or {}

        location = (data.get("location") or "").strip()

        if not location:
            return jsonify({
                "success": False,
                "error": "Location is required"
            }), 400

        update_resp = (
            supabase
            .table("dere")
            .update({"location": location})
            .eq("email", user_email)   # match by email
            .execute()
        )

        if not update_resp.data:
            return jsonify({
                "success": False,
                "error": "User not found"
            }), 404

        return jsonify({
            "success": True,
            "message": "Location updated"
        }), 200

    except Exception as e:
        logger.exception("Update location error: %s", str(e))
        return jsonify({
            "success": False,
            "error": "Server error"
        }), 500


# ============================================================
# ROUTE: GET OWNERS WITH LOCATION (OWNER DASHBOARD)
# ============================================================
@app.route("/owners-with-location", methods=["GET"])
@limiter.limit("20 per minute")
def owners_with_location():
    if supabase is None:
        return jsonify({
            "success": False,
            "error": "Database client missing"
        }), 500

    try:
        response = (
            supabase
            .table("dere")
            .select("id, full_name, profile_pic_url, location")
            .not_.is_("location", "null")
            .execute()
        )

        if getattr(response, "error", None):
            logger.error("Supabase fetch error: %s", response.error)
            return jsonify({
                "success": False,
                "error": "Failed to fetch owners"
            }), 500

        owners = [
            row for row in response.data
            if row.get("location") and row["location"].strip()
        ]

        return jsonify(owners), 200

    except Exception as e:
        logger.exception("owners-with-location error: %s", str(e))
        return jsonify({
            "success": False,
            "error": "Server error"
        }), 500


# ============================================================
# ROUTE: CONNECT OWNER (SECURE, RENAMED)
# ============================================================
@app.route("/connect-owner-secure", methods=["POST"])
@limiter.limit("5 per minute")
def connect_owner_secure():
    if supabase is None:
        return jsonify({
            "success": False,
            "error": "Database client missing"
        }), 500

    try:
        data = request.get_json(force=True) or {}
        owner_id = data.get("owner_id")

        # Validate owner_id
        try:
            owner_id = int(owner_id)
        except (TypeError, ValueError):
            return jsonify({
                "success": False,
                "error": "Invalid owner ID"
            }), 400

        # Fetch owner safely
        lookup = (
            supabase
            .table("dere")
            .select("phone_number, location")
            .eq("id", owner_id)
            .single()
            .execute()
        )

        if not lookup.data:
            return jsonify({
                "success": False,
                "error": "Owner not found"
            }), 404

        # SECURITY: location must exist
        if not lookup.data.get("location"):
            return jsonify({
                "success": False,
                "error": "Owner location not set"
            }), 403

        phone = lookup.data.get("phone_number")
        if not phone:
            return jsonify({
                "success": False,
                "error": "Phone number unavailable"
            }), 404

        return jsonify({
            "success": True,
            "phone_number": phone
        }), 200

    except Exception as e:
        logger.exception("connect-owner-secure error: %s", str(e))
        return jsonify({
            "success": False,
            "error": "Server error"
        }), 500


@app.route('/payment', methods=['POST'])
def receive_payment_sms():
    try:

        # --------------------------------------------------
        # 1️⃣ DEVICE SECRET VERIFICATION
        # --------------------------------------------------
        device_key = request.headers.get("X-DEVICE-KEY", "")

        if device_key != DEVICE_SECRET:
            return jsonify({"error": "Unauthorized"}), 403


        # --------------------------------------------------
        # 2️⃣ GET SMS (JSON OR RAW)
        # --------------------------------------------------
        data = request.get_json(silent=True)

        if data:
            sms_text = data.get("message")
        else:
            sms_text = request.data.decode("utf-8")

        if not sms_text:
            return jsonify({"error": "No SMS message provided"}), 400


        # --------------------------------------------------
        # 3️⃣ EXTRACT RECEIPT CODE
        # --------------------------------------------------
        code_match = re.search(r'\b[A-Z0-9]{8,12}\b', sms_text)
        code = code_match.group(0) if code_match else None

        if not code:
            return jsonify({"error": "Invalid receipt code"}), 400


        # --------------------------------------------------
        # 4️⃣ PREVENT DUPLICATE RECEIPT
        # --------------------------------------------------
        existing = supabase.table("payment") \
            .select("id") \
            .eq("code", code) \
            .execute()

        if existing.data:
            return jsonify({"status": "duplicate"}), 200


        # --------------------------------------------------
        # 5️⃣ EXTRACT AMOUNT
        # --------------------------------------------------
        amount_match = re.search(r'Ksh\s*([\d,]+(?:\.\d{2})?)', sms_text)

        if not amount_match:
            return jsonify({"error": "Amount not found"}), 400

        amount = float(amount_match.group(1).replace(",", ""))


        # --------------------------------------------------
        # 6️⃣ EXTRACT PHONE
        # --------------------------------------------------
        phone_match = re.search(r'\b(07\d{8}|254\d{9}|\+254\d{9})\b', sms_text)

        if not phone_match:
            return jsonify({"error": "Phone not found"}), 400

        phone = phone_match.group(0)


        # Normalize Kenyan phone
        if phone.startswith('07'):
            normalized_phone = '+254' + phone[1:]
        elif phone.startswith('254'):
            normalized_phone = '+' + phone
        else:
            normalized_phone = phone


        # --------------------------------------------------
        # 7️⃣ VERIFY MATCHING PENDING INTENT
        # --------------------------------------------------
        intent_response = supabase.table("payment_intent") \
            .select("*") \
            .eq("phone", normalized_phone) \
            .eq("amount", amount) \
            .eq("status", "pending") \
            .execute()

        if not intent_response.data:
            return jsonify({"error": "No matching pending intent"}), 404

        intent = intent_response.data[0]
        intent_id = intent["id"]


        # --------------------------------------------------
        # 8️⃣ EXTRACT PAYMENT TIME
        # --------------------------------------------------
        paid_at_match = re.search(
            r'on\s+(\d{1,2}/\d{1,2}/\d{2,4}(?:\s+\d{1,2}:\d{2})?)',
            sms_text
        )

        if paid_at_match:
            paid_at_str = paid_at_match.group(1)

            try:
                paid_at = datetime.strptime(paid_at_str, '%d/%m/%y %H:%M')
            except ValueError:
                try:
                    paid_at = datetime.strptime(paid_at_str, '%d/%m/%y')
                except ValueError:
                    paid_at = datetime.now(KENYA_TZ)

            paid_at = paid_at.replace(tzinfo=KENYA_TZ)

        else:
            paid_at = datetime.now(KENYA_TZ)


        # --------------------------------------------------
        # 9️⃣ INSERT PAYMENT
        # --------------------------------------------------
        insert_response = supabase.table("payment").insert({
            "sms": sms_text,
            "code": code,
            "amount": amount,
            "phone": normalized_phone,
            "intent_id": intent_id,
            "paid_at": paid_at.isoformat()
        }).execute()

        if not insert_response.data:
            return jsonify({"error": "Payment insert failed"}), 500


        # --------------------------------------------------
        # 🔟 UPDATE INTENT STATUS
        # --------------------------------------------------
        supabase.table("payment_intent") \
            .update({"status": "completed"}) \
            .eq("id", intent_id) \
            .execute()


        # --------------------------------------------------
        # 1️⃣1️⃣ OPTIONAL DRIVER ACTIVATION
        # --------------------------------------------------
        # supabase.table("drivers") \
        #     .update({"can_connect": True}) \
        #     .eq("phone", normalized_phone) \
        #     .execute()


        return jsonify({
            "status": "success",
            "receipt": code,
            "intent_id": intent_id
        }), 200


    except Exception as e:
        return jsonify({
            "status": "error",
            "error": str(e)
        }), 500


@app.route("/set-purpose-figures", methods=["POST"])
def set_purpose_figures():
    try:
        if supabase is None:
            return jsonify({"success": False, "error": "Database client missing"}), 500

        data = request.get_json(force=True) or {}

        required_fields = [
            "registration_total",
            "registration_deadline",
            "partner_connection_total",
            "partner_connection_deadline",
            "insurance_total",
            "insurance_deadline"
        ]

        for field in required_fields:
            if data.get(field) is None:
                return jsonify({
                    "success": False,
                    "error": f"{field} is required"
                }), 400

        try:
            registration_total = int(data["registration_total"])
            partner_total = int(data["partner_connection_total"])
            insurance_total = int(data["insurance_total"])
        except ValueError:
            return jsonify({
                "success": False,
                "error": "Totals must be numbers"
            }), 400

        registration_deadline = data["registration_deadline"]
        partner_deadline = data["partner_connection_deadline"]
        insurance_deadline = data["insurance_deadline"]

        for date_str in [registration_deadline, partner_deadline, insurance_deadline]:
            datetime.strptime(date_str, "%Y-%m-%d")

        payload = {
            "registration_total": registration_total,
            "registration_deadline": registration_deadline,
            "partner_connection_total": partner_total,
            "partner_connection_deadline": partner_deadline,
            "insurance_total": insurance_total,
            "insurance_deadline": insurance_deadline
        }

        # 1️⃣ Try update first
        update_resp = supabase.table("purpose_settings") \
            .update(payload) \
            .eq("id", 1) \
            .execute()

        # 2️⃣ If no row updated, insert (WITHOUT id)
        if not update_resp.data:
            insert_resp = supabase.table("purpose_settings") \
                .insert(payload) \
                .execute()

            if getattr(insert_resp, "error", None):
                return jsonify({"success": False, "error": str(insert_resp.error)}), 500

        return jsonify({
            "success": True,
            "message": "Purpose figures saved successfully"
        }), 200

    except Exception as e:
        logger.exception("Set purpose figures error")
        return jsonify({"success": False, "error": "Server error"}), 500

@app.route("/get-purpose-figures", methods=["GET"])
def get_purpose_figures():
    try:
        if supabase is None:
            return jsonify({"success": False, "error": "Database client missing"}), 500

        resp = supabase.table("purpose_settings") \
            .select("*") \
            .eq("id", 1) \
            .single() \
            .execute()

        if getattr(resp, "error", None):
            return jsonify({"success": False, "error": str(resp.error)}), 500

        return jsonify({
            "success": True,
            "purpose": resp.data
        }), 200

    except Exception as e:
        logger.exception("Get purpose figures error")
        return jsonify({"success": False, "error": "Server error"}), 500





# -------------------------
# CREATE PAYMENT INTENT
# -------------------------
@app.route("/create-payment-intent", methods=["POST", "OPTIONS"])
def create_payment_intent():
    if request.method == "OPTIONS":
        return jsonify({"ok": True}), 200

    data = request.get_json()
    phone = data.get("phone")
    purpose = data.get("purpose")

    if not phone or not purpose:
        return jsonify({"error": "Missing fields"}), 400

    # Insert into payment_intent table
    result = supabase.table("payment_intent").insert({
        "phone": phone,
        "purpose": purpose
    }).execute()

    intent_id = result.data[0]["id"]
    return jsonify({"status": "ok", "intent_id": intent_id})

# -------------------------
# BACKGROUND PROCESSING
# -------------------------
def process_payment_intents():
    while True:
        try:
            # 1️⃣ Get all payment intents
            intents = supabase.table("payment_intent").select("*").execute().data

            for intent in intents:
                phone = intent["phone"]
                purpose = intent["purpose"]

                # 2️⃣ Find payment with same phone not yet confirmed
                payment_resp = supabase.table("payment") \
                    .select("*") \
                    .eq("phone", phone) \
                    .neq("verification", "confirmed") \
                    .execute()
                
                payments = payment_resp.data
                if not payments:
                    continue  # No new payment, skip

                payment = payments[0]
                amount = float(payment["amount"])

                # 3️⃣ Get purpose settings
                settings_resp = supabase.table("purpose_settings").select("*").single().execute()
                settings = settings_resp.data

                # 4️⃣ Get dere table row
                dere_resp = supabase.table("dere").select("*").single().execute()
                dere = dere_resp.data

                # 5️⃣ Update balances and paid amounts
                updates = {}
                if purpose == "registration":
                    new_paid = dere["registration_paid"] + amount
                    updates["registration_paid"] = new_paid
                    updates["registration_balance"] = settings["registration_total"] - new_paid
                elif purpose == "partner_connection":
                    new_paid = dere["partner_connection_paid"] + amount
                    updates["partner_connection_paid"] = new_paid
                    updates["partner_connection_balance"] = settings["partner_connection_total"] - new_paid
                elif purpose == "insurance":
                    new_paid = dere["insurance_paid"] + amount
                    updates["insurance_paid"] = new_paid
                    updates["insurance_balance"] = settings["insurance_total"] - new_paid
                else:
                    continue  # Unknown purpose

                # 6️⃣ Update dere table
                supabase.table("dere").update(updates).execute()

                # 7️⃣ Mark payment as confirmed
                supabase.table("payment").update({"verification": "confirmed"}) \
                    .eq("phone", phone) \
                    .execute()

        except Exception as e:
            print("Error processing payment intents:", e)

        # Wait a few seconds before checking again
        time.sleep(5)

# Start background thread
threading.Thread(target=process_payment_intents, daemon=True).start()

# -------------------------
# HEALTH CHECK
# -------------------------
@app.route("/health")
def health():
    return jsonify({"status": "Payment intent processor running"})


@app.route("/test-password", methods=["POST"])
def test_password():
    try:
        password = (request.form.get("password") or "").strip()

        if not password:
            return jsonify({"error": "Password missing"}), 400

        password_hash = bcrypt.hashpw(
            password.encode("utf-8"),
            bcrypt.gensalt()
        ).decode("utf-8")

        payload = {
            "password_hash": password_hash
        }

        # 🔍 HARD PROOF LOGS
        logger.critical("TEST HASH >>> %r", password_hash)
        logger.critical("TEST HASH LENGTH >>> %d", len(password_hash))

        res = supabase.table("owner").insert(payload).execute()

        return jsonify({
            "success": True,
            "hash_length": len(password_hash)
        }), 200

    except Exception as e:
        logger.exception("Test password insert failed")
        return jsonify({"error": "Server error"}), 500
        

@app.route("/register-owner-basic", methods=["POST"])
def register_owner_basic():
    try:
        data = request.get_json(force=True) or {}

        full_name = (data.get("full_name") or "").strip()
        phone = (data.get("phone_number") or "").strip()
        email = (data.get("email") or "").strip().lower()
        password = data.get("password") or ""

        # -----------------------------
        # Basic validation
        # -----------------------------
        if not full_name:
            return jsonify({"success": False, "error": "Full name is required"}), 400
        if not phone:
            return jsonify({"success": False, "error": "Phone number is required"}), 400
        if not email:
            return jsonify({"success": False, "error": "Email is required"}), 400
        if not password:
            return jsonify({"success": False, "error": "Password is required"}), 400

        # -----------------------------
        # Hash password
        # -----------------------------
        password_hash = bcrypt.hashpw(
            password.encode("utf-8"),
            bcrypt.gensalt()
        ).decode("utf-8")

        # -----------------------------
        # Insert into owner table
        # -----------------------------
        response = supabase.table("owner").insert({
            "full_name": full_name,
            "phone_number": phone,
            "email": email,
            "password_hash": password_hash
        }).execute()

        if getattr(response, "error", None):
            return jsonify({
                "success": False,
                "error": "Database insert failed"
            }), 500

        return jsonify({
            "success": True,
            "message": "Owner registered successfully"
        }), 200

    except Exception as e:
        logger.exception("Owner basic registration error: %s", e)
        return jsonify({
            "success": False,
            "error": "Server error"
        }), 500

@app.route("/check-partner-status", methods=["GET"])
@jwt_required()
def check_partner_status():
    try:
        email = get_jwt_identity()

        # If no owner record exists
        response = supabase.table("owner") \
            .select("*") \
            .eq("email", email) \
            .single() \
            .execute()

        if not response.data:
            return jsonify({"fully_registered": False})

        owner = response.data

        ignore_columns = ["id", "created_at"]

        for key, value in owner.items():
            if key not in ignore_columns and value is None:
                return jsonify({"fully_registered": False})

        return jsonify({"fully_registered": True})

    except Exception as e:
        print("Status check error:", e)
        return jsonify({"fully_registered": False}), 500






@app.route("/continue-partner-reg", methods=["POST"])
@jwt_required()
def continue_partner_reg():

    uploaded_assets = []

    # Clean up Cloudinary files if registration fails
    def cleanup_uploaded_assets():
        for public_id in uploaded_assets:
            try:
                cloudinary.uploader.destroy(
                    public_id,
                    resource_type="image"
                )
            except Exception:
                logger.exception(
                    "Failed to clean up Cloudinary asset: %s",
                    public_id
                )

    try:
        email = get_jwt_identity()

        if not email:
            return jsonify({"error": "Unauthorized"}), 401

        # Verify that the authenticated user has an owner record
        owner_check = (
            supabase.table("owner")
            .select("email")
            .eq("email", email)
            .limit(1)
            .execute()
        )

        if not owner_check.data:
            return jsonify({
                "error": "Owner account not found"
            }), 403

        form = request.form
        files = request.files

        plate = (form.get("number_plate") or "").strip()
        car_make = (form.get("car_make") or "").strip()
        car_model = (form.get("car_model") or "").strip()

        car_image = files.get("car_image")
        logbook = files.get("logbook")
        inspection = files.get("inspection_report")
        uber_report = files.get("uber_report")

        # Validate required fields
        if not plate:
            return jsonify({
                "error": "Number plate is required"
            }), 400

        if not car_make or not car_model:
            return jsonify({
                "error": "Car make and model are required"
            }), 400

        if not car_image or not logbook or not inspection:
            return jsonify({
                "error": "Missing required documents"
            }), 400

        # Validate number plate
        normalized_plate = normalize_plate(plate)

        if not valid_plate(normalized_plate):
            return jsonify({
                "error": "Invalid number plate"
            }), 400

        # Upload and process documents
        def upload_doc(file, folder):

            if not allowed_file(file):
                raise ValueError("Invalid file format")

            with Image.open(file.stream) as source:

                source.load()

                image = source.convert("RGB")
                image.thumbnail((1200, 1200))

                buffer = BytesIO()
                image.save(
                    buffer,
                    format="JPEG",
                    quality=85
                )
                buffer.seek(0)

            result = cloudinary.uploader.upload(
                buffer,
                folder=folder,
                resource_type="image"
            )

            public_id = result.get("public_id")

            # Track the uploaded asset for possible cleanup
            if public_id:
                uploaded_assets.append(public_id)

            secure_url = result.get("secure_url")

            if not public_id or not secure_url:
                raise Exception(
                    "Cloudinary upload returned incomplete data"
                )

            return secure_url

        # Upload required documents
        car_image_url = upload_doc(
            car_image,
            "owner/car"
        )

        logbook_url = upload_doc(
            logbook,
            "owner/logbook"
        )

        inspection_url = upload_doc(
            inspection,
            "owner/inspection"
        )

        # Upload optional Uber report
        uber_url = (
            upload_doc(uber_report, "owner/uber")
            if uber_report else None
        )

        # Prepare database update
        payload = {
            "number_plate": normalized_plate,
            "car_make": car_make,
            "car_model": car_model,
            "car_image_url": car_image_url,
            "logbook_url": logbook_url,
            "inspection_report_url": inspection_url,
            "uber_report_url": uber_url
        }

        # Update existing owner record using authenticated email
        response = (
            supabase.table("owner")
            .update(payload)
            .eq("email", email)
            .execute()
        )

        if not response.data:
            raise Exception("Owner database update failed")

        return jsonify({
            "success": True,
            "message": "Registration completed successfully"
        })

    except ValueError as ve:
        cleanup_uploaded_assets()

        return jsonify({
            "error": str(ve)
        }), 400

    except Exception as e:
        cleanup_uploaded_assets()

        # Handle duplicate number plate violation
        error_code = getattr(e, "code", None)

        error_details = " ".join([
            str(e),
            str(getattr(e, "message", "")),
            str(getattr(e, "details", ""))
        ]).lower()

        if (
            error_code == "23505"
            and "owner_number_plate_unique" in error_details
        ):
            return jsonify({
                "success": False,
                "error": "This vehicle number plate is already registered."
            }), 409

        logger.exception(
            "Continue partner registration error: %s",
            e
        )

        return jsonify({
            "error": "Server error"
        }), 500

        
@app.route("/check-driver-status", methods=["GET"])
@jwt_required()
def check_driver_status():
    try:
        email = get_jwt_identity()

        # Get only the required driver fields and account type
        response = supabase.table("dere") \
            .select(
                "sacco, full_name, number_plate, license_url, "
                "psv_badge_url, good_conduct_url, profile_pic_url"
            ) \
            .eq("email", email) \
            .maybe_single() \
            .execute()

        # If no account record exists
        if not response.data:
            return jsonify({"fully_registered": False})

        driver = response.data

        # Exclude owner accounts
        # Exact database value: OWNER"
        if driver.get("sacco") == 'OWNER"':
            return jsonify({"fully_registered": False})

        # Required driver registration fields
        required_fields = [
            "full_name",
            "number_plate",
            "license_url",
            "psv_badge_url",
            "good_conduct_url",
            "profile_pic_url"
        ]

        # Check for missing, empty or whitespace-only values
        for field in required_fields:
            value = driver.get(field)

            if not value or str(value).strip() == "":
                return jsonify({"fully_registered": False})

        return jsonify({"fully_registered": True})

    except Exception as e:
        print("Driver status check error:", e)
        return jsonify({"fully_registered": False}), 500
        
        
@app.route("/wake-render")
def wake_render():
    return jsonify({
        "status": "server awake",
        "time": datetime.utcnow().isoformat()
    })


@app.route("/owner-contracts", methods=["GET"])
@jwt_required()
def owner_contracts():

    try:

        email = get_jwt_identity()

        # FIND OWNER
        owner_response = supabase.table("owner") \
            .select("id") \
            .eq("email", email) \
            .single() \
            .execute()

        if not owner_response.data:
            return jsonify({
                "error": "Owner not found"
            }), 404

        owner_id = owner_response.data["id"]

        # LOAD ACTIVE CONTRACTS
        response = supabase.table("connections") \
            .select("""
                id,
                full_name,
                phone_number,
                profile_pic_url,
                location,
                contract_amount,
                work_days
            """) \
            .eq("owner_id", owner_id) \
            .eq("contract_status", "active") \
            .execute()

        contracts = []

        for row in response.data:

            contracts.append({

                "id": row.get("id"),

                # DRIVER DETAILS
                "driver_full_name": row.get("full_name"),
                "driver_phone_number": row.get("phone_number"),
                "driver_profile_pic_url": row.get("profile_pic_url"),
                "location": row.get("location"),

                # CONTRACT DETAILS
                "contract_amount": row.get("contract_amount"),
                "work_days": row.get("work_days")

            })

        return jsonify(contracts), 200

    except Exception as e:

        print("OWNER CONTRACTS ERROR:", str(e))

        return jsonify({
            "error": str(e)
        }), 500




        



@app.route("/set-contract", methods=["POST"])
@jwt_required()
def set_contract():

    try:

        # =====================================
        # GET LOGGED IN OWNER EMAIL
        # =====================================

        owner_email = get_jwt_identity()

        print("OWNER EMAIL:", owner_email)

        # =====================================
        # GET FRONTEND DATA
        # =====================================

        data = request.get_json()

        print("REQUEST DATA:", data)

        # driver.id from frontend
        # driver.id = dere.id

        driver_id = data.get("driver_id")

        daily_amount = data.get("daily_amount")

        work_days = data.get("work_days")

        # =====================================
        # VALIDATION
        # =====================================

        if not driver_id:
            return jsonify({
                "error": "Driver ID required"
            }), 400

        if not daily_amount:
            return jsonify({
                "error": "Daily amount required"
            }), 400

        if not work_days:
            return jsonify({
                "error": "Work days required"
            }), 400

        # =====================================
        # GET OWNER ID
        # =====================================

        owner_res = supabase.table("owner") \
            .select("id") \
            .eq("email", owner_email) \
            .single() \
            .execute()

        print("OWNER RESPONSE:", owner_res.data)

        if not owner_res.data:
            return jsonify({
                "error": "Owner not found"
            }), 404

        owner_id = owner_res.data["id"]

        print("OWNER ID:", owner_id)

        # =====================================
        # FIND MATCHING CONNECTION
        # =====================================

        # IMPORTANT:
        # frontend driver_id = dere.id
        #
        # compare with:
        # connections.driver_id

        connection_res = supabase.table("connections") \
            .select("*") \
            .eq("driver_id", driver_id) \
            .eq("owner_id", owner_id) \
            .single() \
            .execute()

        print("CONNECTION RESPONSE:", connection_res.data)

        if not connection_res.data:
            return jsonify({
                "error": "Matching connection not found"
            }), 404

        # =====================================
        # UPDATE CONTRACT
        # =====================================

        update_res = supabase.table("connections") \
            .update({
                "contract_amount": daily_amount,
                "work_days": work_days,
                "contract_status": "active",
                "status": "approved",
                "contract_started_at": datetime.utcnow().isoformat(),
                "updated_at": datetime.utcnow().isoformat()
            }) \
            .eq("driver_id", driver_id) \
            .eq("owner_id", owner_id) \
            .execute()

        print("UPDATE RESPONSE:", update_res.data)

        if not update_res.data:
            return jsonify({
                "error": "Failed to activate contract"
            }), 500

        return jsonify({
            "message": "Contract activated successfully",
            "data": update_res.data
        }), 200

    except Exception as e:

        print("SET CONTRACT ERROR:", str(e))

        return jsonify({
            "error": str(e)
        }), 500


        


        



@app.route("/terminate-contract", methods=["POST"])
def terminate_contract():
    try:
        user = get_current_user()
        owner_id = user["id"]

        data = request.get_json()
        contract_id = data.get("contract_id")

        if not contract_id:
            return jsonify({"error": "Missing contract ID"}), 400

        supabase.table("contracts") \
            .update({"status": "terminated"}) \
            .eq("id", contract_id) \
            .eq("owner_id", owner_id) \
            .execute()

        return jsonify({"message": "Contract terminated"}), 200

    except Exception as e:
        return jsonify({"error": "Failed to terminate"}), 500


@app.route("/payment-status/<int:contract_id>", methods=["GET"])
def payment_status(contract_id):
    try:
        today = datetime.utcnow().date().isoformat()

        res = supabase.table("payments") \
            .select("*") \
            .eq("contract_id", contract_id) \
            .eq("payment_date", today) \
            .execute()

        paid_today = len(res.data) > 0

        return jsonify({
            "paid_today": paid_today
        }), 200

    except Exception as e:
        return jsonify({"error": "Failed to check payment"}), 500




@app.route("/send-request", methods=["POST"])
@jwt_required()
def send_request():
    try:
        print("🧪 STEP 1: Route hit")

        # 🔐 Get user
        email = get_jwt_identity()
        if not email:
            return jsonify({"error": "Unauthorized"}), 401

        data = request.get_json()

        location = (data.get("location") or "").strip()
        owner_number_plate = (data.get("number_plate") or "").strip().upper()

        # -----------------------------
        # VALIDATION
        # -----------------------------
        if not location:
            return jsonify({"error": "Location required"}), 400

        if not owner_number_plate:
            return jsonify({"error": "Number plate required"}), 400

        # Optional normalization (important for matching)
        owner_number_plate = owner_number_plate.replace(" ", "")

        print("📍 Location:", location)
        print("🚗 Owner Plate:", owner_number_plate)

        # -----------------------------
        # UPDATE dere (🔥 THIS TRIGGERS EVERYTHING)
        # -----------------------------
        response = supabase.table("dere").update({
            "location": location,
            "owner_number_plate": owner_number_plate   # 🔥 CRITICAL
        }).eq("email", email).execute()

        print("Supabase response:", response)

        if getattr(response, "error", None):
            return jsonify({"error": str(response.error)}), 500

        return jsonify({
            "success": True,
            "message": "Request sent successfully"
        })

    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({"error": str(e)}), 500


@app.route("/my-request-status", methods=["GET"])
@jwt_required()
def my_request_status():

    try:
        # Get email from JWT
        email = get_jwt_identity()

        # Find the driver's record
        driver_response = supabase.table("dere") \
            .select("id") \
            .eq("email", email) \
            .maybe_single() \
            .execute()

        if not driver_response.data:
            return jsonify({
                "success": False,
                "error": "Driver not found"
            }), 404

        driver_id = driver_response.data["id"]

        # Get the driver's connection
        response = supabase.table("connections") \
            .select("""
                id,
                status,
                owner_full_name,
                owner_phone_number,
                car_make,
                car_model,
                car_image_url,
                contract_status,
                contract_amount,
                work_days
            """) \
            .eq("driver_id", driver_id) \
            .limit(1) \
            .execute()

        if not response.data:
            return jsonify({
                "success": False,
                "message": "No request found"
            }), 200

        connection = response.data[0]

        # Reveal owner's phone number only after approval
        if connection.get("status") != "approved":
            connection["owner_phone_number"] = None

        return jsonify({
            "success": True,
            "connection": connection
        }), 200

    except Exception:
        # Keep internal errors out of the API response
        print("MY REQUEST STATUS ERROR: An internal error occurred.")

        return jsonify({
            "success": False,
            "error": "Unable to retrieve request status. Please try again."
        }), 500

@app.route("/owner-requests", methods=["GET"])
@jwt_required()
def owner_requests():

    try:

        # Owner email from JWT
        email = get_jwt_identity()

        print("OWNER EMAIL:", email)

        # Find owner record
        owner_response = supabase.table("car_owners") \
            .select("id") \
            .eq("email", email) \
            .single() \
            .execute()

        if not owner_response.data:
            return jsonify({
                "success": False,
                "error": "Owner not found"
            }), 404

        owner_id = owner_response.data["id"]

        print("OWNER ID:", owner_id)

        # Fetch requests for this owner
        response = supabase.table("connections") \
            .select("""
                id,
                status,
                created_at,

                full_name,
                profile_pic_url,
                phone_number,
                location
            """) \
            .eq("owner_id", owner_id) \
            .order("created_at", desc=True) \
            .execute()

        print("OWNER REQUESTS:", response.data)

        return jsonify({
            "success": True,
            "requests": response.data
        }), 200

    except Exception as e:

        print("OWNER REQUESTS ERROR:", str(e))

        return jsonify({
            "success": False,
            "error": str(e)
        }), 500


@app.route("/approve-request", methods=["POST"])
@jwt_required()
def approve_request():

    try:

        # Logged-in owner email from JWT
        owner_email = get_jwt_identity()

        print("OWNER EMAIL:", owner_email)

        data = request.get_json()

        # Request ID coming from frontend
        connection_id = data.get("connection_id")

        if not connection_id:
            return jsonify({
                "success": False,
                "error": "connection_id is required"
            }), 400

        # Find owner using email
        owner_response = supabase.table("owner") \
            .select("id") \
            .eq("email", owner_email) \
            .single() \
            .execute()

        print("OWNER RESPONSE:", owner_response.data)

        if not owner_response.data:
            return jsonify({
                "success": False,
                "error": "Owner not found"
            }), 404

        owner_id = owner_response.data["id"]

        print("OWNER ID:", owner_id)

        # Confirm request exists and belongs to this owner
        request_response = supabase.table("connections") \
            .select("id, status") \
            .eq("id", connection_id) \
            .eq("owner_id", owner_id) \
            .single() \
            .execute()

        print("REQUEST RESPONSE:", request_response.data)

        if not request_response.data:
            return jsonify({
                "success": False,
                "error": "Request not found"
            }), 404

        # Prevent re-approving
        if request_response.data["status"] == "approved":
            return jsonify({
                "success": False,
                "error": "Request already approved"
            }), 400

        # Update pending → approved
        update_response = supabase.table("connections") \
            .update({
                "status": "approved"
            }) \
            .eq("id", connection_id) \
            .eq("owner_id", owner_id) \
            .execute()

        print("UPDATE RESPONSE:", update_response.data)

        return jsonify({
            "success": True,
            "message": "Request approved successfully"
        }), 200

    except Exception as e:

        print("APPROVE REQUEST ERROR:", str(e))

        return jsonify({
            "success": False,
            "error": str(e)
        }), 500


@app.route("/connect-driver", methods=["POST"])
@jwt_required()
def connect_driver():

    try:

        owner_email = get_jwt_identity()

        print("JWT EMAIL:", owner_email)

        data = request.get_json()

        print("REQUEST DATA:", data)

        connection_id = data.get("connection_id")

        print("CONNECTION ID:", connection_id)

        owner_res = supabase.table("owner") \
            .select("id") \
            .eq("email", owner_email) \
            .single() \
            .execute()

        print("OWNER RESPONSE:", owner_res.data)

        if not owner_res.data:
            return jsonify({
                "error": "Owner not found"
            }), 404

        owner_id = owner_res.data["id"]

        print("OWNER ID:", owner_id)

        response = supabase.table("connections") \
            .update({
                "connect": "connected",
                "owner_id": owner_id
            }) \
            .eq("id", connection_id) \
            .execute()

        print("UPDATE RESPONSE:", response.data)

        return jsonify({
            "message": "Driver connected successfully"
        }), 200

    except Exception as e:

        print("FULL ERROR:", str(e))

        return jsonify({
            "error": str(e)
        }), 500



@app.route("/cancel-contract", methods=["POST"])
@jwt_required()
def cancel_contract():

    try:

        driver_id = get_jwt_identity()

        data = request.get_json()

        connection_id = data.get("connection_id")

        if not connection_id:
            return jsonify({
                "success": False,
                "error": "connection_id is required"
            }), 400

        # Verify contract belongs to this driver
        existing = supabase.table("connections") \
            .select("*") \
            .eq("id", connection_id) \
            .eq("driver_id", driver_id) \
            .single() \
            .execute()

        if not existing.data:
            return jsonify({
                "success": False,
                "error": "Contract not found"
            }), 404

        # Cancel / reset contract
        supabase.table("connections") \
            .update({
                "contract_amount": None,
                "work_days": None,
                "contract_status": "inactive",
                "contract_started_at": None,
                "updated_at": datetime.utcnow().isoformat()
            }) \
            .eq("id", connection_id) \
            .execute()

        return jsonify({
            "success": True,
            "message": "Contract cancelled successfully"
        }), 200

    except Exception as e:

        print("CANCEL CONTRACT ERROR:", str(e))

        return jsonify({
            "success": False,
            "error": str(e)
        }), 500
        







        

        

                           

        

            
                    
        







@app.route("/create-remittance-day", methods=["POST"])
@jwt_required()
def create_remittance_day():

    try:

        # =========================================
        # LOGGED IN OWNER
        # =========================================

        owner_email = get_jwt_identity()

        owner_res = (
            supabase.table("owner")
            .select("id")
            .eq("email", owner_email)
            .single()
            .execute()
        )

        if not owner_res.data:
            return jsonify({
                "error": "Owner not found"
            }), 404

        owner_id = owner_res.data["id"]

        # =========================================
        # REQUEST DATA
        # =========================================

        data = request.get_json()

        connection_id = data.get("connection_id")
        amount_paid = float(data.get("amount_paid", 0))

        if not connection_id:
            return jsonify({
                "error": "Connection ID is required"
            }), 400

        if amount_paid <= 0:
            return jsonify({
                "error": "Enter a valid payment amount"
            }), 400

        # =========================================
        # VERIFY ACTIVE CONTRACT BELONGS TO OWNER
        # =========================================

        connection_res = (
            supabase.table("connections")
            .select("id")
            .eq("id", connection_id)
            .eq("owner_id", owner_id)
            .eq("contract_status", "active")
            .single()
            .execute()
        )

        if not connection_res.data:
            return jsonify({
                "error": "Active contract not found"
            }), 404

        # =========================================
        # FIND THE OLDEST REMITTANCE WITH A BALANCE
        # =========================================

        remittance_res = (
            supabase.table("remittance")
            .select("id")
            .eq("connection_id", connection_id)
            .gt("remaining_balance", 0)
            .order("remittance_date", desc=False)
            .order("id", desc=False)
            .limit(1)
            .execute()
        )

        if not remittance_res.data:
            return jsonify({
                "error": "No outstanding remittance found"
            }), 404

        remittance_id = remittance_res.data[0]["id"]

        # =========================================
        # RECORD PAYMENT
        # SQL trigger performs the entire allocation
        # =========================================

        update_res = (
            supabase.table("remittance")
            .update({
                "payment_amount": amount_paid,
                "updated_at": datetime.utcnow().isoformat()
            })
            .eq("id", remittance_id)
            .execute()
        )

        if not update_res.data:
            return jsonify({
                "error": "Failed to record payment"
            }), 500

        return jsonify({
            "message": "Payment recorded successfully"
        }), 200

    except Exception as e:

        print("CREATE REMITTANCE ERROR:", str(e))

        return jsonify({
            "error": str(e)
        }), 500
    


        
@app.route(
    "/payment-installments/<int:connection_id>",
    methods=["GET"]
)
@jwt_required()
def driver_contract_remittance(connection_id):

    try:

        driver_email = get_jwt_identity()

        driver_res = (
            supabase.table("dere")
            .select("id")
            .eq("email", driver_email)
            .single()
            .execute()
        )

        if not driver_res.data:
            return jsonify({"error": "Driver not found"}), 404

        driver_id = driver_res.data["id"]

        connection_res = (
            supabase.table("connections")
            .select("id")
            .eq("id", connection_id)
            .eq("driver_id", driver_id)
            .single()
            .execute()
        )

        if not connection_res.data:
            return jsonify({"error": "Contract not found"}), 404

        # ----------------------------
        # Find latest remittance week
        # ----------------------------
        latest = (
            supabase.table("remittance")
            .select("week_number")
            .eq("connection_id", connection_id)
            .eq("driver_id", driver_id)
            .order("week_number", desc=True)
            .limit(1)
            .execute()
        )

        latest_week = 1

        if latest.data:
            latest_week = latest.data[0]["week_number"]

        # Week requested by frontend
        week = request.args.get("week", type=int)

        if week is None:
            week = latest_week

        remittance_res = (
            supabase.table("remittance")
            .select("""
                id,
                remittance_date,
                day_name,
                week_number,
                expected_amount,
                amount_paid,
                remaining_balance,
                cumulative_balance,
                payment_status,
                payment_type,
                payment_received_at,
                notes,
                created_at
            """)
            .eq("connection_id", connection_id)
            .eq("driver_id", driver_id)
            .eq("week_number", week)
            .order("remittance_date")
            .execute()
        )

        return jsonify({
            "current_week": week,
            "latest_week": latest_week,
            "days": remittance_res.data
        }), 200

    except Exception as e:

        print("DRIVER REMITTANCE ERROR:", str(e))

        return jsonify({
            "error": str(e)
        }), 500




@app.route("/test-gemini", methods=["GET"])
def test_gemini():
    try:
        response = client.models.generate_content(
            model="gemini-2.5-flash",
            contents="Say hello from Gemini."
        )

        return jsonify({
            "success": True,
            "response": response.text
        })

    except Exception as e:
        return jsonify({
            "success": False,
            "error": str(e)
        }), 500                



@app.route("/contract-balance/<int:connection_id>", methods=["GET"])
@jwt_required()
def contract_balance(connection_id):

    try:
        result = supabase.rpc(
            "get_outstanding_balance",
            {
                "p_connection_id": connection_id
            }
        ).execute()

        return jsonify(result.data), 200

    except Exception as e:
        return jsonify({
            "error": str(e)
        }), 500


@app.route("/generate-quotation", methods=["POST"])
def generate_quotation():

    try:

        data = request.get_json() or {}

        # -----------------------------------
        # Accept BOTH formats
        # -----------------------------------

        if "consultation" in data:
            selected = data["consultation"].get("selected", {})
            title = data["consultation"].get(
                "title",
                "Website & Software Development Quotation"
            )
        else:
            selected = data.get("selected", {})
            title = "Website & Software Development Quotation"

        items = []
        total = 0

        # -----------------------------------
        # Helper
        # -----------------------------------

        def add_item(table_name, item_name):

            nonlocal total

            if not item_name:
                return

            result = (
                supabase
                .table(table_name)
                .select("name,description,price")
                .eq("name", item_name)
                .limit(1)
                .execute()
            )

            if not result.data:
                return

            row = result.data[0]

            price = float(row.get("price") or 0)

            items.append({

                "category": table_name.replace("_", " ").title(),

                "service": row["name"],

                "description": row.get("description", ""),

                "price": price

            })

            total += price

        # -----------------------------------
        # Website Type
        # -----------------------------------

        add_item(
            "website_types",
            selected.get("website_type")
        )

        # -----------------------------------
        # Pages
        # -----------------------------------

        for page in selected.get("pages", []):

            add_item(
                "website_pages",
                page
            )

        # -----------------------------------
        # Forms
        # -----------------------------------

        for form in selected.get("forms", []):

            add_item(
                "website_forms",
                form
            )

        # -----------------------------------
        # Features
        # -----------------------------------

        for feature in selected.get("features", []):

            add_item(
                "website_features",
                feature
            )

        return jsonify({

            "success": True,

            "title": title,

            "items": items,

            "total": total,

            "currency": "KES",

            "selected": selected

        })

    except Exception as e:

        logger.exception(e)

        return jsonify({

            "success": False,

            "error": str(e)

        }), 500



        

@app.route("/ai-consultation", methods=["POST"])
def ai_consultation():

    try:

        data = request.get_json() or {}

        conversation = data.get("conversation", [])

        knowledge = data.get("knowledge", {})

        prompt = f"""
You are Tanda AI.

You are an experienced software consultant.

Your ONLY job is to consult the client.

Never generate a quotation.

Use ONLY the supplied knowledge base.

Knowledge Base

{json.dumps(knowledge, indent=2)}

Conversation History

{json.dumps(conversation, indent=2)}

Rules

1. Be friendly and professional.

2. Ask only ONE question at a time.

3. First understand the client's business.

4. If the industry is not found exactly, intelligently choose the closest matching industry from the knowledge base.

5. Recommend the most appropriate website type.

6. Recommend the required pages.

7. Recommend optional pages.

8. Recommend the required forms.

9. Recommend optional forms.

10. Recommend the required features.

11. Recommend optional features.

12. Explain briefly why each recommendation is suitable.

13. Use ONLY names that exist inside the supplied knowledge base.

14. Never invent website types, pages, forms or features.

15. If two industries share similar functionality (for example a school and a training institute), you may reuse the architecture from the closest matching industry.

16. Ask only ONE question at a time.

17. Always include choices whenever possible.

18. Remember previous answers from the conversation history. Never ask the same question twice unless the user changes their answer.

19. When consultation is NOT complete, return ONLY:

{{
    "complete": false,
    "message": "Your next question.",
    "options":[
        "Choice 1",
        "Choice 2",
        "Choice 3"
    ]
}}

20. When consultation IS complete, return ONLY:

{{
    "complete": true,
    "summary":"Brief explanation of the recommended solution.",

    "selected":{{
        "industry":"...",

        "website_type":"...",

        "pages":[
            "..."
        ],

        "forms":[
            "..."
        ],

        "features":[
            "..."
        ]
    }},

    "message":"Everything is ready. Would you like me to generate your quotation now?"
}}

Return ONLY valid JSON.

Do not wrap JSON in markdown.
"""

        response = client.models.generate_content(
            model="gemini-2.5-flash",
            contents=prompt
        )

        text = response.text.strip()

        text = text.replace("```json", "").replace("```", "").strip()

        return jsonify(json.loads(text))

    except Exception as e:

        logger.exception(e)

        return jsonify({
            "error": str(e)
        }), 500


@app.route("/knowledge-base", methods=["GET"])
def knowledge_base():

    try:

        industries = (
            supabase.table("industries")
            .select("*")
            .eq("is_active", True)
            .order("display_order")
            .execute()
        ).data

        website_types = (
            supabase.table("website_types")
            .select("*")
            .eq("is_active", True)
            .order("display_order")
            .execute()
        ).data

        website_pages = (
            supabase.table("website_pages")
            .select("*")
            .eq("is_active", True)
            .order("display_order")
            .execute()
        ).data

        website_forms = (
            supabase.table("website_forms")
            .select("*")
            .eq("is_active", True)
            .order("display_order")
            .execute()
        ).data

        website_features = (
            supabase.table("website_features")
            .select("*")
            .eq("is_active", True)
            .order("display_order")
            .execute()
        ).data

        industry_requirements = (
            supabase.table("industry_requirements")
            .select("*")
            .order("display_order")
            .execute()
        ).data

        feature_dependencies = (
            supabase.table("feature_dependencies")
            .select("*")
            .execute()
        ).data

        return jsonify({

            "industries": industries,

            "website_types": website_types,

            "website_pages": website_pages,

            "website_forms": website_forms,

            "website_features": website_features,

            "industry_requirements": industry_requirements,

            "feature_dependencies": feature_dependencies

        })

    except Exception as e:

        logger.exception(e)

        return jsonify({

            "error": str(e)

        }), 500





# ============================================================
# SCHOOL ROUTES (all code lives in sch.py)
# Keep this block ABOVE "RUN APP" and BELOW all driver routes.
# ============================================================
from sch import register_school
register_school(app, supabase, limiter, send_mailjet_html)


# ============================================================
# RUN APP
# ============================================================
if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    debug_mode = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(host="0.0.0.0", port=port, debug=debug_mode)
