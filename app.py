from flask import Flask, render_template, request, redirect, session, url_for, flash, send_from_directory
import sqlite3
import os
import hmac
import secrets
import uuid
import re
import math
from datetime import date, time
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
IS_PRODUCTION = os.environ.get("ECOSMART_ENV", "development").lower() == "production"
SECRET_KEY = os.environ.get("ECOSMART_SECRET_KEY")

# Local demo defaults keep the existing admin login working.
# Production must provide its own secret key and administrator credentials.
if IS_PRODUCTION and not SECRET_KEY:
    raise RuntimeError("Set ECOSMART_SECRET_KEY before starting EcoSmart in production.")

app.secret_key = SECRET_KEY or os.urandom(32)
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024  # 8 MB upload limit
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = IS_PRODUCTION

ADMIN_EMAIL = os.environ.get("ECOSMART_ADMIN_EMAIL", "" if IS_PRODUCTION else "admin@ecosmart.com").strip().lower()
ADMIN_PASSWORD = os.environ.get("ECOSMART_ADMIN_PASSWORD", "" if IS_PRODUCTION else "EcoSmart@123")
if IS_PRODUCTION and (not ADMIN_EMAIL or len(ADMIN_PASSWORD) < 16):
    raise RuntimeError("Production requires ECOSMART_ADMIN_EMAIL and an ECOSMART_ADMIN_PASSWORD of at least 16 characters.")
DB_NAME = "database.db"

@app.before_request
def protect_post_requests():
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    if request.method == "POST":
        submitted_token = request.form.get("_csrf_token", "")
        if not submitted_token or not hmac.compare_digest(submitted_token, token):
            return "The form expired or could not be verified. Please refresh the page and try again.", 400

@app.context_processor
def inject_csrf_token():
    return {"csrf_token": session.get("_csrf_token", "")}



def get_db():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn


def login_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("signin"))
        return view(*args, **kwargs)
    return wrapped_view


def init_db():
    conn = get_db()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
    """)
    user_columns = {row["name"] for row in conn.execute("PRAGMA table_info(users)")}
    if "role" not in user_columns:
        conn.execute("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'both'")
    if "phone" not in user_columns:
        conn.execute("ALTER TABLE users ADD COLUMN phone TEXT")

    conn.execute("""
        CREATE TABLE IF NOT EXISTS pickup_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            address TEXT NOT NULL,
            waste_type TEXT NOT NULL,
            pickup_date TEXT,
            details TEXT,
            status TEXT DEFAULT 'Pending'
        )
    """)

    pickup_columns = {row["name"] for row in conn.execute("PRAGMA table_info(pickup_requests)")}
    for column, definition in {
        "pickup_date": "TEXT",
        "details": "TEXT",
        "status": "TEXT DEFAULT 'Pending'"
    }.items():
        if column not in pickup_columns:
            conn.execute(f"ALTER TABLE pickup_requests ADD COLUMN {column} {definition}")

    conn.execute("""
        CREATE TABLE IF NOT EXISTS marketplace_listings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            seller_id INTEGER,
            seller_name TEXT NOT NULL,
            item_name TEXT NOT NULL,
            category TEXT NOT NULL,
            quantity TEXT NOT NULL,
            expected_price REAL NOT NULL DEFAULT 0,
            location TEXT NOT NULL,
            contact_email TEXT,
            description TEXT,
            image_filename TEXT,
            status TEXT NOT NULL DEFAULT 'Available',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)
    listing_columns = {row["name"] for row in conn.execute("PRAGMA table_info(marketplace_listings)")}
    listing_migrations = {
        "seller_id": "INTEGER",
        "status": "TEXT NOT NULL DEFAULT 'Available'",
        "created_at": "TEXT",
        "image_filename": "TEXT"
    }
    for column, definition in listing_migrations.items():
        if column not in listing_columns:
            conn.execute(f"ALTER TABLE marketplace_listings ADD COLUMN {column} {definition}")

    conn.execute("""
        CREATE TABLE IF NOT EXISTS marketplace_offers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            listing_id INTEGER NOT NULL,
            buyer_id INTEGER NOT NULL,
            offer_price REAL NOT NULL,
            message TEXT,
            status TEXT NOT NULL DEFAULT 'Pending',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (listing_id) REFERENCES marketplace_listings(id),
            FOREIGN KEY (buyer_id) REFERENCES users(id)
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS marketplace_collections (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            listing_id INTEGER NOT NULL,
            offer_id INTEGER NOT NULL,
            seller_id INTEGER NOT NULL,
            buyer_id INTEGER NOT NULL,
            collection_date TEXT,
            collection_time TEXT,
            collection_location TEXT,
            notes TEXT,
            status TEXT NOT NULL DEFAULT 'Arrange Collection',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (listing_id) REFERENCES marketplace_listings(id),
            FOREIGN KEY (offer_id) REFERENCES marketplace_offers(id)
        )
    """)

    collection_columns = {row["name"] for row in conn.execute("PRAGMA table_info(marketplace_collections)")}
    if "collection_time" not in collection_columns:
        conn.execute("ALTER TABLE marketplace_collections ADD COLUMN collection_time TEXT")

    conn.execute("""
        CREATE TABLE IF NOT EXISTS waste_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            location TEXT NOT NULL,
            problem_type TEXT NOT NULL,
            description TEXT NOT NULL,
            status TEXT DEFAULT 'Submitted',
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)
    report_columns = {row["name"] for row in conn.execute("PRAGMA table_info(waste_reports)")}
    if "user_id" not in report_columns:
        conn.execute("ALTER TABLE waste_reports ADD COLUMN user_id INTEGER")

    conn.execute("""
        CREATE TABLE IF NOT EXISTS recycling_centres (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            address TEXT NOT NULL,
            materials TEXT NOT NULL,
            contact TEXT DEFAULT ''
        )
    """)

    conn.commit()
    conn.close()


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        role = request.form.get("role", "both")

        if role not in {"seller", "recycler", "both"}:
            role = "both"
        if not name or not email or len(password) < 6:
            return render_template("signup.html", error="Enter your details and use a password with at least 6 characters.")

        try:
            conn = get_db()
            conn.execute(
                "INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)",
                (name, email, generate_password_hash(password), role)
            )
            conn.commit()
            conn.close()
            flash("Account created. Please sign in.")
            return redirect(url_for("signin"))
        except sqlite3.IntegrityError:
            return render_template("signup.html", error="This email is already registered.")

    return render_template("signup.html")


@app.route("/signin", methods=["GET", "POST"])
def signin():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        conn = get_db()
        user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        conn.close()

        if user and check_password_hash(user["password"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["user_name"] = user["name"]
            session["user_role"] = user["role"] if "role" in user.keys() else "both"
            return redirect(url_for("dashboard"))

        return render_template("signin.html", error="Invalid email or password.")

    return render_template("signin.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("home"))


@app.route("/update-role", methods=["POST"])
@login_required
def update_role():
    new_role = request.form.get("role", "")
    if new_role not in {"seller", "recycler", "both"}:
        flash("Please choose a valid account type.")
        return redirect(url_for("dashboard"))

    conn = get_db()
    user_id = session["user_id"]
    has_seller_activity = conn.execute(
        "SELECT 1 FROM marketplace_listings WHERE seller_id = ? LIMIT 1",
        (user_id,)
    ).fetchone() is not None
    has_buyer_activity = conn.execute(
        "SELECT 1 FROM marketplace_offers WHERE buyer_id = ? LIMIT 1",
        (user_id,)
    ).fetchone() is not None

    # Keep both workspaces available when this account already has activity
    # that would otherwise become inaccessible after a one-sided role change.
    effective_role = new_role
    if (new_role == "seller" and has_buyer_activity) or (new_role == "recycler" and has_seller_activity):
        effective_role = "both"

    conn.execute("UPDATE users SET role = ? WHERE id = ?", (effective_role, user_id))
    conn.commit()
    conn.close()
    session["user_role"] = effective_role
    if effective_role != new_role:
        flash("This account already has activity on both sides of the marketplace. Both seller and buyer features have been kept available.")
    else:
        flash("Account type updated. Your dashboard now shows the correct features.")
    return redirect(url_for("dashboard"))


@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html", user_name=session.get("user_name", "User"), role=session.get("user_role", "both"))


@app.route("/marketplace", methods=["GET", "POST"])
@login_required
def marketplace():
    user_id = session["user_id"]
    role = session.get("user_role", "both")

    if request.method == "POST":
        action = request.form.get("action", "")
        conn = get_db()

        if action == "create_listing":
            if role not in {"seller", "both"}:
                conn.close()
                flash("Your account is set up as a recycler/buyer. Choose a seller or both role to list materials.")
                return redirect(url_for("marketplace"))

            item_name = request.form.get("item_name", "").strip()
            category = request.form.get("category", "").strip()
            quantity = request.form.get("quantity", "").strip()
            location = request.form.get("location", "").strip()
            description = request.form.get("description", "").strip()
            try:
                expected_price = float(request.form.get("expected_price", "0"))
                if not math.isfinite(expected_price) or expected_price < 0 or expected_price > 100000000:
                    raise ValueError
            except (TypeError, ValueError):
                conn.close()
                flash("Enter a valid expected price between ₹0 and ₹10 crore.")
                return redirect(url_for("marketplace"))

            quantity_match = re.fullmatch(
                r"(\d+(?:\.\d{1,2})?)\s*(kg|kgs|kilograms?|g|grams?|tonnes?|tons?|t)",
                quantity.lower()
            )
            allowed_categories = {"Plastic", "Paper and cardboard", "Metal", "Glass", "E-waste", "Textiles", "Other"}
            if not all([item_name, category, quantity, location]):
                conn.close()
                flash("Please complete all required listing fields.")
                return redirect(url_for("marketplace"))
            if len(item_name) > 100 or len(location) > 120 or len(description) > 500:
                conn.close()
                flash("Please keep the material name, location and description within the displayed character limits.")
                return redirect(url_for("marketplace"))
            if category not in allowed_categories:
                conn.close()
                flash("Please choose a valid material category.")
                return redirect(url_for("marketplace"))
            if not quantity_match or float(quantity_match.group(1)) <= 0 or float(quantity_match.group(1)) > 100000:
                conn.close()
                flash("Enter a quantity greater than 0 and up to 100,000 using kg, g or tonnes (example: 20 kg).")
                return redirect(url_for("marketplace"))

            image_file = request.files.get("listing_image")
            image_filename = None
            if image_file and image_file.filename:
                extension = os.path.splitext(image_file.filename)[1].lower()
                allowed_image_types = {
                    ".jpg": ("image/jpeg",),
                    ".jpeg": ("image/jpeg",),
                    ".png": ("image/png",),
                    ".webp": ("image/webp",)
                }
                if extension not in allowed_image_types or image_file.mimetype not in allowed_image_types[extension]:
                    conn.close()
                    flash("Upload a JPG, PNG or WEBP image.")
                    return redirect(url_for("marketplace") + "#sell")
                image_data = image_file.stream.read(5 * 1024 * 1024 + 1)
                valid_signature = (
                    (extension in {".jpg", ".jpeg"} and image_data.startswith(bytes([255, 216, 255]))) or
                    (extension == ".png" and image_data.startswith(bytes([137, 80, 78, 71, 13, 10, 26, 10]))) or
                    (extension == ".webp" and image_data.startswith(b"RIFF") and image_data[8:12] == b"WEBP")
                )
                if len(image_data) > 5 * 1024 * 1024 or not valid_signature:
                    conn.close()
                    flash("The image must be a valid JPG, PNG or WEBP file up to 5 MB.")
                    return redirect(url_for("marketplace") + "#sell")
                image_filename = uuid.uuid4().hex + extension
                os.makedirs("uploads", exist_ok=True)
                with open(os.path.join("uploads", image_filename), "wb") as saved_image:
                    saved_image.write(image_data)

            seller = conn.execute("SELECT name, email FROM users WHERE id = ?", (user_id,)).fetchone()
            conn.execute("""
                INSERT INTO marketplace_listings
                (seller_id, seller_name, item_name, category, quantity, expected_price,
                 location, contact_email, description, image_filename, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Available')
            """, (user_id, seller["name"], item_name, category, quantity, expected_price,
                  location, seller["email"], description, image_filename))
            conn.commit()
            conn.close()
            flash("Your recyclable material has been listed.")
            return redirect(url_for("marketplace"))

        if action == "make_offer":
            if role not in {"recycler", "both"}:
                conn.close()
                flash("Your account is set up as a seller. You can list materials and manage buyer offers, but only recycler/buyer accounts can make purchase offers.")
                return redirect(url_for("marketplace"))

            listing_id = request.form.get("listing_id", type=int)
            message = request.form.get("message", "").strip()
            try:
                offer_price = float(request.form.get("offer_price", ""))
                if not math.isfinite(offer_price) or offer_price <= 0 or offer_price > 100000000:
                    raise ValueError
            except (TypeError, ValueError):
                conn.close()
                flash("Enter an offer greater than ₹0 and no more than ₹10 crore.")
                return redirect(url_for("marketplace"))
            if len(message) > 250:
                conn.close()
                flash("Keep your offer message within 250 characters.")
                return redirect(url_for("marketplace"))

            listing = conn.execute(
                "SELECT seller_id, status FROM marketplace_listings WHERE id = ?",
                (listing_id,)
            ).fetchone()
            if not listing or listing["status"] != "Available" or listing["seller_id"] == user_id:
                conn.close()
                flash("This listing is no longer available for offers.")
                return redirect(url_for("marketplace"))

            existing_offer = conn.execute("""
                SELECT id FROM marketplace_offers
                WHERE listing_id = ? AND buyer_id = ? AND status = 'Pending'
                LIMIT 1
            """, (listing_id, user_id)).fetchone()
            if existing_offer:
                conn.close()
                flash("You already have a pending offer for this listing. Wait for the seller to respond before sending another.")
                return redirect(url_for("marketplace"))

            conn.execute("""
                INSERT INTO marketplace_offers (listing_id, buyer_id, offer_price, message)
                VALUES (?, ?, ?, ?)
            """, (listing_id, user_id, offer_price, message))
            conn.commit()
            conn.close()
            flash("Your offer has been sent to the seller.")
            return redirect(url_for("marketplace"))

        if action == "edit_listing":
            listing_id = request.form.get("listing_id", type=int)
            listing = conn.execute(
                "SELECT seller_id, status FROM marketplace_listings WHERE id = ?",
                (listing_id,)
            ).fetchone()
            if not listing or listing["seller_id"] != user_id or listing["status"] != "Available":
                conn.close()
                flash("You can edit only your own available listings.")
                return redirect(url_for("marketplace") + "#my-listings")

            existing_offers = conn.execute(
                "SELECT id FROM marketplace_offers WHERE listing_id = ? LIMIT 1",
                (listing_id,)
            ).fetchone()
            if existing_offers:
                conn.close()
                flash("This listing cannot be edited because a buyer has already sent an offer.")
                return redirect(url_for("marketplace") + "#my-listings")

            item_name = request.form.get("item_name", "").strip()
            category = request.form.get("category", "").strip()
            quantity = request.form.get("quantity", "").strip()
            location = request.form.get("location", "").strip()
            description = request.form.get("description", "").strip()
            try:
                expected_price = float(request.form.get("expected_price", "0"))
                if not math.isfinite(expected_price) or expected_price < 0 or expected_price > 100000000:
                    raise ValueError
            except (TypeError, ValueError):
                conn.close()
                flash("Enter a valid expected price between ₹0 and ₹10 crore.")
                return redirect(url_for("marketplace") + "#my-listings")

            quantity_match = re.fullmatch(
                r"(\d+(?:\.\d{1,2})?)\s*(kg|kgs|kilograms?|g|grams?|tonnes?|tons?|t)",
                quantity.lower()
            )
            allowed_categories = {"Plastic", "Paper and cardboard", "Metal", "Glass", "E-waste", "Textiles", "Other"}
            if not all([item_name, category, quantity, location]):
                conn.close()
                flash("Please complete all required listing fields.")
                return redirect(url_for("marketplace") + "#my-listings")
            if len(item_name) > 100 or len(location) > 120 or len(description) > 500:
                conn.close()
                flash("Please keep the material name, location and description within the displayed character limits.")
                return redirect(url_for("marketplace") + "#my-listings")
            if category not in allowed_categories:
                conn.close()
                flash("Please choose a valid material category.")
                return redirect(url_for("marketplace") + "#my-listings")
            if not quantity_match or float(quantity_match.group(1)) <= 0 or float(quantity_match.group(1)) > 100000:
                conn.close()
                flash("Enter a quantity greater than 0 and up to 100,000 using kg, g or tonnes (example: 20 kg).")
                return redirect(url_for("marketplace") + "#my-listings")

            current_image = conn.execute(
                "SELECT image_filename FROM marketplace_listings WHERE id = ? AND seller_id = ?",
                (listing_id, user_id)
            ).fetchone()
            old_image_filename = current_image["image_filename"] if current_image else None
            new_image_filename = old_image_filename
            remove_image = request.form.get("remove_listing_image") == "yes"
            image_file = request.files.get("listing_image")
            if remove_image:
                new_image_filename = None
            elif image_file and image_file.filename:
                extension = os.path.splitext(image_file.filename)[1].lower()
                allowed_image_types = {".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png", ".webp": "image/webp"}
                if extension not in allowed_image_types or image_file.mimetype != allowed_image_types[extension]:
                    conn.close()
                    flash("Upload a JPG, PNG or WEBP image.")
                    return redirect(url_for("marketplace") + "#my-listings")
                image_data = image_file.stream.read(5 * 1024 * 1024 + 1)
                valid_signature = (
                    (extension in {".jpg", ".jpeg"} and image_data.startswith(bytes([255, 216, 255]))) or
                    (extension == ".png" and image_data.startswith(bytes([137, 80, 78, 71, 13, 10, 26, 10]))) or
                    (extension == ".webp" and image_data.startswith(b"RIFF") and image_data[8:12] == b"WEBP")
                )
                if len(image_data) > 5 * 1024 * 1024 or not valid_signature:
                    conn.close()
                    flash("The image must be a valid JPG, PNG or WEBP file up to 5 MB.")
                    return redirect(url_for("marketplace") + "#my-listings")
                new_image_filename = uuid.uuid4().hex + extension
                os.makedirs("uploads", exist_ok=True)
                with open(os.path.join("uploads", new_image_filename), "wb") as saved_image:
                    saved_image.write(image_data)

            conn.execute("""
                UPDATE marketplace_listings
                SET item_name = ?, category = ?, quantity = ?, expected_price = ?,
                    location = ?, description = ?, image_filename = ?
                WHERE id = ? AND seller_id = ? AND status = 'Available'
            """, (item_name, category, quantity, expected_price, location, description,
                  new_image_filename, listing_id, user_id))
            conn.commit()
            conn.close()
            if old_image_filename and old_image_filename != new_image_filename:
                old_image_path = os.path.join("uploads", os.path.basename(old_image_filename))
                if os.path.isfile(old_image_path):
                    os.remove(old_image_path)
            flash("Your listing details and photo have been updated.")
            return redirect(url_for("marketplace") + "#my-listings")

        if action == "withdraw_listing":
            listing_id = request.form.get("listing_id", type=int)
            listing = conn.execute(
                "SELECT seller_id, status FROM marketplace_listings WHERE id = ?",
                (listing_id,)
            ).fetchone()
            if not listing or listing["seller_id"] != user_id or listing["status"] != "Available":
                conn.close()
                flash("You can withdraw only your own available listings.")
                return redirect(url_for("marketplace") + "#my-listings")

            conn.execute(
                "UPDATE marketplace_listings SET status = 'Withdrawn' WHERE id = ?",
                (listing_id,)
            )
            conn.execute(
                "UPDATE marketplace_offers SET status = 'Rejected' WHERE listing_id = ? AND status = 'Pending'",
                (listing_id,)
            )
            conn.commit()
            conn.close()
            flash("Your listing has been withdrawn. Any pending offers were closed.")
            return redirect(url_for("marketplace") + "#my-listings")

        if action == "accept_offer":
            offer_id = request.form.get("offer_id", type=int)
            offer = conn.execute("""
                SELECT o.id, o.listing_id, o.status, l.seller_id, l.status AS listing_status
                FROM marketplace_offers o
                JOIN marketplace_listings l ON l.id = o.listing_id
                WHERE o.id = ?
            """, (offer_id,)).fetchone()

            if not offer or offer["seller_id"] != user_id or offer["status"] != "Pending" or offer["listing_status"] != "Available":
                conn.close()
                flash("You cannot accept this offer.")
                return redirect(url_for("marketplace"))

            conn.execute("UPDATE marketplace_offers SET status = 'Rejected' WHERE listing_id = ? AND id != ? AND status = 'Pending'",
                         (offer["listing_id"], offer_id))
            conn.execute("UPDATE marketplace_offers SET status = 'Accepted' WHERE id = ?", (offer_id,))
            conn.execute("UPDATE marketplace_listings SET status = 'Offer Accepted' WHERE id = ?", (offer["listing_id"],))
            existing = conn.execute("SELECT id FROM marketplace_collections WHERE offer_id = ?", (offer_id,)).fetchone()
            if not existing:
                buyer_id = conn.execute("SELECT buyer_id FROM marketplace_offers WHERE id = ?", (offer_id,)).fetchone()["buyer_id"]
                conn.execute("""
                    INSERT INTO marketplace_collections (listing_id, offer_id, seller_id, buyer_id)
                    VALUES (?, ?, ?, ?)
                """, (offer["listing_id"], offer_id, user_id, buyer_id))
            conn.commit()
            conn.close()
            flash("Offer accepted. The seller and recycler can now arrange collection.")
            return redirect(url_for("marketplace") + "#collections")

        if action == "save_contact":
            phone = request.form.get("phone", "").strip()
            if not re.fullmatch(r"[+0-9() .-]{7,20}", phone):
                conn.close()
                flash("Enter a valid phone number.")
                return redirect(url_for("marketplace") + "#collections")
            conn.execute("UPDATE users SET phone = ? WHERE id = ?", (phone, user_id))
            conn.commit()
            conn.close()
            flash("Your contact number has been saved.")
            return redirect(url_for("marketplace") + "#collections")

        if action == "schedule_collection":
            collection_id = request.form.get("collection_id", type=int)
            collection_date = request.form.get("collection_date", "").strip()
            collection_time = request.form.get("collection_time", "").strip()
            collection_location = request.form.get("collection_location", "").strip()
            notes = request.form.get("notes", "").strip()
            collection = conn.execute(
                """SELECT seller_id, buyer_id, status, collection_date, collection_location
                   FROM marketplace_collections WHERE id = ?""",
                (collection_id,)
            ).fetchone()
            if not collection or user_id not in (collection["seller_id"], collection["buyer_id"]):
                conn.close()
                flash("You cannot update this collection.")
                return redirect(url_for("marketplace"))
            if collection["status"] != "Arrange Collection" or collection["collection_date"] or collection["collection_location"]:
                conn.close()
                flash("Pickup details have already been saved for this deal.")
                return redirect(url_for("marketplace") + "#collections")
            try:
                date.fromisoformat(collection_date)
                time.fromisoformat(collection_time)
            except (TypeError, ValueError):
                conn.close()
                flash("Enter a valid pickup date and time.")
                return redirect(url_for("marketplace") + "#collections")
            if not collection_location or len(collection_location) > 160 or len(notes) > 300:
                conn.close()
                flash("Enter an agreed pickup point (up to 160 characters). Notes can contain up to 300 characters.")
                return redirect(url_for("marketplace") + "#collections")
            conn.execute("""
                UPDATE marketplace_collections
                SET collection_date = ?, collection_time = ?, collection_location = ?, notes = ?, status = 'Scheduled'
                WHERE id = ? AND status = 'Arrange Collection'
            """, (collection_date, collection_time, collection_location, notes, collection_id))
            conn.commit()
            conn.close()
            flash("Collection details saved.")
            return redirect(url_for("marketplace") + "#collections")

        if action == "update_collection":
            collection_id = request.form.get("collection_id", type=int)
            new_status = request.form.get("status", "")
            if new_status not in {"On the way", "Arrived", "Collected", "Completed"}:
                conn.close()
                flash("Invalid collection status.")
                return redirect(url_for("marketplace") + "#collections")
            collection = conn.execute(
                "SELECT seller_id, buyer_id, status FROM marketplace_collections WHERE id = ?",
                (collection_id,)
            ).fetchone()
            if not collection or user_id not in (collection["seller_id"], collection["buyer_id"]):
                conn.close()
                flash("You cannot update this collection.")
                return redirect(url_for("marketplace") + "#collections")
            required_previous_status = {
                "On the way": "Scheduled",
                "Arrived": "On the way",
                "Collected": "Arrived"
            }
            if new_status in required_previous_status:
                if user_id != collection["buyer_id"] or collection["status"] != required_previous_status[new_status]:
                    conn.close()
                    flash("The selected buyer must update pickup steps in order.")
                    return redirect(url_for("marketplace") + "#collections")
            if new_status == "Completed":
                if user_id != collection["seller_id"] or collection["status"] != "Collected":
                    conn.close()
                    flash("The seller can confirm completion after the buyer marks the waste as collected.")
                    return redirect(url_for("marketplace") + "#collections")
            conn.execute("UPDATE marketplace_collections SET status = ? WHERE id = ?", (new_status, collection_id))
            if new_status == "Completed":
                conn.execute("UPDATE marketplace_listings SET status = 'Completed' WHERE id = (SELECT listing_id FROM marketplace_collections WHERE id = ?)",
                             (collection_id,))
            conn.commit()
            conn.close()
            flash("Collection status updated.")
            return redirect(url_for("marketplace") + "#collections")

        conn.close()
        flash("Please choose a valid marketplace action.")
        return redirect(url_for("marketplace"))

    search_text = request.args.get("q", "").strip()[:100]
    category_filter = request.args.get("category", "").strip()[:80]
    location_filter = request.args.get("location", "").strip()[:120]
    sort_by = request.args.get("sort", "newest").strip()
    allowed_sorts = {
        "newest": "l.id DESC",
        "oldest": "l.id ASC",
        "price_low": "l.expected_price ASC, l.id DESC",
        "price_high": "l.expected_price DESC, l.id DESC"
    }
    if sort_by not in allowed_sorts:
        sort_by = "newest"
    min_price_text = request.args.get("min_price", "").strip()
    max_price_text = request.args.get("max_price", "").strip()
    min_price = None
    max_price = None
    price_filter_valid = True
    try:
        if min_price_text:
            min_price = float(min_price_text)
            if not math.isfinite(min_price) or min_price < 0:
                raise ValueError
        if max_price_text:
            max_price = float(max_price_text)
            if not math.isfinite(max_price) or max_price < 0:
                raise ValueError
        if min_price is not None and max_price is not None and min_price > max_price:
            raise ValueError
    except (TypeError, ValueError):
        price_filter_valid = False
        min_price = None
        max_price = None
        flash("Enter valid non-negative prices, with the minimum not greater than the maximum.")

    conn = get_db()
    listing_sql = """
        SELECT l.*, u.name AS seller_display_name
        FROM marketplace_listings l
        LEFT JOIN users u ON u.id = l.seller_id
        WHERE l.status = 'Available'
    """
    listing_params = []
    if search_text:
        listing_sql += " AND l.item_name LIKE ?"
        listing_params.append(f"%{search_text}%")
    if category_filter:
        listing_sql += " AND l.category = ?"
        listing_params.append(category_filter)
    if location_filter:
        listing_sql += " AND l.location LIKE ?"
        listing_params.append(f"%{location_filter}%")
    if price_filter_valid and min_price is not None:
        listing_sql += " AND l.expected_price >= ?"
        listing_params.append(min_price)
    if price_filter_valid and max_price is not None:
        listing_sql += " AND l.expected_price <= ?"
        listing_params.append(max_price)
    listing_sql += " ORDER BY " + allowed_sorts[sort_by]
    listings = conn.execute(listing_sql, listing_params).fetchall()
    listing_categories = [row[0] for row in conn.execute(
        "SELECT DISTINCT category FROM marketplace_listings WHERE status = 'Available' AND category IS NOT NULL AND category != '' ORDER BY category"
    ).fetchall()]
    listing_locations = [row[0] for row in conn.execute(
        "SELECT DISTINCT location FROM marketplace_listings WHERE status = 'Available' AND location IS NOT NULL AND location != '' ORDER BY location"
    ).fetchall()]

    my_listings = conn.execute("""
        SELECT * FROM marketplace_listings WHERE seller_id = ? ORDER BY id DESC
    """, (user_id,)).fetchall()

    offers_by_listing = {}
    for listing in my_listings:
        offers_by_listing[listing["id"]] = conn.execute("""
            SELECT o.*, u.name AS buyer_name
            FROM marketplace_offers o
            JOIN users u ON u.id = o.buyer_id
            WHERE o.listing_id = ? ORDER BY o.id DESC
        """, (listing["id"],)).fetchall()

    my_offers = conn.execute("""
        SELECT o.*, l.item_name, l.category, l.status AS listing_status, u.name AS seller_name
        FROM marketplace_offers o
        JOIN marketplace_listings l ON l.id = o.listing_id
        LEFT JOIN users u ON u.id = l.seller_id
        WHERE o.buyer_id = ? ORDER BY o.id DESC
    """, (user_id,)).fetchall()

    collections = conn.execute("""
        SELECT c.*, l.item_name, l.category, l.quantity,
               seller.name AS seller_name, seller.email AS seller_email,
               seller.phone AS seller_phone, buyer.name AS buyer_name,
               buyer.email AS buyer_email, buyer.phone AS buyer_phone,
               o.offer_price
        FROM marketplace_collections c
        JOIN marketplace_listings l ON l.id = c.listing_id
        JOIN users seller ON seller.id = c.seller_id
        JOIN users buyer ON buyer.id = c.buyer_id
        JOIN marketplace_offers o ON o.id = c.offer_id
        WHERE c.seller_id = ? OR c.buyer_id = ?
        ORDER BY c.id DESC
    """, (user_id, user_id)).fetchall()
    conn.close()

    return render_template(
        "marketplace.html",
        listings=listings,
        my_listings=my_listings,
        offers_by_listing=offers_by_listing,
        my_offers=my_offers,
        collections=collections,
        user_name=session.get("user_name", "User"),
        role=role,
        current_user_id=user_id,
        search_text=search_text,
        category_filter=category_filter,
        location_filter=location_filter,
        sort_by=sort_by,
        min_price_text=min_price_text,
        max_price_text=max_price_text,
        listing_categories=listing_categories,
        listing_locations=listing_locations
    )


@app.route("/listing/<int:listing_id>")
@login_required
def listing_details(listing_id):
    conn = get_db()
    listing = conn.execute("""
        SELECT l.*, u.name AS seller_display_name
        FROM marketplace_listings l
        LEFT JOIN users u ON u.id = l.seller_id
        WHERE l.id = ? AND l.status = 'Available'
    """, (listing_id,)).fetchone()
    conn.close()

    if not listing:
        flash("This listing is no longer available.")
        return redirect(url_for("marketplace"))

    return render_template(
        "listing_details.html",
        listing=listing,
        current_user_id=session["user_id"],
        role=session.get("user_role", "both")
    )



@app.route("/pickup-tracking", methods=["GET"])
@login_required
def pickup_tracking():
    user_id = session["user_id"]
    conn = get_db()
    collections = conn.execute("""
        SELECT c.*, l.item_name, l.category, l.quantity,
               seller.name AS seller_name, seller.email AS seller_email,
               seller.phone AS seller_phone, buyer.name AS buyer_name,
               buyer.email AS buyer_email, buyer.phone AS buyer_phone,
               o.offer_price
        FROM marketplace_collections c
        JOIN marketplace_listings l ON l.id = c.listing_id
        JOIN users seller ON seller.id = c.seller_id
        JOIN users buyer ON buyer.id = c.buyer_id
        JOIN marketplace_offers o ON o.id = c.offer_id
        WHERE c.seller_id = ? OR c.buyer_id = ?
        ORDER BY c.id DESC
    """, (user_id, user_id)).fetchall()
    conn.close()
    return render_template(
        "pickup_tracking.html",
        collections=collections,
        current_user_id=user_id,
        user_name=session.get("user_name", "User")
    )


@app.route("/pickup")
@login_required
def pickup():
    return redirect(url_for("marketplace") + "#collections")


@app.route("/pickup/status")
@login_required
def pickup_status():
    return redirect(url_for("marketplace") + "#collections")


@app.route("/waste-guide")
def waste_guide():
    return render_template("waste_guide.html")


@app.route("/eco-impact")
def eco_impact():
    conn = get_db()
    total_pickups = conn.execute("SELECT COUNT(*) FROM marketplace_collections").fetchone()[0]
    completed_pickups = conn.execute(
        "SELECT COUNT(*) FROM marketplace_collections WHERE status = 'Completed'"
    ).fetchone()[0]
    total_reports = conn.execute("SELECT COUNT(*) FROM waste_reports").fetchone()[0]
    resolved_reports = conn.execute(
        "SELECT COUNT(*) FROM waste_reports WHERE status = 'Resolved'"
    ).fetchone()[0]
    conn.close()
    return render_template(
        "eco_impact.html",
        total_pickups=total_pickups,
        completed_pickups=completed_pickups,
        total_reports=total_reports,
        resolved_reports=resolved_reports
    )


@app.route("/recycling-centers")
def recycling_centers():
    return render_template("recycling_centers.html")


@app.route("/report-problem", methods=["GET", "POST"])
@login_required
def report_problem():
    user_id = session["user_id"]
    conn = get_db()

    if request.method == "POST":
        location = request.form.get("location", "").strip()
        problem_type = request.form.get("problem_type", "").strip()
        description = request.form.get("description", "").strip()
        if not all([location, problem_type, description]):
            reports = conn.execute("""
                SELECT id, location, problem_type, description, status
                FROM waste_reports WHERE user_id = ? ORDER BY id DESC
            """, (user_id,)).fetchall()
            conn.close()
            return render_template(
                "report_problem.html", submitted=False, error="Please complete all fields.", reports=reports
            )

        conn.execute("""
            INSERT INTO waste_reports (user_id, location, problem_type, description)
            VALUES (?, ?, ?, ?)
        """, (user_id, location, problem_type, description))
        conn.commit()
        submitted = True
    else:
        submitted = False

    reports = conn.execute("""
        SELECT id, location, problem_type, description, status
        FROM waste_reports
        WHERE user_id = ?
        ORDER BY id DESC
    """, (user_id,)).fetchall()
    conn.close()
    return render_template("report_problem.html", submitted=submitted, reports=reports)


@app.route("/my-reports")
@login_required
def my_reports():
    # Keep old links working, but show the report history inside the reporting page.
    return redirect(url_for("report_problem") + "#my-reports")


@app.route("/waste-reports")
def waste_reports():
    if not session.get("is_admin"):
        return redirect("/admin-login")

    conn = get_db()
    reports = conn.execute("""
        SELECT id, location, problem_type, description, status
        FROM waste_reports ORDER BY id DESC
    """).fetchall()
    conn.close()
    return render_template("waste_reports.html", reports=reports)


@app.route("/update_waste_report/<int:report_id>", methods=["POST"])
def update_waste_report(report_id):
    if not session.get("is_admin"):
        return redirect("/admin-login")
    status = request.form.get("status", "Submitted")
    if status not in {"Submitted", "In Progress", "Resolved"}:
        return "Invalid report status.", 400
    conn = get_db()
    conn.execute("UPDATE waste_reports SET status = ? WHERE id = ?", (status, report_id))
    conn.commit()
    conn.close()
    return redirect("/waste-reports")


@app.route("/admin-login", methods=["GET", "POST"])
def admin_login():
    error = None
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if ADMIN_EMAIL and ADMIN_PASSWORD and hmac.compare_digest(email, ADMIN_EMAIL) and hmac.compare_digest(password, ADMIN_PASSWORD):
            session.clear()
            session["is_admin"] = True
            return redirect("/admin")
        error = "Invalid administrator email or password."
    return render_template("admin_login.html", error=error)


@app.route("/admin")
def admin_dashboard():
    if not session.get("is_admin"):
        return redirect("/admin-login")
    conn = get_db()
    total_users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    total_pickups = conn.execute("SELECT COUNT(*) FROM marketplace_collections").fetchone()[0]
    total_reports = conn.execute("SELECT COUNT(*) FROM waste_reports").fetchone()[0]
    pending_pickups = conn.execute(
        "SELECT COUNT(*) FROM marketplace_collections WHERE status = 'Arrange Collection'"
    ).fetchone()[0]
    open_reports = conn.execute(
        "SELECT COUNT(*) FROM waste_reports WHERE status != 'Resolved'"
    ).fetchone()[0]
    total_listings = conn.execute("SELECT COUNT(*) FROM marketplace_listings").fetchone()[0]
    total_offers = conn.execute("SELECT COUNT(*) FROM marketplace_offers").fetchone()[0]
    active_listings = conn.execute("SELECT COUNT(*) FROM marketplace_listings WHERE status = 'Available'").fetchone()[0]
    removed_listings = conn.execute("SELECT COUNT(*) FROM marketplace_listings WHERE status = 'Removed by Admin'").fetchone()[0]
    pending_offers = conn.execute("SELECT COUNT(*) FROM marketplace_offers WHERE status = 'Pending'").fetchone()[0]
    completed_deals = conn.execute("SELECT COUNT(*) FROM marketplace_collections WHERE status = 'Completed'").fetchone()[0]
    conn.close()
    return render_template(
        "admin_dashboard.html",
        total_users=total_users,
        total_pickups=total_pickups,
        total_reports=total_reports,
        pending_pickups=pending_pickups,
        open_reports=open_reports,
        total_listings=total_listings,
        total_offers=total_offers,
        active_listings=active_listings,
        removed_listings=removed_listings,
        pending_offers=pending_offers,
        completed_deals=completed_deals
    )


@app.route("/admin/users")
def admin_users():
    if not session.get("is_admin"):
        return redirect(url_for("admin_login"))
    conn = get_db()
    rows = conn.execute("SELECT id, name, role FROM users ORDER BY id DESC").fetchall()
    conn.close()
    return render_template("admin_records.html", title="Registered Users", subtitle="Review EcoSmart accounts and their selected roles.", records=[dict(row) for row in rows], columns=[("id", "User ID"), ("name", "Name"), ("role", "Account Type")], empty_message="No users have registered yet.")


@app.route("/admin/listings")
def admin_listings():
    if not session.get("is_admin"):
        return redirect(url_for("admin_login"))
    search_text = request.args.get("q", "").strip()[:100]
    status_filter = request.args.get("status", "").strip()[:50]
    category_filter = request.args.get("category", "").strip()[:80]

    conn = get_db()
    sql = """
        SELECT l.id, l.item_name, l.category, l.quantity, l.expected_price,
               l.location, l.status, u.name AS seller
        FROM marketplace_listings l
        LEFT JOIN users u ON u.id = l.seller_id
        WHERE 1 = 1
    """
    params = []
    if search_text:
        like_value = f"%{search_text}%"
        sql += " AND (l.item_name LIKE ? OR l.category LIKE ? OR l.location LIKE ? OR u.name LIKE ?)"
        params.extend([like_value, like_value, like_value, like_value])
    if status_filter:
        sql += " AND l.status = ?"
        params.append(status_filter)
    if category_filter:
        sql += " AND l.category = ?"
        params.append(category_filter)
    sql += " ORDER BY l.id DESC"
    rows = conn.execute(sql, params).fetchall()
    categories = [row[0] for row in conn.execute(
        "SELECT DISTINCT category FROM marketplace_listings WHERE category IS NOT NULL AND category != '' ORDER BY category"
    ).fetchall()]
    statuses = [row[0] for row in conn.execute(
        "SELECT DISTINCT status FROM marketplace_listings WHERE status IS NOT NULL AND status != '' ORDER BY status"
    ).fetchall()]
    conn.close()
    return render_template(
        "admin_records.html",
        title="Marketplace Listings",
        subtitle="Search by material or seller, and filter listings by category or status.",
        records=[dict(row) for row in rows],
        columns=[("id", "Listing ID"), ("item_name", "Material"), ("category", "Category"), ("quantity", "Quantity"), ("expected_price", "Expected Price"), ("location", "Location"), ("seller", "Seller"), ("status", "Status")],
        empty_message="No listings match these filters.",
        search_text=search_text,
        status_filter=status_filter,
        category_filter=category_filter,
        categories=categories,
        statuses=statuses
    )


@app.route("/admin/listings/remove", methods=["POST"])
def admin_remove_listing():
    if not session.get("is_admin"):
        return redirect(url_for("admin_login"))

    listing_id = request.form.get("listing_id", type=int)
    if not listing_id:
        flash("Please select a valid listing.")
        return redirect(url_for("admin_listings"))

    conn = get_db()
    listing = conn.execute(
        "SELECT status FROM marketplace_listings WHERE id = ?", (listing_id,)
    ).fetchone()
    if not listing:
        conn.close()
        flash("That listing could not be found.")
        return redirect(url_for("admin_listings"))
    if listing["status"] != "Available":
        conn.close()
        flash("Only available listings can be removed. Accepted deals and completed collections are protected.")
        return redirect(url_for("admin_listings"))

    conn.execute(
        "UPDATE marketplace_listings SET status = 'Removed by Admin' WHERE id = ?",
        (listing_id,)
    )
    conn.execute(
        "UPDATE marketplace_offers SET status = 'Rejected' WHERE listing_id = ? AND status = 'Pending'",
        (listing_id,)
    )
    conn.commit()
    conn.close()
    flash("The listing was removed from the marketplace and its pending offers were closed.")
    return redirect(url_for("admin_listings"))


@app.route("/admin/offers")
def admin_offers():
    if not session.get("is_admin"):
        return redirect(url_for("admin_login"))
    conn = get_db()
    rows = conn.execute("""
        SELECT o.id, l.item_name, buyer.name AS buyer, seller.name AS seller,
               o.offer_price, o.status, o.created_at
        FROM marketplace_offers o
        JOIN marketplace_listings l ON l.id = o.listing_id
        JOIN users buyer ON buyer.id = o.buyer_id
        LEFT JOIN users seller ON seller.id = l.seller_id
        ORDER BY o.id DESC
    """).fetchall()
    conn.close()
    return render_template("admin_records.html", title="Buyer Offers", subtitle="Monitor offers submitted by recyclers to sellers.", records=[dict(row) for row in rows], columns=[("id", "Offer ID"), ("item_name", "Material"), ("buyer", "Buyer"), ("seller", "Seller"), ("offer_price", "Offer"), ("status", "Status"), ("created_at", "Date")], empty_message="No buyer offers yet.")


@app.route("/admin/collections")
def admin_collections():
    if not session.get("is_admin"):
        return redirect(url_for("admin_login"))
    conn = get_db()
    rows = conn.execute("""
        SELECT c.id, l.item_name, seller.name AS seller, buyer.name AS buyer,
               c.collection_date, c.collection_location, c.status
        FROM marketplace_collections c
        JOIN marketplace_listings l ON l.id = c.listing_id
        JOIN users seller ON seller.id = c.seller_id
        JOIN users buyer ON buyer.id = c.buyer_id
        ORDER BY c.id DESC
    """).fetchall()
    conn.close()
    return render_template("admin_records.html", title="Marketplace Collections", subtitle="Track collection arrangements between sellers and recyclers.", records=[dict(row) for row in rows], columns=[("id", "Collection ID"), ("item_name", "Material"), ("seller", "Seller"), ("buyer", "Buyer"), ("collection_date", "Date"), ("collection_location", "Location"), ("status", "Status")], empty_message="No collections have been arranged yet.")


@app.route("/admin-logout", methods=["POST"])
def admin_logout():
    session.pop("is_admin", None)
    return redirect("/admin-login")



@app.route("/smart-advisor")
@login_required
def smart_advisor():
    # Keep old bookmarks working, but use the single combined feature page.
    return redirect(url_for("classify"))


@app.route("/classify", methods=["GET", "POST"])
@login_required
def classify():
    # Demonstration rates only; these are not live recycler quotations.
    sample_rates = {"Plastic": 10.0, "Paper": 8.0, "Cardboard": 12.0, "Metal": 25.0, "Glass": 2.0}
    quality_factors = {"clean_sorted": 1.10, "mixed": 1.00, "needs_cleaning": 0.75}
    quality_labels = {"clean_sorted": "Clean and sorted", "mixed": "Mixed condition", "needs_cleaning": "Needs cleaning"}
    advice_by_material = {
        "Plastic": "Separate plastic by type where possible, keep it dry, and check the recycler's accepted plastics.",
        "Paper": "Keep paper dry and separate it from food-contaminated material.",
        "Cardboard": "Flatten clean cardboard and keep it dry to make storage and transport easier.",
        "Metal": "Separate metal items by type where possible and check whether the recycler accepts them.",
        "Glass": "Keep glass separate and use a suitable container for safe transport."
    }

    if request.method == "POST":
        material = request.form.get("material", "").strip()
        quality = request.form.get("quality", "mixed").strip()
        quantity_text = request.form.get("quantity", "").strip()

        if material not in sample_rates:
            flash("Please choose one of the supported waste materials.")
            return redirect(url_for("classify"))
        if quality not in quality_factors:
            flash("Please choose a valid material condition.")
            return redirect(url_for("classify"))

        try:
            quantity = float(quantity_text)
            if quantity <= 0 or quantity > 100000:
                raise ValueError
        except (TypeError, ValueError):
            flash("Enter a quantity greater than 0 kg and no more than 100,000 kg.")
            return redirect(url_for("classify"))

        estimated_rate = sample_rates[material] * quality_factors[quality]
        estimated_value = quantity * estimated_rate
        estimate_low = estimated_value * 0.80
        estimate_high = estimated_value * 1.20

        matching_offers = []
        recommended_offer = None
        if session.get("user_role", "both") in {"seller", "both"}:
            conn = get_db()
            rows = conn.execute("""
                SELECT l.id AS listing_id, l.item_name, l.category AS listing_category,
                       l.quantity AS listing_quantity, o.id AS offer_id,
                       o.offer_price, o.message, o.status, u.name AS buyer_name
                FROM marketplace_listings l
                JOIN marketplace_offers o ON o.listing_id = l.id
                JOIN users u ON u.id = o.buyer_id
                WHERE l.seller_id = ? AND l.status = 'Available' AND o.status = 'Pending'
                ORDER BY o.created_at DESC
            """, (session["user_id"],)).fetchall()
            conn.close()

            category_terms = {
                "Plastic": ("plastic",), "Paper": ("paper",), "Cardboard": ("cardboard",),
                "Metal": ("metal",), "Glass": ("glass",)
            }
            for row in rows:
                listing_category = (row["listing_category"] or "").lower()
                if any(term in listing_category for term in category_terms[material]):
                    offer = dict(row)
                    quantity_text = str(offer.get("listing_quantity") or "").strip().lower().replace(",", "")
                    match = re.search(r"(\d+(?:\.\d+)?)\s*(kg|kgs|kilograms?|g|grams?|tonnes?|tons?|t)\b", quantity_text)
                    quantity_kg = None
                    if match:
                        amount = float(match.group(1))
                        unit = match.group(2)
                        if amount > 0:
                            if unit in {"g", "gram", "grams"}:
                                quantity_kg = amount / 1000
                            elif unit in {"tonne", "tonnes", "ton", "tons", "t"}:
                                quantity_kg = amount * 1000
                            else:
                                quantity_kg = amount
                    offer["offer_per_kg"] = offer["offer_price"] / quantity_kg if quantity_kg else None
                    matching_offers.append(offer)

            comparable = [offer for offer in matching_offers if offer["offer_per_kg"] is not None]
            if comparable:
                recommended_offer = max(comparable, key=lambda offer: offer["offer_per_kg"])
                recommended_offer["is_best_comparable"] = True
            elif matching_offers:
                recommended_offer = max(matching_offers, key=lambda offer: offer["offer_price"])
                recommended_offer["is_best_comparable"] = False

        return render_template(
            "result.html",
            category=material + " Waste",
            material=material,
            quality_label=quality_labels[quality],
            advice=advice_by_material[material],
            quantity=quantity,
            rate=estimated_rate,
            estimated_value=estimated_value,
            estimate_low=estimate_low,
            estimate_high=estimate_high,
            matching_offers=matching_offers,
            recommended_offer=recommended_offer,
            message="This is a rule-based demonstration using sample rates and your selected condition. It is not a live market quotation; actual recycler prices may differ."
        )

    return render_template("classify.html")


@app.route("/uploads/<filename>")
def uploaded_file(filename):
    return send_from_directory("uploads", filename)


@app.route("/update_pickup_status/<int:request_id>", methods=["POST"])
def update_pickup_status(request_id):
    if not session.get("is_admin"):
        return redirect("/admin-login")
    status = request.form.get("status", "Pending")
    if status not in {"Pending", "Assigned", "Picked Up", "Completed"}:
        return "Invalid pickup status.", 400
    conn = get_db()
    conn.execute("UPDATE pickup_requests SET status = ? WHERE id = ?", (status, request_id))
    conn.commit()
    conn.close()
    return redirect("/pickup/status")


if __name__ == "__main__":
    init_db()
    app.run(debug=not IS_PRODUCTION)
