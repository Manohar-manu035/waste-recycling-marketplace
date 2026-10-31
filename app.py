from flask import Flask, render_template, request, send_from_directory, redirect, session
import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = "ecosmart-demo-secret-change-before-deployment"

# Demo administrator credentials for the college project.
ADMIN_EMAIL = "admin@ecosmart.com"
ADMIN_PASSWORD = "EcoAdmin@123"


def init_db():
    conn = sqlite3.connect("database.db")

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
    """)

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

    # Safely upgrade databases created by earlier versions of the project.
    columns = {
        column[1]
        for column in conn.execute("PRAGMA table_info(pickup_requests)").fetchall()
    }

    if "pickup_date" not in columns:
        conn.execute("ALTER TABLE pickup_requests ADD COLUMN pickup_date TEXT")

    if "details" not in columns:
        conn.execute("ALTER TABLE pickup_requests ADD COLUMN details TEXT")

    if "status" not in columns:
        conn.execute(
            "ALTER TABLE pickup_requests ADD COLUMN status TEXT DEFAULT 'Pending'"
        )


    conn.execute("""
        CREATE TABLE IF NOT EXISTS waste_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            location TEXT NOT NULL,
            problem_type TEXT NOT NULL,
            description TEXT NOT NULL,
            status TEXT DEFAULT 'Submitted'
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
        name = request.form["name"]
        email = request.form["email"]
        password = request.form["password"]
        hashed_password = generate_password_hash(password)

        try:
            conn = sqlite3.connect("database.db")
            conn.execute(
                "INSERT INTO users (name, email, password) VALUES (?, ?, ?)",
                (name, email, hashed_password)
            )
            conn.commit()
            conn.close()
            return "Account created successfully!"
        except sqlite3.IntegrityError:
            return "This email is already registered."

    return render_template("signup.html")


@app.route("/signin", methods=["GET", "POST"])
def signin():
    if request.method == "POST":
        email = request.form["email"]
        password = request.form["password"]

        conn = sqlite3.connect("database.db")
        user = conn.execute(
            "SELECT * FROM users WHERE email = ?",
            (email,)
        ).fetchone()
        conn.close()

        if user and check_password_hash(user[3], password):
            return render_template("dashboard.html")

        return "Invalid email or password."

    return render_template("signin.html")


@app.route("/dashboard")
def dashboard():
    return render_template("dashboard.html")



@app.route("/marketplace", methods=["GET", "POST"])
def marketplace():
    error = None
    if request.method == "POST":
        seller_name = request.form.get("seller_name", "").strip()
        item_name = request.form.get("item_name", "").strip()
        category = request.form.get("category", "").strip()
        quantity = request.form.get("quantity", "").strip()
        location = request.form.get("location", "").strip()
        contact_email = request.form.get("contact_email", "").strip()
        description = request.form.get("description", "").strip()
        try:
            expected_price = float(request.form.get("expected_price", ""))
            if expected_price < 0:
                raise ValueError
        except ValueError:
            error = "Enter a valid expected price (zero or more)."
        else:
            if not all([seller_name, item_name, category, quantity, location, contact_email]):
                error = "Please complete all required fields."
            else:
                conn = sqlite3.connect("database.db")
                conn.execute("""
                    INSERT INTO marketplace_listings
                    (seller_name, item_name, category, quantity, expected_price,
                     location, contact_email, description)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (seller_name, item_name, category, quantity, expected_price,
                      location, contact_email, description))
                conn.commit()
                conn.close()
                return redirect("/marketplace?listed=1")

    conn = sqlite3.connect("database.db")
    listings = conn.execute("""
        SELECT seller_name, item_name, category, quantity, expected_price,
               location, contact_email, description
        FROM marketplace_listings WHERE status = 'Available'
        ORDER BY id DESC
    """).fetchall()
    conn.close()
    return render_template("marketplace.html", listings=listings, error=error,
                           listed=request.args.get("listed") == "1")


@app.route("/waste-guide")
def waste_guide():
    return render_template("waste_guide.html")


@app.route("/eco-impact")
def eco_impact():
    conn = sqlite3.connect("database.db")
    total_pickups = conn.execute("SELECT COUNT(*) FROM pickup_requests").fetchone()[0]
    completed_pickups = conn.execute(
        "SELECT COUNT(*) FROM pickup_requests WHERE status IN ('Picked Up', 'Completed')"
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
def report_problem():
    if request.method == "POST":
        location = request.form["location"].strip()
        problem_type = request.form["problem_type"]
        description = request.form["description"].strip()

        conn = sqlite3.connect("database.db")
        conn.execute("""
            INSERT INTO waste_reports (location, problem_type, description)
            VALUES (?, ?, ?)
        """, (location, problem_type, description))
        conn.commit()
        conn.close()

        return render_template("report_problem.html", submitted=True)

    return render_template("report_problem.html", submitted=False)


@app.route("/waste-reports")
def waste_reports():
    if not session.get("is_admin"):
        return redirect("/admin-login")

    conn = sqlite3.connect("database.db")
    reports = conn.execute("""
        SELECT id, location, problem_type, description, status
        FROM waste_reports
        ORDER BY id DESC
    """).fetchall()
    conn.close()

    return render_template("waste_reports.html", reports=reports)


@app.route("/update_waste_report/<int:report_id>", methods=["POST"])
def update_waste_report(report_id):
    if not session.get("is_admin"):
        return redirect("/admin-login")

    allowed_statuses = {"Submitted", "In Progress", "Resolved"}
    status = request.form.get("status", "Submitted")

    if status not in allowed_statuses:
        return "Invalid report status.", 400

    conn = sqlite3.connect("database.db")
    conn.execute(
        "UPDATE waste_reports SET status = ? WHERE id = ?",
        (status, report_id)
    )
    conn.commit()
    conn.close()

    return redirect("/waste-reports")


@app.route("/admin-login", methods=["GET", "POST"])
def admin_login():
    error = None
    if request.method == "POST":
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        if email == ADMIN_EMAIL and password == ADMIN_PASSWORD:
            session["is_admin"] = True
            return redirect("/admin")
        error = "Invalid administrator email or password."
    return render_template("admin_login.html", error=error)


@app.route("/admin")
def admin_dashboard():
    if not session.get("is_admin"):
        return redirect("/admin-login")

    conn = sqlite3.connect("database.db")
    total_users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    total_pickups = conn.execute("SELECT COUNT(*) FROM pickup_requests").fetchone()[0]
    total_reports = conn.execute("SELECT COUNT(*) FROM waste_reports").fetchone()[0]
    pending_pickups = conn.execute(
        "SELECT COUNT(*) FROM pickup_requests WHERE status = 'Pending'"
    ).fetchone()[0]
    open_reports = conn.execute(
        "SELECT COUNT(*) FROM waste_reports WHERE status != 'Resolved'"
    ).fetchone()[0]
    conn.close()

    return render_template(
        "admin_dashboard.html",
        total_users=total_users,
        total_pickups=total_pickups,
        total_reports=total_reports,
        pending_pickups=pending_pickups,
        open_reports=open_reports
    )


@app.route("/admin-logout")
def admin_logout():
    session.pop("is_admin", None)
    return redirect("/admin-login")


@app.route("/classify", methods=["GET", "POST"])
def classify():
    if request.method == "POST":
        image = request.files["waste_image"]
        image.save("uploads/" + image.filename)
        image_url = "/uploads/" + image.filename

        return render_template(
            "result.html",
            image_url=image_url,
            category="Plastic Waste",
            advice="Put plastic waste in the dry-waste/recycling bin.",
            message="This is a demonstration result. The real AI model will classify the image later."
        )

    return render_template("classify.html")


@app.route("/uploads/<filename>")
def uploaded_file(filename):
    return send_from_directory("uploads", filename)


@app.route("/pickup", methods=["GET", "POST"])
def pickup():
    if request.method == "POST":
        address = request.form["address"]
        waste_type = request.form["waste_type"]
        pickup_date = request.form["pickup_date"]
        details = request.form.get("details", "")

        conn = sqlite3.connect("database.db")
        conn.execute("""
            INSERT INTO pickup_requests
                (address, waste_type, pickup_date, details, status)
            VALUES (?, ?, ?, ?, ?)
        """, (address, waste_type, pickup_date, details, "Pending"))
        conn.commit()
        conn.close()

        return "Pickup request submitted successfully! 🚛"

    return render_template("pickup.html")


@app.route("/pickup/status")
def pickup_status():
    if not session.get("is_admin"):
        return redirect("/admin-login")

    conn = sqlite3.connect("database.db")
    requests = conn.execute("""
        SELECT id, address, waste_type, pickup_date, details, status
        FROM pickup_requests
        ORDER BY id DESC
    """).fetchall()
    conn.close()

    return render_template("pickup_status.html", requests=requests)


@app.route("/update_pickup_status/<int:request_id>", methods=["POST"])
def update_pickup_status(request_id):
    if not session.get("is_admin"):
        return redirect("/admin-login")

    allowed_statuses = {"Pending", "Assigned", "Picked Up", "Completed"}
    status = request.form.get("status", "Pending")

    if status not in allowed_statuses:
        return "Invalid pickup status.", 400

    conn = sqlite3.connect("database.db")
    conn.execute(
        "UPDATE pickup_requests SET status = ? WHERE id = ?",
        (status, request_id)
    )
    conn.commit()
    conn.close()

    return redirect("/pickup/status")


if __name__ == "__main__":
    init_db()
    app.run(debug=True)
