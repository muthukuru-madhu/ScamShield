import os
import secrets

import click
from flask import Flask, jsonify, request, send_from_directory
from flask_wtf.csrf import CSRFProtect
from werkzeug.exceptions import HTTPException, RequestEntityTooLarge

from .extensions import db, login_manager
from .models import AwarenessArticle, QuizQuestion, User

csrf = CSRFProtect()


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    os.makedirs(app.instance_path, exist_ok=True)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
        SQLALCHEMY_DATABASE_URI=os.environ.get(
            "DATABASE_URL", "sqlite:///" + os.path.join(app.instance_path, "scamshield.db")
        ),
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "false").lower() == "true",
        MAX_CONTENT_LENGTH=5 * 1024 * 1024,
        TRUSTCHECK_SEC_USER_AGENT=os.environ.get("TRUSTCHECK_SEC_USER_AGENT", ""),
        TRUSTCHECK_AMAZON_CREATORS_CLIENT_ID=os.environ.get("TRUSTCHECK_AMAZON_CREATORS_CLIENT_ID", ""),
        TRUSTCHECK_AMAZON_CREATORS_CLIENT_SECRET=os.environ.get("TRUSTCHECK_AMAZON_CREATORS_CLIENT_SECRET", ""),
        TRUSTCHECK_AMAZON_CREATORS_PARTNER_TAG=os.environ.get("TRUSTCHECK_AMAZON_CREATORS_PARTNER_TAG", ""),
        FRONTEND_DIR=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        CORS_ORIGINS=[
            origin.strip()
            for origin in os.environ.get(
                "CORS_ORIGINS",
                "http://127.0.0.1:5500,http://localhost:5500",
            ).split(",")
            if origin.strip()
        ],
    )
    if test_config:
        app.config.update(test_config)
    if app.config["SECRET_KEY"] == "change-me":
        raise RuntimeError("Set a unique SECRET_KEY before running the application.")

    db.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)
    login_manager.login_view = "auth.login"
    login_manager.login_message_category = "info"

    from . import routes
    from .api import api
    from .auth import auth

    app.register_blueprint(routes.bp)
    app.register_blueprint(auth)
    app.register_blueprint(api)

    @app.errorhandler(RequestEntityTooLarge)
    def request_too_large(error):
        if request.path.startswith("/api/"):
            return jsonify(error="The request exceeds the 5 MB limit. Screenshots must be 4 MB or smaller."), 413
        return error

    @app.errorhandler(HTTPException)
    def api_http_error(error):
        if request.path.startswith("/api/"):
            return jsonify(error=error.description), error.code
        return error

    @app.get("/style.css")
    def frontend_stylesheet():
        return send_from_directory(app.config["FRONTEND_DIR"], "style.css")

    @app.get("/script.js")
    def frontend_script():
        return send_from_directory(app.config["FRONTEND_DIR"], "script.js")

    @app.get("/favicon.svg")
    def frontend_favicon():
        return send_from_directory(app.config["FRONTEND_DIR"], "favicon.svg")

    @app.after_request
    def security_headers(response):
        origin = request.headers.get("Origin")
        if origin in app.config["CORS_ORIGINS"]:
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Access-Control-Allow-Credentials"] = "true"
            response.headers["Access-Control-Allow-Headers"] = "Content-Type, X-CSRFToken"
            response.headers["Access-Control-Allow-Methods"] = "GET, POST, PATCH, DELETE, OPTIONS"
            response.headers.add("Vary", "Origin")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com; "
            "script-src 'self' https://cdn.jsdelivr.net; "
            "font-src 'self' https://cdnjs.cloudflare.com data:; img-src 'self' data:; "
            "connect-src 'self' http://127.0.0.1:5000; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
        )
        return response

    @app.cli.command("init-db")
    def init_db_command():
        """Create missing tables and seed only missing awareness and quiz entries."""
        db.create_all()
        existing_titles = {article.title for article in AwarenessArticle.query.all()}
        for article in default_articles():
            if article["title"] not in existing_titles:
                db.session.add(AwarenessArticle(**article))
        if QuizQuestion.query.count() == 0:
            from .api import QUIZ

            for item in QUIZ:
                db.session.add(QuizQuestion(**item))
        db.session.commit()
        click.echo("Database tables are ready.")

    @app.cli.command("create-admin")
    @click.option("--email", prompt=True)
    @click.option("--name", prompt="Admin name", default="ScamShield Admin")
    @click.option("--password", prompt=False, hide_input=True, confirmation_prompt=True, required=False)
    def create_admin_command(email, name, password):
        """Create an administrator. A strong password is generated when omitted."""
        email = email.strip().lower()
        if User.query.filter_by(email=email).first():
            raise click.ClickException("An account with that email already exists.")
        generated = password is None
        password = password or secrets.token_urlsafe(24)
        if len(password) < 12:
            raise click.ClickException("Admin passwords must be at least 12 characters.")
        user = User(name=name.strip(), email=email, role="admin", is_active=True)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        click.echo("Administrator account created.")
        if generated:
            click.echo("Generated one-time password (save it now): " + password)

    @app.cli.command("reset-admin-password")
    @click.option("--email", prompt=True)
    def reset_admin_password_command(email):
        """Set a generated password for an existing administrator."""
        user = User.query.filter_by(email=email.strip().lower(), role="admin").first()
        if user is None:
            raise click.ClickException("No administrator exists with that email.")
        password = secrets.token_urlsafe(24)
        user.set_password(password)
        db.session.commit()
        click.echo("New one-time password (save it now): " + password)

    return app


def default_articles():
    return [
        {
            "title": "Spotting phishing messages",
            "category": "Messages",
            "summary": "Recognize pressure tactics, unexpected links and requests for sensitive information.",
            "body": "Pause before responding to an unexpected message. Check the sender using a contact method you already trust, not a number or link in the message. Do not share passwords, one-time codes, recovery phrases or banking PINs. Legitimate support teams do not need those secrets.",
        },
        {
            "title": "Check a link before opening it",
            "category": "Safer browsing",
            "summary": "A familiar logo or HTTPS lock is not proof that a website is legitimate.",
            "body": "Read the hostname carefully, including its spelling and ending. Be wary of shortened links, unexpected sign-in pages and domains that imitate known brands. Navigate to a service through a saved bookmark or its official app instead. Our checker uses transparent patterns and cannot guarantee a site is safe.",
        },
        {
            "title": "Avoid payment and impersonation scams",
            "category": "Payments",
            "summary": "Scammers may impersonate banks, delivery companies, employers or people you know.",
            "body": "Treat urgent requests to transfer money, buy gift cards or install remote-access software as suspicious. Verify the request independently. If you have already paid, contact your bank or payment provider promptly using its official contact details and report the incident to the relevant local authority.",
        },
        {
            "title": "Protect your accounts",
            "category": "Account safety",
            "summary": "Use unique passwords, multi-factor authentication and official account recovery channels.",
            "body": "Use a password manager to create unique passwords and enable multi-factor authentication through the official service. Never disclose a one-time code to someone who contacted you. If an account may be compromised, change its password from the official website and review active sessions.",
        },
        {
            "title": "Recognize UPI and QR-code pressure",
            "category": "Payments",
            "summary": "A UPI collect request or QR scan can authorize a payment; it is not a way to receive money.",
            "body": "Read every UPI payment prompt before approving it. Never enter a UPI PIN to receive money, and do not scan an unexpected QR code that asks you to pay. Verify refund requests inside your bank or payment app and contact support using its official channel.",
        },
        {
            "title": "Keep one-time codes private",
            "category": "Account safety",
            "summary": "An OTP can let someone sign in, reset an account or approve a transaction.",
            "body": "Do not tell a caller or message sender your OTP, even if they claim to be from a bank, delivery service or government agency. If a code arrives unexpectedly, do not approve the request; open the official app and review account security.",
        },
        {
            "title": "Spot fake job and internship offers",
            "category": "Employment",
            "summary": "Unexpected hiring fees, guaranteed jobs and rushed document requests deserve scrutiny.",
            "body": "Confirm vacancies on the employer's official careers page and verify recruiter contact details independently. Be cautious of interview, registration, training or equipment fees, and never send money or identity documents before confirming the employer and process.",
        },
        {
            "title": "Shop through protected checkout",
            "category": "Shopping",
            "summary": "A copied brand logo or unusually low price does not confirm that an offer is genuine.",
            "body": "Open the marketplace app or type its official address yourself. Check the exact hostname, seller information, return policy and payment method. Pay only through the marketplace checkout; avoid bank transfers or personal UPI requests from sellers.",
        },
        {
            "title": "Verify lottery and prize claims",
            "category": "Rewards",
            "summary": "Unexpected prizes that require fees or sensitive details are common scam signals.",
            "body": "Do not pay a release, tax or delivery fee to claim a prize you did not enter to win. Check the promotion through the organizer's official website or verified account, and never share an OTP, banking PIN or password to receive a reward.",
        },
        {
            "title": "Treat guaranteed investment returns cautiously",
            "category": "Investments",
            "summary": "Promises of guaranteed profit, secret tips or pressure to invest immediately are warning signs.",
            "body": "Verify financial firms and advisers with the relevant regulator. Be skeptical of guaranteed returns, celebrity endorsements and requests to move funds to personal accounts or unregulated platforms. Do not rely on screenshots or testimonials as proof.",
        },
        {
            "title": "Check social media promotions independently",
            "category": "Social media",
            "summary": "Impersonators can copy profile photos, create lookalike pages and advertise fake giveaways.",
            "body": "Check the account handle and promotion on the brand's own website or verified profile. Avoid unfamiliar external links, payment requests and forms asking for account credentials. HTTPS and a verification badge alone do not prove an offer is genuine.",
        },
        {
            "title": "Recognize impersonation tactics",
            "category": "Impersonation",
            "summary": "Scammers may pretend to be a bank, employer, delivery service or government official.",
            "body": "Pause when a message threatens account closure, legal action or a missed delivery. Do not use the contact details in that message. Find an official phone number or website independently and confirm whether the request is real.",
        },
        {
            "title": "What to do after a suspected payment scam",
            "category": "Getting help",
            "summary": "Contact your payment provider quickly and preserve evidence if you think money was stolen.",
            "body": "In India, call the national cyber-fraud helpline 1930 promptly and report at cybercrime.gov.in. Also contact your bank or payment provider through official channels, secure affected accounts, and retain relevant transaction references and messages. ScamShield is not an emergency-response service.",
        },
    ]
