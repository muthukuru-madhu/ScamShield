import re
from functools import wraps

from flask import Blueprint, current_app, jsonify, request
from flask_login import current_user, login_user, logout_user
from flask_wtf.csrf import generate_csrf
from sqlalchemy import func

from .detection import analyze_message, analyze_url, contains_sensitive_secret
from .extensions import db
from .models import AwarenessArticle, CheckHistory, QuizAttempt, QuizQuestion, ScamReport, User
from . import trustcheck

api = Blueprint("api", __name__, url_prefix="/api")
REPORT_CATEGORIES = [
    "Phishing message",
    "Fraudulent website",
    "Impersonation",
    "Payment scam",
    "Fake job offer",
    "Lottery or prize scam",
    "Investment scam",
    "Social media scam",
    "QR code scam",
    "Other",
]
REPORT_STATUSES = ["new", "reviewing", "resolved"]
QUIZ = [
    {
        "question": "An unexpected message asks you to share a one-time sign-in code. What should you do?",
        "options": ["Share it if the sender knows your name", "Never share it; contact the service through its official channel", "Reply asking why they need it"],
        "answer": 1,
        "explanation": "One-time codes are for you only. A legitimate support agent should not ask you to disclose one.",
    },
    {
        "question": "A link displays a familiar company logo. What is the safest next step?",
        "options": ["Trust it because it has the right logo", "Check the exact hostname and use the official app or a saved bookmark", "Enter your password to see whether it works"],
        "answer": 1,
        "explanation": "Logos can be copied. Verify the actual domain and avoid signing in through an unexpected link.",
    },
    {
        "question": "Someone claiming to be your bank demands an immediate gift-card payment. What is this?",
        "options": ["A normal bank security process", "A common scam warning sign; verify independently", "Safe if the message uses your full name"],
        "answer": 1,
        "explanation": "Urgency and gift-card payments are strong warning signs. Contact your bank using a trusted number.",
    },
    {
        "question": "The browser shows HTTPS. Does that guarantee the site is legitimate?",
        "options": ["Yes, HTTPS means the business is trustworthy", "No, HTTPS encrypts the connection but does not verify the operator's honesty", "Only on mobile phones"],
        "answer": 1,
        "explanation": "HTTPS protects data in transit, but scam sites can also use HTTPS.",
    },
    {
        "question": "You think you may have paid a scammer. What should you do first?",
        "options": ["Contact your payment provider using official contact details", "Pay a recovery service that contacted you", "Delete all evidence and wait"],
        "answer": 0,
        "explanation": "Promptly contact your bank or payment provider through an official channel and preserve relevant evidence.",
    },
]


def json_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not current_user.is_authenticated:
            return jsonify(error="Sign in to continue."), 401
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    @wraps(view)
    @json_required
    def wrapped(*args, **kwargs):
        if current_user.role != "admin":
            return jsonify(error="Administrator access is required."), 403
        return view(*args, **kwargs)

    return wrapped


def payload():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def serialize_report(report):
    return {
        "id": report.id,
        "reporter_id": report.reporter_id,
        "reporter_name": report.reporter.name,
        "category": report.category,
        "description": report.description,
        "contact": report.contact,
        "status": report.status,
        "created_at": report.created_at.isoformat(),
    }


def serialize_user(user):
    return {
        "id": user.id,
        "name": user.name,
        "email": user.email,
        "role": user.role,
        "is_active": user.is_active,
        "created_at": user.created_at.isoformat(),
    }


def _quiz_items(include_answers=False):
    stored = QuizQuestion.query.filter_by(is_active=True).order_by(QuizQuestion.id).all()
    if stored:
        items = [
            {
                "id": question.id,
                "question": question.question,
                "options": question.options,
                "answer": question.answer,
                "explanation": question.explanation,
            }
            for question in stored
        ]
    else:
        items = QUIZ
    return [
        {
            "id": item.get("id"),
            "question": item["question"],
            "options": item["options"],
            **({"answer": item["answer"], "explanation": item["explanation"]} if include_answers else {}),
        }
        for item in items
    ]


def _record_check(check_type, result):
    score = result.get("score", result.get("risk_score", 0))
    level = result.get("level", result.get("risk_level", "Low"))
    db.session.add(
        CheckHistory(
            user_id=current_user.id if current_user.is_authenticated else None,
            check_type=check_type,
            risk_score=max(0, min(100, int(score))),
            risk_level=level,
            summary=check_type.replace("_", " ").title() + " check",
        )
    )
    db.session.commit()


def _validate_article(data):
    fields = {}
    limits = {"title": 160, "category": 50, "summary": 300, "body": 12000}
    for field, maximum in limits.items():
        value = data.get(field)
        if not isinstance(value, str) or not value.strip() or len(value.strip()) > maximum:
            return None, f"{field.title()} must contain 1 to {maximum} characters."
        fields[field] = value.strip()
    return fields, None


def _validate_quiz_question(data):
    question = data.get("question")
    options = data.get("options")
    answer = data.get("answer")
    explanation = data.get("explanation")
    if not isinstance(question, str) or not 8 <= len(question.strip()) <= 500:
        return None, "Question must contain 8 to 500 characters."
    if (
        not isinstance(options, list)
        or not 2 <= len(options) <= 6
        or any(not isinstance(option, str) or not option.strip() or len(option.strip()) > 240 for option in options)
    ):
        return None, "Provide 2 to 6 non-empty options, each no longer than 240 characters."
    if isinstance(answer, bool) or not isinstance(answer, int) or not 0 <= answer < len(options):
        return None, "Choose a correct option using its zero-based option number."
    if not isinstance(explanation, str) or not explanation.strip() or len(explanation.strip()) > 1000:
        return None, "Explanation must contain 1 to 1,000 characters."
    return {
        "question": question.strip(),
        "options": [option.strip() for option in options],
        "answer": answer,
        "explanation": explanation.strip(),
    }, None


@api.get("/csrf")
def csrf_token():
    return jsonify(csrf_token=generate_csrf())


@api.get("/me")
def current_account():
    if not current_user.is_authenticated:
        return jsonify(authenticated=False)
    return jsonify(authenticated=True, user=serialize_user(current_user))


@api.post("/auth/register")
def register():
    data = payload()
    name = data.get("name", "").strip() if isinstance(data.get("name", ""), str) else ""
    email = data.get("email", "").strip().lower() if isinstance(data.get("email", ""), str) else ""
    password = data.get("password", "") if isinstance(data.get("password", ""), str) else ""
    if not 2 <= len(name) <= 80:
        return jsonify(error="Name must be between 2 and 80 characters."), 400
    if len(email) > 254 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return jsonify(error="Enter a valid email address."), 400
    if len(password) < 12 or len(password) > 128:
        return jsonify(error="Password must be between 12 and 128 characters."), 400
    if User.query.filter(func.lower(User.email) == email).first():
        return jsonify(error="An account with that email already exists."), 409
    user = User(name=name, email=email, role="user")
    user.set_password(password)
    db.session.add(user)
    db.session.commit()
    login_user(user, remember=False, fresh=True)
    return jsonify(authenticated=True, user=serialize_user(user)), 201


@api.post("/auth/login")
def login():
    data = payload()
    email = data.get("email", "").strip().lower() if isinstance(data.get("email", ""), str) else ""
    password = data.get("password", "") if isinstance(data.get("password", ""), str) else ""
    user = User.query.filter(func.lower(User.email) == email).first()
    if user is None or not user.is_active or not user.check_password(password):
        return jsonify(error="Email or password is incorrect."), 401
    login_user(user, remember=False, fresh=True)
    return jsonify(authenticated=True, user=serialize_user(user))


@api.post("/auth/logout")
@json_required
def logout():
    logout_user()
    return jsonify(authenticated=False)


@api.post("/message-check")
def message_check():
    data = payload()
    try:
        result = analyze_message(
            data.get("message"),
            data.get("channel", "message"),
            data.get("language", "en"),
        )
    except ValueError as error:
        return jsonify(error=str(error)), 400
    _record_check("message", result)
    return jsonify(result)


@api.post("/url-check")
def url_check():
    data = payload()
    try:
        result = analyze_url(data.get("url"))
    except ValueError as error:
        return jsonify(error=str(error)), 400
    _record_check("url", result)
    return jsonify(result)


@api.get("/stats")
def public_stats():
    return jsonify(
        users=User.query.count(),
        reports=ScamReport.query.count(),
        message_checks=CheckHistory.query.filter_by(check_type="message").count(),
        url_checks=CheckHistory.query.filter_by(check_type="url").count(),
        company_searches=CheckHistory.query.filter_by(check_type="trust_company").count(),
        offer_checks=CheckHistory.query.filter_by(check_type="trust_offer").count(),
    )


@api.get("/dashboard")
@json_required
def user_dashboard():
    shopping_check_types = ("trust_offer", "trust_discount", "trust_seller")
    events = (
        CheckHistory.query.filter_by(user_id=current_user.id)
        .order_by(CheckHistory.created_at.desc())
        .limit(30)
        .all()
    )
    counts = {
        "total_checks": CheckHistory.query.filter_by(user_id=current_user.id).count(),
        "message_checks": CheckHistory.query.filter_by(user_id=current_user.id, check_type="message").count(),
        "url_checks": CheckHistory.query.filter_by(user_id=current_user.id, check_type="url").count(),
        "companies_searched": CheckHistory.query.filter_by(user_id=current_user.id, check_type="trust_company").count(),
        "company_checks": CheckHistory.query.filter_by(user_id=current_user.id, check_type="trust_company").count(),
        "employee_checks": CheckHistory.query.filter_by(user_id=current_user.id, check_type="trust_company").count(),
        "website_checks": CheckHistory.query.filter_by(user_id=current_user.id, check_type="trust_website").count(),
        "offers_checked": CheckHistory.query.filter_by(user_id=current_user.id, check_type="trust_offer").count(),
        "shopping_checks": CheckHistory.query.filter(
            CheckHistory.user_id == current_user.id,
            CheckHistory.check_type.in_(shopping_check_types),
        ).count(),
        "high_risk": CheckHistory.query.filter_by(user_id=current_user.id, risk_level="High").count(),
        "reports_submitted": ScamReport.query.filter_by(reporter_id=current_user.id).count(),
    }
    attempts = (
        QuizAttempt.query.filter_by(user_id=current_user.id)
        .order_by(QuizAttempt.created_at.desc())
        .limit(10)
        .all()
    )
    return jsonify(
        counts=counts,
        recent_activity=[
            {
                "type": event.check_type,
                "summary": event.summary,
                "risk_score": event.risk_score,
                "risk_level": event.risk_level,
                "created_at": event.created_at.isoformat(),
            }
            for event in events
        ],
        reports=[
            serialize_report(report)
            for report in ScamReport.query.filter_by(reporter_id=current_user.id)
            .order_by(ScamReport.created_at.desc())
            .limit(50)
            .all()
        ],
        quiz_history=[
            {"score": attempt.score, "total": attempt.total, "created_at": attempt.created_at.isoformat()}
            for attempt in attempts
        ],
    )


@api.get("/awareness")
def awareness():
    articles = AwarenessArticle.query.order_by(AwarenessArticle.category, AwarenessArticle.title).all()
    return jsonify(
        articles=[
            {
                "id": article.id,
                "title": article.title,
                "category": article.category,
                "summary": article.summary,
                "body": article.body,
            }
            for article in articles
        ]
    )


@api.get("/quiz")
def quiz():
    return jsonify(
        questions=[
            {"id": item["id"], "question": item["question"], "options": item["options"]}
            for item in _quiz_items()
        ]
    )


@api.post("/quiz")
def score_quiz():
    answers = payload().get("answers")
    questions = _quiz_items(include_answers=True)
    if not isinstance(answers, list) or len(answers) != len(questions):
        return jsonify(error=f"Submit one answer for each of the {len(questions)} questions."), 400
    normalized = []
    for answer, question in zip(answers, questions):
        if isinstance(answer, bool) or not isinstance(answer, int) or not 0 <= answer < len(question["options"]):
            return jsonify(error="Choose a valid option for every question."), 400
        normalized.append(answer)
    details = [
        {
            "selected": answer,
            "correct": answer == question["answer"],
            "explanation": question["explanation"],
        }
        for answer, question in zip(normalized, questions)
    ]
    score = sum(detail["correct"] for detail in details)
    if current_user.is_authenticated:
        db.session.add(QuizAttempt(user_id=current_user.id, score=score, total=len(questions)))
        db.session.commit()
    return jsonify(score=score, total=len(questions), answers=details)


@api.get("/quiz/history")
@json_required
def quiz_history():
    attempts = (
        QuizAttempt.query.filter_by(user_id=current_user.id)
        .order_by(QuizAttempt.created_at.desc())
        .limit(50)
        .all()
    )
    return jsonify(
        attempts=[
            {"score": attempt.score, "total": attempt.total, "created_at": attempt.created_at.isoformat()}
            for attempt in attempts
        ]
    )


@api.post("/reports")
@json_required
def create_report():
    data = payload()
    category = data.get("category", "")
    description = data.get("description", "").strip() if isinstance(data.get("description", ""), str) else ""
    contact = data.get("contact", "").strip() if isinstance(data.get("contact", ""), str) else ""
    suspicious_url = data.get("suspicious_url", "")
    if category not in REPORT_CATEGORIES:
        return jsonify(error="Choose a valid report category."), 400
    if not 20 <= len(description) <= 5000:
        return jsonify(error="Describe what happened in 20 to 5,000 characters."), 400
    if not isinstance(suspicious_url, str) or len(suspicious_url) > 2048:
        return jsonify(error="The optional suspicious URL must be a valid URL of 2,048 characters or fewer."), 400
    suspicious_url = suspicious_url.strip()
    if suspicious_url:
        try:
            analyze_url(suspicious_url)
        except ValueError as error:
            return jsonify(error=f"Suspicious URL: {error}"), 400
        description += f"\n\nSuspicious URL supplied by reporter: {suspicious_url}"
        if len(description) > 5000:
            return jsonify(error="The description and suspicious URL must total 5,000 characters or fewer."), 400
    if contains_sensitive_secret(description):
        return jsonify(error="Do not include passwords, OTP values, UPI PINs or banking credentials in a report."), 400
    if contact and (len(contact) > 254 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", contact)):
        return jsonify(error="Enter a valid optional email address, or leave it blank."), 400
    report = ScamReport(
        reporter_id=current_user.id,
        category=category,
        description=description,
        contact=contact or None,
    )
    db.session.add(report)
    db.session.commit()
    return jsonify(report=serialize_report(report)), 201


@api.get("/reports")
@json_required
def my_reports():
    reports = ScamReport.query.filter_by(reporter_id=current_user.id).order_by(ScamReport.created_at.desc()).limit(50).all()
    return jsonify(reports=[serialize_report(report) for report in reports])


@api.get("/admin")
@admin_required
def admin_summary():
    shopping_check_types = ("trust_offer", "trust_discount", "trust_seller")
    reports = ScamReport.query.order_by(ScamReport.created_at.desc()).all()
    users = User.query.order_by(User.created_at.desc()).all()
    check_totals = {
        row[0]: row[1]
        for row in db.session.query(CheckHistory.check_type, func.count(CheckHistory.id))
        .group_by(CheckHistory.check_type)
        .all()
    }
    report_categories = {
        row[0]: row[1]
        for row in db.session.query(ScamReport.category, func.count(ScamReport.id))
        .group_by(ScamReport.category)
        .all()
    }
    recent_activity = (
        CheckHistory.query.order_by(CheckHistory.created_at.desc())
        .limit(20)
        .all()
    )
    return jsonify(
        stats={
            "users": User.query.count(),
            "reports": ScamReport.query.count(),
            "open_reports": ScamReport.query.filter(ScamReport.status != "resolved").count(),
            "total_checks": CheckHistory.query.count(),
            "company_checks": check_totals.get("trust_company", 0),
            "employee_checks": check_totals.get("trust_company", 0),
            "website_checks": check_totals.get("trust_website", 0),
            "shopping_checks": sum(check_totals.get(check_type, 0) for check_type in shopping_check_types),
            "message_checks": check_totals.get("message", 0),
            "url_checks": check_totals.get("url", 0),
            "trust_checks": sum(count for key, count in check_totals.items() if key.startswith("trust_")),
            "high_risk": CheckHistory.query.filter_by(risk_level="High").count(),
        },
        check_totals=check_totals,
        report_categories=report_categories,
        recent_activity=[
            {
                "type": event.check_type,
                "summary": event.summary,
                "risk_score": event.risk_score,
                "risk_level": event.risk_level,
                "created_at": event.created_at.isoformat(),
            }
            for event in recent_activity
        ],
        reports=[serialize_report(report) for report in reports],
        users=[serialize_user(user) for user in users],
        statuses=REPORT_STATUSES,
    )


@api.patch("/admin/reports/<int:report_id>")
@admin_required
def update_report(report_id):
    report = db.get_or_404(ScamReport, report_id)
    status = payload().get("status", "")
    if status not in REPORT_STATUSES:
        return jsonify(error="Choose a valid report status."), 400
    report.status = status
    db.session.commit()
    return jsonify(report=serialize_report(report))


@api.delete("/admin/reports/<int:report_id>")
@admin_required
def delete_report(report_id):
    report = db.get_or_404(ScamReport, report_id)
    db.session.delete(report)
    db.session.commit()
    return jsonify(deleted=True)


@api.patch("/admin/users/<int:user_id>")
@admin_required
def update_user_access(user_id):
    user = db.get_or_404(User, user_id)
    active = payload().get("is_active")
    if not isinstance(active, bool):
        return jsonify(error="Choose an active or disabled account state."), 400
    if user.id == current_user.id:
        return jsonify(error="You cannot disable your own administrator account."), 400
    if user.role == "admin":
        return jsonify(error="Administrator accounts cannot be disabled from this screen."), 400
    user.is_active = active
    db.session.commit()
    return jsonify(user=serialize_user(user))


def _serialize_article(article):
    return {
        "id": article.id,
        "title": article.title,
        "category": article.category,
        "summary": article.summary,
        "body": article.body,
        "created_at": article.created_at.isoformat(),
    }


@api.get("/admin/articles")
@admin_required
def admin_articles():
    articles = AwarenessArticle.query.order_by(AwarenessArticle.category, AwarenessArticle.title).all()
    return jsonify(articles=[_serialize_article(article) for article in articles])


@api.post("/admin/articles")
@admin_required
def create_article():
    fields, error = _validate_article(payload())
    if error:
        return jsonify(error=error), 400
    article = AwarenessArticle(**fields)
    db.session.add(article)
    db.session.commit()
    return jsonify(article=_serialize_article(article)), 201


@api.patch("/admin/articles/<int:article_id>")
@admin_required
def update_article(article_id):
    article = db.get_or_404(AwarenessArticle, article_id)
    fields, error = _validate_article(payload())
    if error:
        return jsonify(error=error), 400
    for field, value in fields.items():
        setattr(article, field, value)
    db.session.commit()
    return jsonify(article=_serialize_article(article))


@api.delete("/admin/articles/<int:article_id>")
@admin_required
def delete_article(article_id):
    article = db.get_or_404(AwarenessArticle, article_id)
    db.session.delete(article)
    db.session.commit()
    return jsonify(deleted=True)


@api.get("/admin/quiz")
@admin_required
def admin_quiz_questions():
    questions = QuizQuestion.query.order_by(QuizQuestion.id).all()
    return jsonify(
        questions=[
            {
                "id": question.id,
                "question": question.question,
                "options": question.options,
                "answer": question.answer,
                "explanation": question.explanation,
                "is_active": question.is_active,
            }
            for question in questions
        ]
    )


@api.post("/admin/quiz")
@admin_required
def create_quiz_question():
    fields, error = _validate_quiz_question(payload())
    if error:
        return jsonify(error=error), 400
    question = QuizQuestion(**fields)
    db.session.add(question)
    db.session.commit()
    return jsonify(question={"id": question.id, **fields, "is_active": question.is_active}), 201


@api.patch("/admin/quiz/<int:question_id>")
@admin_required
def update_quiz_question(question_id):
    question = db.get_or_404(QuizQuestion, question_id)
    data = payload()
    fields, error = _validate_quiz_question(data)
    if error:
        return jsonify(error=error), 400
    active = data.get("is_active", question.is_active)
    if not isinstance(active, bool):
        return jsonify(error="Question active status must be true or false."), 400
    for field, value in fields.items():
        setattr(question, field, value)
    question.is_active = active
    db.session.commit()
    return jsonify(
        question={
            "id": question.id,
            "question": question.question,
            "options": question.options,
            "answer": question.answer,
            "explanation": question.explanation,
            "is_active": question.is_active,
        }
    )


@api.delete("/admin/quiz/<int:question_id>")
@admin_required
def delete_quiz_question(question_id):
    question = db.get_or_404(QuizQuestion, question_id)
    db.session.delete(question)
    db.session.commit()
    return jsonify(deleted=True)


@api.post("/trustcheck/company")
def trustcheck_company():
    data = payload()
    try:
        result = trustcheck.verify_company(
            data.get("company_name"),
            data.get("website"),
            current_app.config["TRUSTCHECK_SEC_USER_AGENT"],
        )
    except ValueError as error:
        return jsonify(error=str(error)), 400
    _record_check("trust_company", result)
    return jsonify(result)


@api.post("/trustcheck/offer")
def trustcheck_offer():
    data = payload()
    try:
        result = trustcheck.check_shopping_offer(
            data.get("url"),
            data.get("payment_text", ""),
            data.get("product_name"),
            data.get("original_price"),
            data.get("offer_price"),
            data.get("marketplace_name"),
            {
                "client_id": current_app.config["TRUSTCHECK_AMAZON_CREATORS_CLIENT_ID"],
                "client_secret": current_app.config["TRUSTCHECK_AMAZON_CREATORS_CLIENT_SECRET"],
                "partner_tag": current_app.config["TRUSTCHECK_AMAZON_CREATORS_PARTNER_TAG"],
            },
        )
    except ValueError as error:
        return jsonify(error=str(error)), 400
    _record_check("trust_offer", result)
    return jsonify(result)


@api.post("/trustcheck/discount")
def trustcheck_discount():
    data = payload()
    try:
        result = trustcheck.check_discount(
            data.get("product_name"),
            data.get("original_price"),
            data.get("discounted_price"),
        )
    except ValueError as error:
        return jsonify(error=str(error)), 400
    _record_check("trust_discount", result)
    return jsonify(result)


@api.post("/trustcheck/website")
def trustcheck_website():
    data = payload()
    try:
        result = trustcheck.website_authenticity(data.get("url"))
    except ValueError as error:
        return jsonify(error=str(error)), 400
    _record_check("trust_website", result)
    return jsonify(result)


@api.post("/trustcheck/seller")
def trustcheck_seller():
    data = payload()
    try:
        result = trustcheck.check_seller(
            data.get("seller_name"),
            data.get("marketplace_url"),
            {
                "client_id": current_app.config["TRUSTCHECK_AMAZON_CREATORS_CLIENT_ID"],
                "client_secret": current_app.config["TRUSTCHECK_AMAZON_CREATORS_CLIENT_SECRET"],
                "partner_tag": current_app.config["TRUSTCHECK_AMAZON_CREATORS_PARTNER_TAG"],
            },
        )
    except ValueError as error:
        return jsonify(error=str(error)), 400
    _record_check("trust_seller", result)
    return jsonify(result)


@api.post("/trustcheck/social-ad")
def trustcheck_social_ad():
    screenshot = request.files.get("screenshot")
    try:
        result = trustcheck.check_social_ad(
            request.form.get("platform", ""),
            request.form.get("ad_text", ""),
            request.form.get("url", "").strip() or None,
            screenshot,
        )
    except ValueError as error:
        return jsonify(error=str(error)), 400
    _record_check("trust_social", result)
    return jsonify(result)


@api.post("/trustcheck/job-offer")
def trustcheck_job_offer():
    data = payload()
    try:
        result = trustcheck.check_job_offer(
            data.get("offer_text"),
            data.get("url"),
            data.get("company_name"),
            data.get("language", "en"),
        )
    except ValueError as error:
        return jsonify(error=str(error)), 400
    _record_check("trust_job", result)
    return jsonify(result)
