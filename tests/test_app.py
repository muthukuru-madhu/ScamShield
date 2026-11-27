import base64
import json
from io import BytesIO

from scamshield.extensions import db
from scamshield.models import CheckHistory, QuizAttempt, ScamReport, User
from scamshield import trustcheck


def register(client, email="person@example.com"):
    return client.post(
        "/api/auth/register",
        json={"name": "Test Person", "email": email, "password": "a-very-long-test-password"},
    )


def test_frontend_and_api_routes_are_available(client):
    for path in (
        "/",
        "/about",
        "/message-checker",
        "/url-checker",
        "/awareness",
        "/trustcheck",
        "/quiz",
        "/portfolio",
        "/login",
        "/register",
        "/style.css",
        "/script.js",
    ):
        assert client.get(path).status_code == 200
    assert client.get("/dashboard").status_code == 302
    assert client.get("/admin").status_code == 302

    homepage = client.get("/")
    assert b"ScamShield" in homepage.data
    assert b"style.css" in homepage.data
    assert b"script.js" in homepage.data
    assert b"data-view=\"admin\"" in homepage.data
    assert b"data-view=\"trustcheck\"" in homepage.data
    assert b"id=\"company-form\"" in homepage.data
    assert b"id=\"dash-total-check-count\"" in homepage.data
    assert b"data-history-list=\"employee\"" in homepage.data
    assert b"data-history-list=\"shopping\"" in homepage.data
    assert b"id=\"profile-card\"" in homepage.data
    assert b"id=\"admin-recent-activity\"" in homepage.data
    assert b"data-view=\"portfolio\"" in homepage.data
    stylesheet = client.get("/style.css").data
    assert b"--navy: #F0FDF4" in stylesheet
    assert b"--panel: #FFFFFF" in stylesheet
    assert b"--blue: #16A34A" in stylesheet
    assert b"--heading: #1F2937" in stylesheet

    assert client.get("/api/csrf").status_code == 200
    awareness = client.get("/api/awareness").get_json()
    assert len(awareness["articles"]) >= 4
    assert len(client.get("/api/quiz").get_json()["questions"]) == 5


def test_stats_and_unknown_api_paths_return_json(client):
    stats = client.get("/api/stats")
    assert stats.status_code == 200
    assert stats.is_json
    assert {"users", "reports", "message_checks", "url_checks"} <= stats.json.keys()

    account = client.get("/api/me")
    assert account.status_code == 200
    assert account.is_json

    unknown = client.get("/api/api")
    assert unknown.status_code == 404
    assert unknown.is_json
    assert "error" in unknown.json


def test_checkers_return_explainable_results_and_validate_inputs(client):
    message = client.post(
        "/api/message-check",
        json={"message": "URGENT! Your bank account is locked. Click the link to verify your password and OTP."},
    )
    assert message.status_code == 200
    assert message.json["level"] == "High"
    assert message.json["score"] >= 65
    assert message.json["suspicious_words"]
    assert message.json["explanation"]
    assert message.json["recommendations"]

    url = client.post("/api/url-check", json={"url": "http://paypal.secure-login.top/verify"})
    assert url.status_code == 200
    assert url.json["level"] == "Medium"
    assert url.json["https"] is False
    assert "Not using HTTPS" in url.json["explanation"] or "http://" in url.json["url"]

    invalid = client.post("/api/url-check", json={"url": "https://user:pass@example.com"})
    assert invalid.status_code == 400
    ipv6 = client.post("/api/url-check", json={"url": "https://[::1]/"})
    assert ipv6.status_code == 200
    assert "IP-address host" in ipv6.json["suspicious_patterns"]
    too_long = client.post("/api/message-check", json={"message": "a" * 5001})
    assert too_long.status_code == 400


def test_registration_login_reporting_and_user_dashboard(client, app):
    response = register(client)
    assert response.status_code == 201
    assert response.json["user"]["role"] == "user"
    with app.app_context():
        user = User.query.filter_by(email="person@example.com").one()
        assert user.check_password("a-very-long-test-password")
        assert user.password_hash != "a-very-long-test-password"

    report_response = client.post(
        "/api/reports",
        json={
            "category": "Phishing message",
            "description": "A message impersonated my delivery provider and requested my account details.",
            "contact": "",
        },
    )
    assert report_response.status_code == 201
    assert client.get("/api/reports").json["reports"][0]["category"] == "Phishing message"
    dashboard = client.get("/api/dashboard")
    assert dashboard.status_code == 200
    assert dashboard.json["counts"]["reports_submitted"] == 1
    unsafe_url_report = client.post(
        "/api/reports",
        json={
            "category": "Fraudulent website",
            "description": "A suspicious site requested my account details before showing its offer.",
            "suspicious_url": "https://user:password@example.com/",
        },
    )
    assert unsafe_url_report.status_code == 400
    with app.app_context():
        assert ScamReport.query.count() == 1

    assert client.post("/api/auth/logout", json={}).status_code == 200
    failed_login = client.post("/api/auth/login", json={"email": "person@example.com", "password": "wrong"})
    assert failed_login.status_code == 401
    good_login = client.post(
        "/api/auth/login",
        json={"email": "person@example.com", "password": "a-very-long-test-password"},
    )
    assert good_login.status_code == 200
    assert good_login.json["user"]["email"] == "person@example.com"


def test_admin_can_moderate_reports_and_disable_users(client, app):
    register(client)
    with app.app_context():
        user = User.query.filter_by(email="person@example.com").one()
        report = ScamReport(
            reporter_id=user.id,
            category="Other",
            description="A suspicious caller pretended to be someone from technical support.",
        )
        admin = User(name="Admin", email="admin@example.com", role="admin")
        admin.set_password("a-different-long-admin-password")
        db.session.add_all([report, admin])
        db.session.commit()
        report_id, user_id = report.id, user.id

    client.post("/api/auth/logout", json={})
    assert client.get("/api/admin").status_code == 401
    assert client.get("/admin").status_code == 302
    login_response = client.post(
        "/api/auth/login",
        json={"email": "admin@example.com", "password": "a-different-long-admin-password"},
    )
    assert login_response.status_code == 200
    assert login_response.json["user"]["role"] == "admin"
    assert client.get("/api/admin").json["stats"]["reports"] == 1
    assert client.get("/admin").status_code == 200

    changed = client.patch(f"/api/admin/reports/{report_id}", json={"status": "resolved"})
    assert changed.status_code == 200
    disabled = client.patch(f"/api/admin/users/{user_id}", json={"is_active": False})
    assert disabled.status_code == 200
    with app.app_context():
        assert db.session.get(ScamReport, report_id).status == "resolved"
        assert db.session.get(User, user_id).is_active is False
    assert client.delete(f"/api/admin/reports/{report_id}").status_code == 200
    with app.app_context():
        assert db.session.get(ScamReport, report_id) is None


def test_non_admin_cannot_open_admin_page_or_read_admin_summary(client):
    assert register(client).status_code == 201
    assert client.get("/admin").status_code == 403
    assert client.get("/api/admin").status_code == 403


def test_dashboard_and_admin_analytics_count_saved_check_types(client, app):
    assert register(client).status_code == 201
    with app.app_context():
        user = User.query.filter_by(email="person@example.com").one()
        db.session.add_all(
            [
                CheckHistory(user_id=user.id, check_type=check_type, risk_score=15, risk_level="Low", summary=f"{check_type} check")
                for check_type in ("message", "url", "trust_company", "trust_website", "trust_offer", "trust_discount", "trust_seller")
            ]
        )
        db.session.commit()

    dashboard = client.get("/api/dashboard")
    counts = dashboard.json["counts"]
    assert counts["total_checks"] == 7
    assert counts["company_checks"] == counts["employee_checks"] == 1
    assert counts["website_checks"] == 1
    assert counts["shopping_checks"] == 3

    client.post("/api/auth/logout", json={})
    admin = User(name="Admin", email="admin@example.com", role="admin")
    admin.set_password("a-different-long-admin-password")
    with app.app_context():
        db.session.add(admin)
        db.session.commit()
    client.post("/api/auth/login", json={"email": "admin@example.com", "password": "a-different-long-admin-password"})
    summary = client.get("/api/admin").json
    assert summary["stats"]["total_checks"] == 7
    assert summary["stats"]["company_checks"] == summary["stats"]["employee_checks"] == 1
    assert summary["stats"]["website_checks"] == 1
    assert summary["stats"]["shopping_checks"] == 3
    assert len(summary["recent_activity"]) == 7


def test_quiz_scoring_and_origin_scoped_cors(client):
    response = client.post("/api/quiz", json={"answers": [1, 1, 1, 1, 0]})
    assert response.status_code == 200
    assert response.json["score"] == 5
    assert len(response.json["answers"]) == 5
    assert client.post("/api/quiz", json={"answers": [9]}).status_code == 400

    preflight = client.options(
        "/api/auth/login",
        headers={
            "Origin": "http://127.0.0.1:5500",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type,x-csrftoken",
        },
    )
    assert preflight.headers["Access-Control-Allow-Origin"] == "http://127.0.0.1:5500"
    assert preflight.headers["Access-Control-Allow-Credentials"] == "true"


def test_localized_detection_privacy_dashboard_and_sensitive_input(client, app):
    assert register(client).status_code == 201
    hindi = client.post(
        "/api/message-check",
        json={"message": "तुरंत बैंक भुगतान भेजें", "language": "hi", "channel": "whatsapp"},
    )
    assert hindi.status_code == 200
    assert hindi.json["language"] == "hi"
    assert hindi.json["level"] in {"Medium", "High"}
    assert "संदेश" in hindi.json["explanation"]

    telugu = client.post(
        "/api/message-check",
        json={"message": "తక్షణం బ్యాంక్ చెల్లింపు పంపండి", "language": "te"},
    )
    assert telugu.status_code == 200
    assert telugu.json["language"] == "te"
    assert "సందేశం" in telugu.json["explanation"]

    high_risk = client.post(
        "/api/message-check",
        json={"message": "URGENT! Your account is locked. Click the link to verify your password now."},
    )
    assert high_risk.status_code == 200
    assert high_risk.json["level"] == "High"
    assert client.post("/api/message-check", json={"message": "OTP 123456", "language": "en"}).status_code == 400
    assert client.post(
        "/api/reports",
        json={
            "category": "Other",
            "description": "A message listed OTP 123456 and asked me to verify the sender.",
        },
    ).status_code == 400

    job = client.post(
        "/api/trustcheck/job-offer",
        json={
            "company_name": "Example Employer",
            "offer_text": "Pay an upfront registration fee to guarantee employment.",
        },
    )
    assert job.status_code == 200
    assert job.json["risk_score"] > 0

    dashboard = client.get("/api/dashboard")
    assert dashboard.status_code == 200
    assert dashboard.json["counts"]["message_checks"] == 3
    assert dashboard.json["counts"]["high_risk"] >= 1
    assert len(dashboard.json["recent_activity"]) == 4
    assert all("URGENT" not in event["summary"] for event in dashboard.json["recent_activity"])
    with app.app_context():
        events = CheckHistory.query.order_by(CheckHistory.id).all()
        assert all(event.summary in {"Message check", "Trust Job check"} for event in events)


def test_admin_article_quiz_crud_and_quiz_history(client):
    admin = User(name="Content Admin", email="content@example.com", role="admin")
    admin.set_password("a-different-long-admin-password")
    from scamshield.extensions import db

    with client.application.app_context():
        db.session.add(admin)
        db.session.commit()

    assert client.post(
        "/api/auth/login",
        json={"email": "content@example.com", "password": "a-different-long-admin-password"},
    ).status_code == 200

    created_article = client.post(
        "/api/admin/articles",
        json={
            "title": "Test awareness entry",
            "category": "Testing",
            "summary": "A concise test article summary.",
            "body": "A longer test article body for verifying admin content management.",
        },
    )
    assert created_article.status_code == 201
    article_id = created_article.json["article"]["id"]
    assert client.patch(
        f"/api/admin/articles/{article_id}",
        json={
            "title": "Updated awareness entry",
            "category": "Testing",
            "summary": "An updated test article summary.",
            "body": "An updated test article body for verifying article edits.",
        },
    ).status_code == 200
    assert client.delete(f"/api/admin/articles/{article_id}").status_code == 200

    created_question = client.post(
        "/api/admin/quiz",
        json={
            "question": "What is the safest next step?",
            "options": ["Share your OTP", "Verify through an official channel"],
            "answer": 1,
            "explanation": "Use a trusted official channel and keep one-time codes private.",
        },
    )
    assert created_question.status_code == 201
    quiz_id = created_question.json["question"]["id"]
    assert client.get("/api/quiz").json["questions"][0]["id"] == quiz_id
    score = client.post("/api/quiz", json={"answers": [1]})
    assert score.status_code == 200
    assert score.json["score"] == 1
    assert client.get("/api/quiz/history").json["attempts"][0]["score"] == 1
    assert client.patch(
        f"/api/admin/quiz/{quiz_id}",
        json={
            "question": "Updated safety question?",
            "options": ["Trust every offer", "Check an independent source"],
            "answer": 1,
            "explanation": "Independent verification is safer.",
            "is_active": True,
        },
    ).status_code == 200
    assert client.delete(f"/api/admin/quiz/{quiz_id}").status_code == 200


def test_api_requires_csrf_token():
    app = __import__("scamshield").create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "csrf-test-key",
            "SQLALCHEMY_DATABASE_URI": "sqlite://",
        }
    )
    with app.test_client() as client:
        response = client.post(
            "/api/auth/register",
            json={"name": "No Token", "email": "n@example.com", "password": "long-password-123"},
        )
        assert response.status_code == 400


def test_trustcheck_api_analyzes_submitted_urls_without_fetching_them(client, monkeypatch):
    visited_urls = []
    monkeypatch.setattr(trustcheck, "_SITE_STATUS_CACHE", {})
    monkeypatch.setattr(trustcheck, "urlopen", lambda *args, **kwargs: visited_urls.append(args[0]))
    probed_hosts = []
    monkeypatch.setattr(
        trustcheck,
        "_probe_marketplace_site",
        lambda host: probed_hosts.append(host) or "Reachable (HTTP 200); product page not checked.",
    )

    website = client.post("/api/trustcheck/website", json={"url": "https://paypal-login.example"})
    assert website.status_code == 200
    assert website.json["risk_score"] > 0
    assert website.json["suspicious_patterns"]
    invalid_website = client.post("/api/trustcheck/website", json={"url": "file:///etc/passwd"})
    assert invalid_website.status_code == 400

    offer = client.post(
        "/api/trustcheck/offer",
        json={
            "url": "https://www.amazon.in/dp/example?next=https%3A%2F%2Fother.example%2F",
            "payment_text": "Send payment to my personal UPI before delivery",
            "product_name": "Example phone",
            "original_price": "1000",
            "offer_price": "200",
            "marketplace_name": "Amazon",
        },
    )
    assert offer.status_code == 200
    assert offer.json["marketplace"] == "Amazon"
    assert "redirect" in offer.json["redirect_check"].lower()
    assert offer.json["seller"] == "Unable to verify"
    assert offer.json["discount_percentage"] == 80
    assert offer.json["price_source"] == "User-entered; not independently verified"
    assert offer.json["marketplace_api_status"].startswith("Not connected")
    assert offer.json["historical_price"].startswith("Not connected")
    assert offer.json["cross_marketplace_price_comparison"].startswith("Not connected")
    assert offer.json["website_availability"].startswith("Reachable")
    assert probed_hosts == ["www.amazon.in"]

    seller = client.post(
        "/api/trustcheck/seller",
        json={"seller_name": "Example Store", "marketplace_url": "https://www.amazon.in/item/example"},
    )
    assert seller.status_code == 200
    assert seller.json["rating"] == "Unable to verify"
    assert seller.json["review_count"] == "Unable to verify"

    ad = client.post(
        "/api/trustcheck/social-ad",
        data={
            "platform": "instagram",
            "ad_text": "Limited time free prize, act now",
            "screenshot": (
                BytesIO(base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/oQAAAABJRU5ErkJggg==")),
                "offer.png",
            ),
        },
        content_type="multipart/form-data",
    )
    assert ad.status_code == 200
    assert ad.json["screenshot"]["stored"] is False
    assert "OCR" in ad.json["screenshot"]["status"]
    assert visited_urls == []


def test_amazon_creators_api_returns_only_source_backed_offer_data(client, app, monkeypatch):
    app.config.update(
        TRUSTCHECK_AMAZON_CREATORS_CLIENT_ID="test-creators-client",
        TRUSTCHECK_AMAZON_CREATORS_CLIENT_SECRET="test-creators-secret",
        TRUSTCHECK_AMAZON_CREATORS_PARTNER_TAG="test-20",
    )
    monkeypatch.setattr(trustcheck, "_SITE_STATUS_CACHE", {})
    monkeypatch.setattr(trustcheck, "_AMAZON_TOKEN_CACHE", {})
    monkeypatch.setattr(trustcheck, "_AMAZON_ITEM_CACHE", {})
    monkeypatch.setattr(
        trustcheck,
        "_probe_marketplace_site",
        lambda host: "Reachable (HTTP 200); product page not checked.",
    )
    api_payload = {
        "itemsResult": {
            "items": [{
                "asin": "B012345678",
                "itemInfo": {"title": {"displayValue": "Source-backed test product"}},
                "offersV2": {
                    "listings": [{
                        "isBuyBoxWinner": True,
                        "availability": {"type": "IN_STOCK", "message": "In Stock"},
                        "merchantInfo": {"name": "Amazon.in"},
                        "price": {
                            "money": {"amount": 900, "currency": "INR", "displayAmount": "₹900"},
                            "savingBasis": {
                                "money": {"amount": 1000, "currency": "INR", "displayAmount": "₹1,000"}
                            },
                            "savings": {"percentage": 10},
                        },
                        "dealDetails": {"badge": "Limited Time Deal"},
                    }]
                },
            }]
        }
    }

    class FakeResponse:
        def __init__(self, value):
            self.value = value

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self, _limit):
            return self.value

    requests = []

    def fake_urlopen(request, timeout):
        requests.append((request, timeout))
        if request.full_url == "https://api.amazon.co.uk/auth/o2/token":
            return FakeResponse(b'{"access_token":"test-access-token","expires_in":3600}')
        assert request.full_url == trustcheck.AMAZON_CREATORS_API_ENDPOINT
        return FakeResponse(json.dumps(api_payload).encode("utf-8"))

    monkeypatch.setattr(trustcheck, "urlopen", fake_urlopen)
    original_check = trustcheck.check_shopping_offer
    received_config = []

    def capture_config(*args, **kwargs):
        received_config.append(kwargs.get("amazon_config", args[-1] if len(args) > 6 else None))
        return original_check(*args, **kwargs)

    monkeypatch.setattr(trustcheck, "check_shopping_offer", capture_config)
    response = client.post(
        "/api/trustcheck/offer",
        json={"url": "https://www.amazon.in/dp/B012345678"},
    )

    assert response.status_code == 200
    assert received_config[0]["client_id"] == "test-creators-client"
    assert trustcheck._amazon_api_configured(received_config[0]), received_config[0]
    result = response.json
    assert result["marketplace"] == "Amazon"
    assert result["marketplace_api_status"] == "Amazon Creators API returned product data."
    assert result["product_listing_status"] == "Product record returned by Amazon Creators API."
    assert result["listing_title"] == "Source-backed test product"
    assert result["api_current_price"] == "₹900"
    assert result["api_reference_price"] == "₹1,000"
    assert result["api_discount_percentage"] == 10
    assert result["api_availability"] == "In Stock"
    assert result["seller"] == "Amazon.in"
    assert "not independently verified" in result["seller_identity"]
    assert result["rating"] == "Unable to verify"
    assert result["review_count"] == "Unable to verify"
    assert "Deal details returned" in result["offer_confirmation"]
    assert result["coupon_verification"].startswith("Not connected")
    assert result["historical_price"].startswith("Not connected")
    assert len(result["supporting_evidence"]) == 2
    assert [request.full_url for request, _timeout in requests] == [
        "https://api.amazon.co.uk/auth/o2/token",
        trustcheck.AMAZON_CREATORS_API_ENDPOINT,
    ]
    assert all(timeout <= 8 for _request, timeout in requests)

    seller = client.post(
        "/api/trustcheck/seller",
        json={"seller_name": "Seller entered by user", "marketplace_url": "https://www.amazon.in/dp/B012345678"},
    )
    assert seller.status_code == 200
    assert seller.json["marketplace_seller_name"] == "Amazon.in"
    assert seller.json["seller_identity"].startswith("Marketplace-reported")
    assert seller.json["rating"] == "Unable to verify"
    assert len(requests) == 2


def test_shopping_api_unavailable_fields_and_untrusted_hosts_are_explicit(client, monkeypatch):
    probed_hosts = []
    monkeypatch.setattr(trustcheck, "_SITE_STATUS_CACHE", {})
    monkeypatch.setattr(
        trustcheck,
        "_probe_marketplace_site",
        lambda host: probed_hosts.append(host) or "Reachable (HTTP 200); product page not checked.",
    )

    for domain, marketplace in (
        ("www.flipkart.com", "Flipkart"),
        ("www.myntra.com", "Myntra"),
        ("www.meesho.com", "Meesho"),
    ):
        response = client.post("/api/trustcheck/offer", json={"url": f"https://{domain}/item/123"})
        assert response.status_code == 200
        assert response.json["marketplace"] == marketplace
        assert response.json["marketplace_api_status"].startswith("Not connected")
        assert response.json["api_current_price"] == "Unable to verify"
        assert response.json["seller"] == "Unable to verify"

    untrusted = client.post(
        "/api/trustcheck/offer",
        json={"url": "https://amazon.in.attacker.example/product"},
    )
    assert untrusted.status_code == 200
    assert untrusted.json["marketplace"] == "Unable to verify"
    assert probed_hosts == ["www.flipkart.com", "www.myntra.com", "www.meesho.com"]


def test_marketplace_availability_probe_blocks_non_public_dns(monkeypatch):
    monkeypatch.setattr(
        trustcheck.socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [(None, None, None, None, ("127.0.0.1", 443))],
    )
    status = trustcheck._probe_marketplace_site("www.amazon.in")
    assert "non-public DNS result was blocked" in status


def test_trustcheck_company_employee_facts_are_sourced_and_scoped(client, app, monkeypatch):
    app.config["TRUSTCHECK_SEC_USER_AGENT"] = "ScamShield tests contact test@example.com"
    facts_data = {
        "facts": {
            "dei": {
                "EntityNumberOfEmployees": {
                    "units": {
                        "people": [
                            {"form": "10-K", "val": 100000, "filed": "2023-02-01", "end": "2022-09-24"},
                            {"form": "10-K", "val": 120000, "filed": "2024-02-01", "end": "2023-09-30"},
                        ]
                    }
                }
            }
        }
    }

    def fake_fetch(url, user_agent, max_bytes):
        if url == trustcheck.SEC_TICKERS_URL:
            return {"0": {"cik_str": 320193, "ticker": "AAPL", "title": "Apple Inc."}}, None
        return facts_data, None

    monkeypatch.setattr(trustcheck, "_fetch_sec_json", fake_fetch)
    response = client.post("/api/trustcheck/company", json={"company_name": "Apple Inc."})

    assert response.status_code == 200
    company = response.json["company"]
    assert company["matched_name"] == "Apple Inc."
    assert company["employees"]["reported_count"] == 120000
    assert company["employees"]["reporting_date"] == "2023-09-30"
    assert company["employees"]["source"].startswith("SEC companyfacts")
    assert company["employee_count_worldwide"] == "Unable to verify global scope"
    assert company["employees_in_india"] == "Not publicly available"
    assert len(company["employee_growth_3_to_5_years"]) == 2
    assert company["company_size"] == "Enterprise"
    assert response.json["supporting_evidence"]


def test_trustcheck_discount_and_sensitive_input_validation(client):
    discount = client.post(
        "/api/trustcheck/discount",
        json={"product_name": "Example phone", "original_price": "1000", "discounted_price": "200"},
    )
    assert discount.status_code == 200
    assert discount.json["discount_percentage"] == 80
    assert "No fraud conclusion" in discount.json["fraud_conclusion"]
    assert discount.json["risk_score"] < 65

    payment_secret = client.post(
        "/api/trustcheck/offer",
        json={"url": "https://www.amazon.in/item", "payment_text": "My OTP is 123456"},
    )
    assert payment_secret.status_code == 400

    ad_secret = client.post(
        "/api/trustcheck/social-ad",
        data={
            "platform": "instagram",
            "ad_text": "My password is secret123",
            "screenshot": (BytesIO(b"not an image"), "offer.png"),
        },
        content_type="multipart/form-data",
    )
    assert ad_secret.status_code == 400


def test_trustcheck_social_screenshot_rejects_unrecognized_content(client):
    response = client.post(
        "/api/trustcheck/social-ad",
        data={
            "platform": "facebook",
            "screenshot": (BytesIO(b"<svg onload=alert(1)>"), "offer.svg"),
        },
        content_type="multipart/form-data",
    )
    assert response.status_code == 400
    assert "PNG, JPEG or WebP" in response.json["error"]


def test_oversized_api_upload_returns_json_error():
    app = __import__("scamshield").create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "upload-test-key",
            "SQLALCHEMY_DATABASE_URI": "sqlite://",
            "WTF_CSRF_ENABLED": False,
            "MAX_CONTENT_LENGTH": 256,
        }
    )
    with app.test_client() as client:
        response = client.post(
            "/api/trustcheck/social-ad",
            data={"platform": "instagram", "ad_text": "x" * 512},
        )
    assert response.status_code == 413
    assert response.is_json
    assert "5 MB" in response.json["error"]
