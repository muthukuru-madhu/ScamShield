import pytest

from scamshield import create_app, default_articles
from scamshield.extensions import db
from scamshield.models import AwarenessArticle


@pytest.fixture()
def app():
    app = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-key-not-for-production",
            "SQLALCHEMY_DATABASE_URI": "sqlite://",
            "WTF_CSRF_ENABLED": False,
            "SESSION_COOKIE_SECURE": False,
            "CORS_ORIGINS": ["http://127.0.0.1:5500"],
        }
    )
    with app.app_context():
        db.create_all()
        db.session.add_all(AwarenessArticle(**article) for article in default_articles())
        db.session.commit()
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture()
def client(app):
    return app.test_client()
