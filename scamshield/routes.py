from flask import Blueprint, abort, current_app, send_from_directory
from flask_login import current_user, login_required

bp = Blueprint("routes", __name__)


@bp.get("/", endpoint="index")
@bp.get("/about", endpoint="about")
@bp.get("/message-checker", endpoint="message_checker")
@bp.get("/url-checker", endpoint="url_checker")
@bp.get("/awareness", endpoint="awareness")
@bp.get("/trustcheck", endpoint="trustcheck")
@bp.get("/report", endpoint="report")
@bp.get("/quiz", endpoint="quiz")
@bp.get("/portfolio", endpoint="portfolio")
def frontend():
    return send_from_directory(current_app.config["FRONTEND_DIR"], "index.html")


@bp.get("/dashboard")
@login_required
def dashboard():
    return frontend()


@bp.get("/admin")
@login_required
def admin_dashboard():
    if current_user.role != "admin":
        abort(403)
    return frontend()
