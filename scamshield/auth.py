from flask import Blueprint, current_app, redirect, send_from_directory, url_for
from flask_login import logout_user

auth = Blueprint("auth", __name__)


@auth.get("/login")
def login():
    return send_from_directory(current_app.config["FRONTEND_DIR"], "index.html")


@auth.get("/register")
def register():
    return send_from_directory(current_app.config["FRONTEND_DIR"], "index.html")


@auth.post("/logout")
def logout():
    logout_user()
    return redirect(url_for("routes.index"))
