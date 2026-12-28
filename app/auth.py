"""Authentication blueprint: registration, login, logout, and access control decorators."""

from __future__ import annotations

from functools import wraps
from typing import Any, Callable

from flask import (
    Blueprint,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from app.db import get_db, log_activity, utc_now_iso
from app.utils import (
    EMAIL_RE,
    USERNAME_RE,
    is_safe_redirect_url,
    validate_password_strength,
)

auth_bp = Blueprint("auth", __name__)


def load_logged_in_user() -> None:
    """Populate flask.g.user from the authenticated session before each request."""
    user_id = session.get("user_id")
    if user_id is None:
        g.user = None
        return

    db = get_db()
    user = db.execute(
        "SELECT id, username, email, full_name, role, is_active, created_at, last_login_at "
        "FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()

    if user is None or not user["is_active"]:
        session.clear()
        g.user = None
        return
    g.user = dict(user)


def login_required(view: Callable[..., Any]) -> Callable[..., Any]:
    """Require an authenticated active session."""

    @wraps(view)
    def wrapped_view(*args: Any, **kwargs: Any) -> Any:
        if g.user is None:
            flash("Please sign in to access that page.", "warning")
            return redirect(url_for("auth.login", next=request.path))
        return view(*args, **kwargs)

    return wrapped_view


def admin_required(view: Callable[..., Any]) -> Callable[..., Any]:
    """Require an authenticated administrator account."""

    @wraps(view)
    def wrapped_view(*args: Any, **kwargs: Any) -> Any:
        if g.user is None:
            flash("Please sign in to access the administration console.", "warning")
            return redirect(url_for("auth.login", next=request.path))
        if g.user.get("role") != "admin":
            abort(403)
        return view(*args, **kwargs)

    return wrapped_view


@auth_bp.route("/register", methods=("GET", "POST"))
def register():
    """Register a new analyst account; the very first account atomically becomes admin."""
    if g.user is not None:
        return redirect(url_for("main.dashboard"))

    db = get_db()
    user_count = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    is_first_user = user_count == 0

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        full_name = request.form.get("full_name", "").strip()[:80]
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        errors: list[str] = []
        if not USERNAME_RE.match(username):
            errors.append(
                "Username must be 3–32 characters using letters, numbers, '.', '_', or '-'."
            )
        if not EMAIL_RE.match(email):
            errors.append("Please enter a valid email address.")
        pw_error = validate_password_strength(password)
        if pw_error:
            errors.append(pw_error)
        if password != confirm_password:
            errors.append("Password confirmation does not match.")

        if not errors:
            existing = db.execute(
                "SELECT id FROM users WHERE username = ? OR email = ?",
                (username, email),
            ).fetchone()
            if existing:
                errors.append("An account with that username or email already exists.")

        if errors:
            for err in errors:
                flash(err, "danger")
            return render_template(
                "auth/register.html",
                is_first_user=is_first_user,
                form_data={"username": username, "full_name": full_name, "email": email},
            ), 400

        password_hash = generate_password_hash(password)
        now = utc_now_iso()

        # Atomically assign admin role only if zero users currently exist
        try:
            db.execute("BEGIN IMMEDIATE")
            current_count = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            assigned_role = "admin" if current_count == 0 else "analyst"
            cursor = db.execute(
                """
                INSERT INTO users (username, email, full_name, password_hash, role, is_active, created_at)
                VALUES (?, ?, ?, ?, ?, 1, ?)
                """,
                (username, email, full_name or username, password_hash, assigned_role, now),
            )
            new_user_id = cursor.lastrowid
            db.commit()
        except Exception:
            db.rollback()
            flash("Unable to complete registration. Please try a different username or email.", "danger")
            return render_template(
                "auth/register.html",
                is_first_user=is_first_user,
                form_data={"username": username, "full_name": full_name, "email": email},
            ), 400

        log_activity(
            "USER_REGISTERED",
            f"Account '{username}' created with role '{assigned_role}'.",
            user_id=new_user_id,
            target_type="user",
            target_id=new_user_id,
            ip_address=request.remote_addr,
        )

        if assigned_role == "admin":
            flash(
                "Registration complete! As the first user, your account has been assigned Administrator privileges.",
                "success",
            )
        else:
            flash("Account created successfully. You may now sign in.", "success")
        return redirect(url_for("auth.login"))

    return render_template("auth/register.html", is_first_user=is_first_user, form_data={})


@auth_bp.route("/login", methods=("GET", "POST"))
def login():
    """Authenticate an existing user by username or email."""
    if g.user is not None:
        return redirect(url_for("main.dashboard"))

    if request.method == "POST":
        identifier = request.form.get("identifier", "").strip()
        password = request.form.get("password", "")

        if not identifier or not password:
            flash("Please provide both your username/email and password.", "danger")
            return render_template("auth/login.html", identifier=identifier), 400

        db = get_db()
        user = db.execute(
            "SELECT * FROM users WHERE username = ? OR email = ?",
            (identifier, identifier.lower()),
        ).fetchone()

        if user is None or not check_password_hash(user["password_hash"], password):
            log_activity(
                "LOGIN_FAILED",
                f"Failed sign-in attempt for identifier '{identifier[:64]}'.",
                ip_address=request.remote_addr,
            )
            flash("Invalid username/email or password.", "danger")
            return render_template("auth/login.html", identifier=identifier), 401

        if not user["is_active"]:
            flash("This account has been deactivated. Contact an administrator.", "warning")
            return render_template("auth/login.html", identifier=identifier), 403

        session.clear()
        session.permanent = True
        session["user_id"] = user["id"]
        db.execute(
            "UPDATE users SET last_login_at = ? WHERE id = ?",
            (utc_now_iso(), user["id"]),
        )
        db.commit()

        log_activity(
            "USER_LOGIN",
            f"User '{user['username']}' signed in.",
            user_id=user["id"],
            target_type="user",
            target_id=user["id"],
            ip_address=request.remote_addr,
        )

        next_url = request.form.get("next") or request.args.get("next")
        if is_safe_redirect_url(next_url):
            return redirect(next_url)  # type: ignore[arg-type]
        return redirect(url_for("main.dashboard"))

    return render_template(
        "auth/login.html",
        identifier="",
        next_url=request.args.get("next", ""),
    )


@auth_bp.route("/logout", methods=("POST",))
def logout():
    """Terminate the current authenticated session safely (POST + CSRF)."""
    user = g.user
    if user is not None:
        log_activity(
            "USER_LOGOUT",
            f"User '{user['username']}' signed out.",
            user_id=user["id"],
            target_type="user",
            target_id=user["id"],
            ip_address=request.remote_addr,
        )
    session.clear()
    flash("You have been signed out securely.", "info")
    return redirect(url_for("auth.login"))
