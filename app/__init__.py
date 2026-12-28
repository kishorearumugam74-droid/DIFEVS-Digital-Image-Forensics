"""Flask application factory for the Digital Image Forgery Detection System."""

from __future__ import annotations

import os

import click
from flask import Flask, jsonify, render_template
from flask_wtf.csrf import CSRFProtect
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import generate_password_hash

from app.config import Config
from app.db import close_db, get_db, init_db, utc_now_iso
from app.utils import EMAIL_RE, USERNAME_RE, format_bytes, format_timestamp, validate_password_strength

csrf = CSRFProtect()


def create_app(config_object: type[Config] | None = None) -> Flask:
    """Create and configure the Flask application instance."""
    app = Flask(__name__, instance_relative_config=False)
    app.config.from_object(config_object or Config)

    # Respect X-Forwarded-* headers when running behind Render's TLS reverse proxy
    if os.environ.get("RENDER") or os.environ.get("ENABLE_PROXY_FIX", "0") == "1":
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)  # type: ignore[method-assign]

    # Extensions
    csrf.init_app(app)

    # Lightweight unauthenticated health check endpoint for Render
    @app.route("/healthz")
    def healthz():
        return jsonify({"status": "ok"}), 200

    # Database setup & teardown
    init_db(app)
    app.teardown_appcontext(close_db)

    # Register blueprints
    from app.advanced_routes import adv_bp
    from app.auth import auth_bp, load_logged_in_user
    from app.routes import main_bp

    app.before_request(load_logged_in_user)
    app.register_blueprint(auth_bp)
    app.register_blueprint(main_bp)
    app.register_blueprint(adv_bp)

    @app.context_processor
    def inject_notifications():
        from flask import g

        if getattr(g, "user", None) is None:
            return {"unread_notif_count": 0, "recent_notifs": []}
        db = get_db()
        unread = db.execute(
            "SELECT COUNT(*) FROM notifications WHERE user_id = ? AND is_read = 0",
            (g.user["id"],),
        ).fetchone()[0]
        recent = db.execute(
            "SELECT id, category, title, message, link_url, is_read, created_at "
            "FROM notifications WHERE user_id = ? ORDER BY created_at DESC, id DESC LIMIT 5",
            (g.user["id"],),
        ).fetchall()
        return {"unread_notif_count": int(unread), "recent_notifs": recent}

    # Template filters
    app.jinja_env.filters["format_bytes"] = format_bytes
    app.jinja_env.filters["format_ts"] = format_timestamp

    # Security HTTP response headers
    @app.after_request
    def apply_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; "
            "script-src 'self' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
            "font-src 'self' https://cdn.jsdelivr.net https://fonts.gstatic.com; "
            "img-src 'self' data: blob:; "
            "object-src 'none'; "
            "frame-ancestors 'none';",
        )
        return response

    # Error handlers
    @app.errorhandler(403)
    def forbidden(_err):
        return render_template("errors/403.html"), 403

    @app.errorhandler(404)
    def not_found(_err):
        return render_template("errors/404.html"), 404

    @app.errorhandler(413)
    @app.errorhandler(RequestEntityTooLarge)
    def file_too_large(_err):
        return render_template("errors/413.html", max_mb=app.config["MAX_UPLOAD_MB"]), 413

    @app.errorhandler(500)
    def internal_error(_err):
        return render_template("errors/500.html"), 500

    # CLI commands for admin provisioning
    @app.cli.command("init-db")
    def init_db_command():
        """Initialize the SQLite database tables."""
        init_db(app)
        click.echo("Database initialized successfully.")

    @app.cli.command("create-admin")
    @click.option("--username", prompt=True, help="Administrator username")
    @click.option("--email", prompt=True, help="Administrator email address")
    @click.option("--full-name", default="System Administrator", help="Display name")
    @click.option(
        "--password",
        prompt=True,
        hide_input=True,
        confirmation_prompt=True,
        help="Administrator password",
    )
    def create_admin_command(username: str, email: str, full_name: str, password: str):
        """Create a new administrator account interactively."""
        username = username.strip()
        email = email.strip().lower()
        if not USERNAME_RE.match(username):
            raise click.ClickException("Invalid username format.")
        if not EMAIL_RE.match(email):
            raise click.ClickException("Invalid email format.")
        pw_err = validate_password_strength(password)
        if pw_err:
            raise click.ClickException(pw_err)

        db = get_db()
        existing = db.execute(
            "SELECT id FROM users WHERE username = ? OR email = ?",
            (username, email),
        ).fetchone()
        if existing:
            raise click.ClickException("A user with that username or email already exists.")

        db.execute(
            """
            INSERT INTO users (username, email, full_name, password_hash, role, is_active, created_at)
            VALUES (?, ?, ?, ?, 'admin', 1, ?)
            """,
            (username, email, full_name.strip(), generate_password_hash(password), utc_now_iso()),
        )
        db.commit()
        click.echo(f"Administrator account '{username}' created successfully.")

    @app.cli.command("promote-admin")
    @click.argument("identifier")
    def promote_admin_command(identifier: str):
        """Promote an existing user (by username or email) to admin role."""
        db = get_db()
        user = db.execute(
            "SELECT id, username, role FROM users WHERE username = ? OR email = ?",
            (identifier.strip(), identifier.strip().lower()),
        ).fetchone()
        if user is None:
            raise click.ClickException(f"User '{identifier}' not found.")
        db.execute("UPDATE users SET role = 'admin', is_active = 1 WHERE id = ?", (user["id"],))
        db.commit()
        click.echo(f"User '{user['username']}' promoted to admin.")

    return app
