"""WTForms definitions (CSRF-protected via Flask-WTF)."""
from flask_wtf import FlaskForm
from wtforms import BooleanField, IntegerField, PasswordField, SelectField, StringField, TextAreaField
from wtforms.validators import Length, NumberRange, Optional


class CreateSecretForm(FlaskForm):
    secret = TextAreaField("Secret", validators=[Length(min=1, max=10000)])
    label = StringField("Label (optional)", validators=[Optional(), Length(max=200)])
    ttl = SelectField("Expires after", coerce=int)
    max_views = IntegerField(
        "Maximum views", validators=[Optional(), NumberRange(min=1, max=100)], default=1
    )
    unlimited_views = BooleanField("Allow unlimited views until expiry")
    passphrase = PasswordField(
        "Passphrase (optional)", validators=[Optional(), Length(max=200)]
    )
