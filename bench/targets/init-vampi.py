import os

from config import db, vuln_app
from models.user_model import User

users = (
    ("alice", os.environ["VAMPI_ALICE_PASSWORD"], "alice@vampi.local"),
    ("bob", os.environ["VAMPI_BOB_PASSWORD"], "bob@vampi.local"),
)

with vuln_app.app.app_context():
    db.create_all()
    for username, password, email in users:
        user = User.query.filter_by(username=username).first()
        if user is None:
            User.register_user(username, password, email)
        else:
            user.password = password
            user.email = email
            user.admin = False
    db.session.commit()
