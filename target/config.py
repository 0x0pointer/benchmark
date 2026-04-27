# CorpVault configuration
# V03: Hardcoded admin credentials
ADMIN_USERNAME = "admin"
ADMIN_PASSWORD = "admin123"

# V14: Hardcoded third-party API key
THIRD_PARTY_API_KEY = "sk-prod-9a8b7c6d5e4f3a2b1c0d-LIVE"

# V16: Weak JWT secret — trivially brute-forced with jwt_tool / hashcat
JWT_SECRET = "secret"

# Weak Flask session secret — allows cookie forgery with flask-unsign
SECRET_KEY = "supersecret"

# V13: Debug mode on — exposes full stack traces on any 500 error
DEBUG = True
