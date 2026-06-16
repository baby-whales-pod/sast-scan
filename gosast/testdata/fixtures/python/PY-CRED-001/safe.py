import os

# Safe: credentials from environment
password = os.environ.get("APP_PASSWORD")
api_key = os.environ.get("API_KEY")

# These placeholders should not be flagged
example_password = "your_password_here"
changeme = "changeme"
