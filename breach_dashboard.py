import streamlit as st
import psycopg2
import re

# Your Neon PostgreSQL database connection string
DB_URL = "postgresql://neondb_owner:npg_XwNF1gtJlWO9@ep-icy-lab-admxtjpo-pooler.c-2.us-east-1.aws.neon.tech/neondb?sslmode=require&channel_binding=require"

# Database table and column names based on your schema
TABLE_NAME = 'credentials'
USERNAME_COLUMN = 'username'
PASSWORD_COLUMN = 'password'
DOMAIN_COLUMN = 'domain'  # Breach source/domain (adjust if different)
APPLICATION_COLUMN = 'application'  # Breach source/application (adjust if different)

def create_connection():
    return psycopg2.connect(DB_URL)

def detect_input_type(user_input):
    # Simple regex to check if input looks like an email/username
    email_pattern = r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$"
    if re.fullmatch(email_pattern, user_input):
        return USERNAME_COLUMN
    else:
        return PASSWORD_COLUMN

def search_breach(input_type, user_input):
    with create_connection() as conn:
        with conn.cursor() as cursor:
            query = f"""
            SELECT {DOMAIN_COLUMN}, {APPLICATION_COLUMN}, {USERNAME_COLUMN}, {PASSWORD_COLUMN}
            FROM {TABLE_NAME}
            WHERE LOWER({input_type}) = LOWER(%s)
            """
            cursor.execute(query, (user_input.strip(),))
            results = cursor.fetchall()
            return results

st.title("Credential Breach Search")

st.write("Enter your email/username or password to check if it has been breached.")

user_input = st.text_input("Email/Username or Password")

if st.button("Check"):
    if not user_input.strip():
        st.warning("Please enter an email/username or password.")
    else:
        input_type = detect_input_type(user_input)
        results = search_breach(input_type, user_input)

        if results:
            st.error(f"{input_type.capitalize()} found in breach database!")
            st.subheader("Data Breaches Details")
            for row in results:
                domain, application, username, password = row
                st.markdown(f"""
                <div style="
                    background-color:#222;
                    padding:16px;
                    border-radius:8px;
                    margin-bottom:12px;
                    font-family: monospace;">
                    <span style='color:#1aff7e; font-weight:bold; font-size:18px;'>{domain} Breach</span><br>
                    Exposed on <b>2025-09-10</b>. Leak type: Credential Leak.<br>
                    Source: {application}<br>
                    Compromised data: Username - <span style='color:#fae441;'>{username}</span>, 
                    Password - <span style='color:#fae441;'>{password}</span>
                </div>
                """, unsafe_allow_html=True)
        else:
            st.success(f"{input_type.capitalize()} NOT found. Your data appears safe.")