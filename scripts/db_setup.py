import os
import psycopg2
from dotenv import load_dotenv

load_dotenv()

DB_CONNECTION_STRING = os.getenv("DATABASE_URL")


CREATE_TABLES_SQL = """
CREATE TABLE IF NOT EXISTS victims (
    id SERIAL PRIMARY KEY,
    hwid TEXT UNIQUE NOT NULL,
    computer_name TEXT,
    user_name TEXT,
    os_version TEXT,
    ip_address TEXT,
    ingestion_date TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS credentials (
    id SERIAL PRIMARY KEY,
    victim_id INTEGER REFERENCES victims(id) ON DELETE CASCADE,
    domain TEXT,
    username TEXT,
    password TEXT,
    application TEXT ,
    UNIQUE (victim_id, domain, username, password)
);

CREATE TABLE IF NOT EXISTS cookie_summary (
    id SERIAL PRIMARY KEY,
    victim_id INTEGER UNIQUE REFERENCES victims(id) ON DELETE CASCADE,
    total_cookies INTEGER,
    session_cookie_count INTEGER,
    tracking_cookie_count INTEGER
);

CREATE TABLE IF NOT EXISTS session_cookies (
    id SERIAL PRIMARY KEY,
    victim_id INTEGER REFERENCES victims(id) ON DELETE CASCADE,
    domain_name TEXT,
    cookie_name TEXT,
    cookie_value TEXT,
    expiration_date TIMESTAMPTZ,
    cookie_value_hash TEXT,
    UNIQUE (victim_id, domain_name, cookie_name, cookie_value_hash)
);

"""

TRUNCATE_TABLE_SQL = """
TRUNCATE TABLE credentials, cookies, victims CASCADE;
"""


DROP_TABLE_SQL="""
DROP TABLE IF EXISTS credentials CASCADE;
DROP TABLE IF EXISTS session_cookies CASCADE;
DROP TABLE IF EXISTS session_cookies CASCADE;
"""

try:
    conn = psycopg2.connect(DB_CONNECTION_STRING)
    print("Connection to Neon cloud database successful.")
    
    cursor = conn.cursor()

    cursor.execute(CREATE_TABLES_SQL)
    print(" Tables created or already exist.")
    
    # Commit the changes
    conn.commit()

except psycopg2.OperationalError as e:
    print(f"Could not connect to the database: {e}")
except Exception as e:
    print(f"An error occurred: {e}")

finally:
    # Close the cursor and connection
    if 'cursor' in locals() and cursor:
        cursor.close()
    if 'conn' in locals() and conn:
        conn.close()
        print("Connection closed.")


