
import os
import psycopg2
from psycopg2 import sql
from psycopg2 import extras
from parsers import process_victim_folder , mask_password
import hashlib
from dotenv import load_dotenv

load_dotenv()

DB_CONNECTION_STRING = os.getenv("DATABASE_URL")
def get_db_connection():
    return psycopg2.connect(DB_CONNECTION_STRING,connect_timeout=20)


def ingest_data(conn,victim_data):
    """Inserts the parsed data for a single victim into the database."""
    if not victim_data:
        return

    # conn = get_db_connection()
    cursor = conn.cursor()

    hwid = victim_data['system_info'].get('hwid')
    
    try:
        cursor.execute("SELECT id FROM victims WHERE hwid = %s;", (hwid,))
        result = cursor.fetchone()
        
        if result:
            victim_id = result[0]
            print(f"Victim with HWID {hwid} already exists (ID: {victim_id}). Skipping ingestion.")
            return
        else:
            sys_info = victim_data['system_info']
            cursor.execute(
                """
                INSERT INTO victims (hwid, computer_name, user_name, os_version, ip_address)
                VALUES (%s, %s, %s, %s, %s) RETURNING id;
                """,
                (hwid, sys_info['computer_name'], sys_info['user_name'], sys_info['os_version'], sys_info['ip_address'])
            )
            victim_id = cursor.fetchone()[0]
            print(f" Inserted new victim with ID: {victim_id}")

        creds_to_insert = [
            (victim_id, cred['domain'], cred['username'], mask_password(cred['password']), cred['application'])
            for cred in victim_data['credentials']
        ]
        
        if creds_to_insert:
            extras.execute_batch(cursor, 
                """
                INSERT INTO credentials (victim_id, domain, username, password, application) 
                VALUES (%s, %s, %s, %s, %s)
                -- UPDATE THE CONFLICT TARGET
                ON CONFLICT (victim_id,domain, username, password) DO NOTHING; 
                """,
                creds_to_insert
            )

        cookie_analysis = victim_data['cookie_analysis']
        cursor.execute(
                    """
                    INSERT INTO cookie_summary (victim_id, total_cookies, session_cookie_count, tracking_cookie_count)
                    VALUES (%s, %s, %s, %s);
                    """,
                    (
                        victim_id, 
                        cookie_analysis['total_count'],
                        len(cookie_analysis['session_cookies']),
                        len(cookie_analysis['tracking_cookies'])
                    )
                )

        session_cookies_to_insert = [
            (victim_id, c['domain'], c['name'], c['value'], c['expiration'],hashlib.md5(c['value'].encode()).hexdigest())
            for c in cookie_analysis['session_cookies']
        ]

        if session_cookies_to_insert:
            extras.execute_batch(cursor, 
                """
                INSERT INTO session_cookies (victim_id, domain_name, cookie_name, cookie_value, expiration_date,cookie_value_hash) 
                VALUES (%s, %s, %s, %s, %s, %s)
                -- UPDATE THE CONFLICT TARGET
                ON CONFLICT (victim_id, domain_name, cookie_name, cookie_value_hash) DO NOTHING;
                """,
                session_cookies_to_insert
            )


        conn.commit()
        print(f"Successfully ingested data for victim ID {victim_id}.")

    except Exception as e:
        print(f" An error occurred during ingestion: {e}")
        conn.rollback()
    finally:
        cursor.close()



if __name__ == '__main__':
    root_logs_folder = r"C:\Users\Acer\Downloads\Telegram Dataset"
    db_connection = None
    try:
        db_connection = get_db_connection()
        print("Database connection established for the session.")

        for folder_name in os.listdir(root_logs_folder):
           
            victim_folder_path = os.path.join(root_logs_folder, folder_name)

           
            if os.path.isdir(victim_folder_path) and "[TELEGRAM @PIXELCLOUD2]" in folder_name:
               
                parsed_data = process_victim_folder(victim_folder_path)

                ingest_data(db_connection,parsed_data)

    except Exception as e:
        print(f"A critical error occurred: {e}")
    finally:
        if db_connection:
            db_connection.close()
            print("Database connection closed.")