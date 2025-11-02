import pandas as pd
import os
import re
import tldextract 
from datetime import datetime

def parse_system(file_path):
    """Parses the System.txt file and returns a dictionary of system info."""
    system_info = {}
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()

        patterns = {
            'hwid': r"(?i)(?:MachineID|HWID):\s*([a-f0-9\-]+)",
            'computer_name': r"(?:Computer|Computer Name):\s*([^\n]+)",
            'user_name': r"(?:User|User Name):\s*([^\n]+)",
            'os_version': r"(?i)(?:OS Version|Operation System):\s*([^\n]+)",
            'ip_address': r"(?i)(?:-\s*)?(?:IP Address|IP):\s*([\d\.]+)"
        }

        for key, pattern in patterns.items():
            match = re.search(pattern, content)
            if match:
                value = match.group(1).strip()
                if key == 'ip_address':
                    parts = value.split('.')
                    if len(parts) == 4:
                        value = '.'.join(parts[:-1]) + '.0'
                system_info[key] = value
            else:
                system_info[key] = None

    except FileNotFoundError:
        print(f"Warning: {file_path} not found.")
        return None
    except Exception as e:
        print(f"Error parsing system file {file_path}: {e}")
        return None
        
    return system_info

def mask_password(password):
    """Masks a password, showing the first and last characters."""
    if password is None or len(password) < 3:
        return "***"
    
    return f"{password[0]}{'*' * (len(password) - 2)}{password[-1]}"


def parse_passwords(file_path):
    credentials = []
    
    # Regular expressions for each field
    url_pattern = re.compile(r"URL:\s*(?P<url>.+)", re.IGNORECASE)
    username_pattern = re.compile(r"(?:User|Username|Login):\s*(?P<username>.+)", re.IGNORECASE)
    password_pattern = re.compile(r"(?:Pass|Password):\s*(?P<password>.+)", re.IGNORECASE)
    application_pattern = re.compile(r"(?:Application|Soft|Browser):\s*(?P<application>.+)", re.IGNORECASE)
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as file:
            current_entry = {"domain": None, "username": None, "password": None, "application": None}

            for line in file:
                line=line.strip()
                if not line:
                    continue
                

                url_match = re.search(url_pattern, line)
                if url_match:
                    url = url_match.group('url')
                    if url.startswith("android://"):
                        domain_match = re.search(r"@([a-zA-Z0-9.-]+)(?=/)", url)
                        if domain_match:
                            current_entry["domain"] = domain_match.group(1)
                    else:
                        ext = tldextract.extract(url)
                        current_entry["domain"] = ext.domain

                username_match = re.search(username_pattern, line)
                if username_match:
                    current_entry["username"] = username_match.group(1)
                
                password_match = re.search(password_pattern, line)
                if password_match:
                    current_entry["password"] = password_match.group(1)

                
                application_match = re.search(application_pattern, line)
                if application_match:
                    current_entry["application"] = application_match.group(1)
                    
                
                if current_entry["domain"] and current_entry["username"] and current_entry["password"] and current_entry["application"]:
                    credentials.append(current_entry.copy())
                    current_entry = {"domain": None, "username": None, "password": None, "application": None}
                    

    except FileNotFoundError:
        return []
    except Exception as e:
        print(f"Error parsing password file {file_path}: {e}")
        return []

    return credentials

SESSION_COOKIE_NAMES =["sid","ssid","hsid","c_user","xs",
                "session","session_id","sessionid","session_id_time","auth-token","_edge_s","muidb","token","jwt"]


def analyze_cookies(cookie_list):
    """
    Takes a raw list of cookie dictionaries and categorizes them by risk.
    Returns a dictionary containing the analysis.
    """
    analysis = {
        'session_cookies': [],
        'tracking_cookies': [],
        'total_count': len(cookie_list)
    }

    known_trackers = ['scorecardresearch.com', 'adservice.google.com']

    for cookie in cookie_list:
        cookie_name_lower = cookie['name'].lower()
        
        # Dangerous session cookies
        if any(session_name in cookie_name_lower for session_name in SESSION_COOKIE_NAMES):
            analysis['session_cookies'].append(cookie)
            continue 

        if any(tracker in cookie['domain'] for tracker in known_trackers):
            analysis['tracking_cookies'].append(cookie)

    return analysis


def parse_single_cookie_file(file_path):

    cookies = []
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                if line.startswith('#') or not line.strip():
                    continue
                
                parts = line.strip().split('\t')
                if len(parts) == 7:
                    try:
                        timestamp = int(parts[4])
                        expiration = datetime.fromtimestamp(timestamp)
                    except (ValueError, OSError):
                        expiration = None

                    cookie = {
                        'domain': parts[0],
                        'flag': parts[1] == 'TRUE',
                        'path': parts[2],
                        'secure': parts[3] == 'TRUE',
                        'expiration': expiration,
                        'name': parts[5],
                        'value': parts[6]
                    }
                    cookies.append(cookie)
    except Exception as e:
        print(f"Error parsing single cookie file {os.path.basename(file_path)}: {e}")
        
    return cookies

def process_victim_folder(folder_path):
    """
    Main orchestrator function.
    Processes a single victim folder and returns all its data in a structured dictionary.
    """
    print()
    print()
    print(f"Processing folder: {os.path.basename(folder_path)}...")
    
    system_file = os.path.join(folder_path, "System.txt")
    victim_info = parse_system(system_file)
    if not victim_info or not victim_info.get('hwid'):
        print(f"Critical error: Could not parse system info or find HWID in {folder_path}. Skipping.")
        return None

    all_data = {
        'system_info': victim_info,
        'credentials': [],
        # 'cookies': []
    }
    
    raw_cookies=[]
    
    #Our nested crawler
    for root, dirs, files in os.walk(folder_path):
        for file in files:
            file_path = os.path.join(root, file)
            
            if "password" in file.lower():
                all_data['credentials'].extend(parse_passwords(file_path))


        for dir_name in dirs:
            if "cookies" in dir_name.lower():
                cookie_folder_path = os.path.join(root, dir_name)
                
                # Process every file inside the 'Cookies' folder
                for cookie_file_name in os.listdir(cookie_folder_path):
                    cookie_file_path = os.path.join(cookie_folder_path, cookie_file_name)
                    if os.path.isfile(cookie_file_path):
                        # all_data['cookies'].extend(parse_single_cookie_file(cookie_file_path))
                        raw_cookies.extend(parse_single_cookie_file(cookie_file_path))
                        
    
    all_data['cookie_analysis'] = analyze_cookies(raw_cookies)

    print(f"Finished processing. Found {len(all_data['credentials'])} credentials and {all_data['cookie_analysis']['total_count']} cookies.")
    
    return all_data

if __name__ == '__main__':

    # test_folder = r"C:\Users\Acer\Downloads\AE[TELEGRAM @PIXELCLOUD2]2025_09_08T11_53_32_230829"
    # test_folder = r"C:\Users\Acer\Downloads\IN[TELEGRAM @PIXELCLOUD2]2025_09_08T15_77_35_741598"
    test_folder = r"C:\Users\Acer\Downloads\MX[TELEGRAM @PIXELCLOUD2]2025_09_08T19_25_40_733040"
    test_folder = r"C:\Users\Acer\Downloads\Telegram Dataset\AE[TELEGRAM @PIXELCLOUD2]2025_09_08T10_38_04_528267"
    test_folder = r"C:\Users\Acer\Downloads\Telegram Dataset\AU[TELEGRAM @PIXELCLOUD2]2025_09_08T10_98_06_691406"
    
    if os.path.exists(test_folder):
        # Run the main processing function
        victim_data = process_victim_folder(test_folder)

        # Print the structured output to see the result
        if victim_data:
            print("\n--- PARSED DATA ---")
            print("\n[System Info]")
            for key, val in victim_data['system_info'].items():
                print(f"  {key}: {val}")
            
            print(f"\n[Found {len(victim_data['credentials'])} Credentials]")
            # print(victim_data['credentials'])

            # print(f"\n[Found {len(victim_data['cookies'])} Cookies]")
            print(victim_data['cookie_analysis'])
        else:
            print("No data was returned from the parser.")
    else:
        print(f"Error: The test path does not exist. Please update the 'test_folder' variable.")

