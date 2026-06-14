import re
import argparse

# 1. Define what we are hunting for (Signatures & Thresholds)
SQLI_PATTERN = r"(UNION|SELECT|INSERT|--|')"
BRUTE_FORCE_THRESHOLD = 3

def analyze_logs(logfile_path):
    failed_logins = {}
    alerts_found = False
    
    print(f"[*] Starting analysis on log file: {logfile_path}...\n")
    
    try:
        with open(logfile_path, 'r') as file:
            for line_num, line in enumerate(file, 1):
                
                # Check for SQL Injection Signatures
                if re.search(SQLI_PATTERN, line, re.IGNORECASE):
                    print(f"[!] ALERT [Line {line_num}]: Potential SQL Injection detected!")
                    print(f"    Log Entry: {line.strip()}\n")
                    alerts_found = True
                
                # Check for Failed Admin Logins (HTTP Status 401)
                if "401" in line and "/admin/login" in line:
                    ip = line.split()[0]  # Grabs the IP address at the start of the line
                    failed_logins[ip] = failed_logins.get(ip, 0) + 1

        # Check if any IP crossed the brute force threshold
        for ip, count in failed_logins.items():
            if count >= BRUTE_FORCE_THRESHOLD:
                print(f"[!] ALERT: Brute Force detected from IP: {ip}")
                print(f"    Details: {count} failed login attempts recorded.\n")
                alerts_found = True

        if not alerts_found:
            print("[+] Analysis complete. No suspicious activity detected.")

    except FileNotFoundError:
        print(f"[-] Error: The file '{logfile_path}' could not be found.")

if __name__ == "__main__":
    # Setup command line argument parser so it behaves like a real security tool
    parser = argparse.ArgumentParser(description="Lightweight Security Log Analyzer")
    parser.add_argument("-f", "--file", required=True, help="Path to the target log file")
    
    args = parser.parse_args()
    analyze_logs(args.file)