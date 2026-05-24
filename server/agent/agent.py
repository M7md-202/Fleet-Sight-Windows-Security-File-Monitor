import time
import socket
import os
import requests
from datetime import datetime
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# --- CONFIGURATION ---
SERVER_URL = "http://127.0.0.1:8000/ingest" # Change this to the Admin's IPv4 address later
API_KEY = "DEMO-KEY-CHANGE-ME"
MONITOR_DIR = "./secure_docs" # Folder to monitor for File Integrity

class DocumentMonitor(FileSystemEventHandler):
    def __init__(self):
        self.changes = []

    def on_any_event(self, event):
        if not event.is_directory:
            # Capturing file changes (encryption/hashing logic would go here)
            timestamp = datetime.now().strftime("%H:%M:%S")
            action = event.event_type.capitalize()
            filename = os.path.basename(event.src_path)
            self.changes.append(f"[{timestamp}] {action}: {filename}")

def get_system_status():
    # Mocking system status. Set some to False to test alerts on the dashboard!
    return {
        "firewall": {"enabled_all_profiles": True},
        "defender": {"realtime_enabled": False}, # Example: Triggering a Defender alert
        "bitlocker": {"system_drive_protected": True},
        "windows_update": {"last_update_days_ago": 5}
    }

def run_agent():
    print(f"Starting MOJ Agent on {socket.gethostname()}...")
    
    if not os.path.exists(MONITOR_DIR):
        os.makedirs(MONITOR_DIR)
        print(f"Created monitoring directory: {MONITOR_DIR}")

    event_handler = DocumentMonitor()
    observer = Observer()
    observer.schedule(event_handler, MONITOR_DIR, recursive=True)
    observer.start()

    machine_id = socket.gethostname() + "-ID"
    
    try:
        while True:
            doc_changes = event_handler.changes.copy()
            event_handler.changes.clear()

            payload = {
                "machine_id": machine_id,
                "hostname": socket.gethostname(),
                "username": os.getlogin(),
                "document_changes": doc_changes,
                **get_system_status()
            }

            try:
                headers = {"x-api-key": API_KEY, "Content-Type": "application/json"}
                response = requests.post(SERVER_URL, json=payload, headers=headers)
                result = response.json()
                print(f"[{datetime.now().strftime('%H:%M:%S')}] Reported to server. Risk Score: {result.get('risk_score')}")
            except Exception as e:
                print(f"[{datetime.now().strftime('%H:%M:%S')}] Connection failed. Is the server running?")

            time.sleep(10) # Send report every 10 seconds
    except KeyboardInterrupt:
        print("Stopping agent...")
        observer.stop()
    
    observer.join()

if __name__ == "__main__":
    run_agent()
