#!/home/nadeem/AI_Work/SOCAI/venv/bin/python3
"""
Enhanced audit collector that fetches alerts and saves audit results to JSON
"""
import requests
import json
import sys
import os
from datetime import datetime, timezone
import uuid
from sentence_transformers import SentenceTransformer  # <-- your existing import

# TheHive instance and API key
THEHIVE_URL = "http://172.24.2.149:9000/api/v1"
API_KEY = "SQgHYf4CTrr5T8Z/yraWIzJd5tykzJHA"

# Headers for authentication
headers = {
    "Authorization": f"Bearer {API_KEY}",
    "Content-Type": "application/json"
}

# Output file for audit results
AUDIT_RESULTS_FILE = "audit_results.json"

def load_existing_audits():
    """Load existing audit results from JSON file"""
    try:
        if os.path.exists(AUDIT_RESULTS_FILE):
            with open(AUDIT_RESULTS_FILE, 'r', encoding='utf-8') as f:
                data = json.load(f)
                print(f"📁 Successfully loaded {len(data)} existing audit records")
                return data
        else:
            print("📁 No existing audit file found, starting fresh")
            return []
    except json.JSONDecodeError as e:
        print(f"❌ JSON decode error in existing audits: {e}")
        print("📁 Starting with empty audit list")
        return []
    except Exception as e:
        print(f"⚠️ Error loading existing audits: {e}")
        return []

def save_audit_results(audits):
    """Save audit results to JSON file with validation"""
    try:
        # Validate the data structure before saving
        if not isinstance(audits, list):
            print("❌ Error: Audit data is not a list")
            return False
            
        for i, audit in enumerate(audits):
            if not isinstance(audit, dict):
                print(f"❌ Error: Audit item {i} is not a dictionary")
                return False
                
        # Create backup of existing file
        if os.path.exists(AUDIT_RESULTS_FILE):
            backup_file = f"{AUDIT_RESULTS_FILE}.backup"
            os.rename(AUDIT_RESULTS_FILE, backup_file)
            print(f"📋 Created backup: {backup_file}")
        
        # Save new data
        with open(AUDIT_RESULTS_FILE, 'w', encoding='utf-8') as f:
            json.dump(audits, f, indent=2, ensure_ascii=False)
        
        print(f"✅ Successfully saved {len(audits)} audit results to {AUDIT_RESULTS_FILE}")
        return True
        
    except Exception as e:
        print(f"❌ Error saving audit results: {e}")
        # Restore backup if it exists
        backup_file = f"{AUDIT_RESULTS_FILE}.backup"
        if os.path.exists(backup_file):
            os.rename(backup_file, AUDIT_RESULTS_FILE)
            print("🔄 Restored backup file")
        return False

def fetch_password_spray_alerts():
    """
    Fetch alerts with exact title 'Potential Password Spray detected on active directory'
    """
    print("🔗 Fetching real alerts from TheHive API")
    
    data = {
        "query": [
            {"_name": "listAlert"},
            {
                "_name": "filter",
                "_and": [
                    {"_eq": {"_field": "stage", "_value": "Closed"}},
                    {"_ne": {"_field": "status", "_value": "Duplicate"}}
                ]
            }
        ]
    }

    try:
        print(f"🌐 Connecting to TheHive at: {THEHIVE_URL}")
        response = requests.post(f"{THEHIVE_URL}/query", headers=headers, json=data)
        
        if response.status_code == 200:
            all_alerts = response.json()
            print(f"📥 Retrieved {len(all_alerts)} total alerts from TheHive")
            
            exact_title = "Potential Password Spray detected on active directory"
            filtered_alerts = [alert for alert in all_alerts if alert.get('title', '') == exact_title]
            
            sorted_alerts = sorted(filtered_alerts, key=lambda x: x.get('createdAt', ''), reverse=True)
            
            print(f"🎯 Found {len(sorted_alerts)} alerts with exact title '{exact_title}'")
            
            return sorted_alerts
        else:
            print(f"❌ Failed to fetch alerts: {response.status_code} - {response.text}")
            return []
            
    except requests.exceptions.ConnectionError as e:
        print(f"❌ Connection error to TheHive: {e}")
        print("🔧 Please check if TheHive is running and accessible")
        return []
    except requests.exceptions.Timeout as e:
        print(f"❌ Timeout error connecting to TheHive: {e}")
        return []
    except Exception as e:
        print(f"❌ Error fetching alerts from TheHive: {e}")
        return []

class AuditCapture:
    """Class to capture audit results during analysis"""
    
    def __init__(self):
        self.current_audit = None
        self.mandatory_results = []
        self.conditional_results = []
        self.final_status = None
        self.error_messages = []
    
    def start_audit(self, alert_id, alert_data):
        """Start a new audit capture session"""
        self.current_audit = {
            "audit_id": str(uuid.uuid4()),
            "alert_id": alert_id,
            "alert_title": alert_data.get('title', ''),
            "alert_status": alert_data.get('status', ''),
            "alert_created": alert_data.get('createdAt', ''),
            "summary": alert_data.get('summary', ''),
            "audit_timestamp": datetime.now(timezone.utc).isoformat(),
            "mandatory_steps": {
                "status": "pending",
                "steps": [],
                "passed": False
            },
            "conditional_steps": {
                "status": "pending", 
                "steps": [],
                "passed": False
            },
            "final_status": "pending",
            "final_reason": "",
            "error_messages": []
        }
        
        # Reset internal state
        self.mandatory_results = []
        self.conditional_results = []
        self.final_status = None
        self.error_messages = []
    
    def log_mandatory_step(self, step_text, score, passed):
        """Log a mandatory step result"""
        if self.current_audit:
            self.current_audit["mandatory_steps"]["steps"].append({
                "step": step_text,
                "score": float(score),
                "passed": bool(passed)
            })
    
    def set_mandatory_status(self, passed):
        """Set overall mandatory steps status"""
        if self.current_audit:
            self.current_audit["mandatory_steps"]["passed"] = bool(passed)
            self.current_audit["mandatory_steps"]["status"] = "passed" if passed else "failed"
    
    def log_conditional_step(self, step_text, score, passed):
        """Log a conditional step result"""
        if self.current_audit:
            self.current_audit["conditional_steps"]["steps"].append({
                "step": step_text,
                "score": float(score),
                "passed": bool(passed)
            })
    
    def set_conditional_status(self, passed):
        """Set overall conditional steps status"""
        if self.current_audit:
            self.current_audit["conditional_steps"]["passed"] = bool(passed)
            self.current_audit["conditional_steps"]["status"] = "passed" if passed else "failed"
    
    def set_final_status(self, status, reason=None):
        """Set the final audit status"""
        if self.current_audit:
            self.current_audit["final_status"] = str(status)
            if reason:
                self.current_audit["final_reason"] = str(reason)
    
    def add_error(self, error_msg):
        """Add an error message"""
        if self.current_audit:
            self.current_audit["error_messages"].append(str(error_msg))
    
    def get_audit_result(self):
        """Return the current audit result"""
        return self.current_audit

def create_fallback_audit_result(alert_id, alert_data, error_msg):
    """Create a fallback audit result when analysis fails"""
    fallback_result = {
        "audit_id": str(uuid.uuid4()),
        "alert_id": alert_id,
        "alert_title": alert_data.get('title', ''),
        "alert_status": alert_data.get('status', ''),
        "alert_created": alert_data.get('createdAt', ''),
        "summary": alert_data.get('summary', ''),
        "audit_timestamp": datetime.now(timezone.utc).isoformat(),
        "mandatory_steps": {
            "status": "failed",
            "steps": [
                {
                    "step": "System analysis attempted but failed",
                    "score": 0.0,
                    "passed": False
                }
            ],
            "passed": False
        },
        "conditional_steps": {
            "status": "failed",
            "steps": [],
            "passed": False
        },
        "final_status": "error",
        "final_reason": f"Analysis module error: {error_msg}",
        "error_messages": [error_msg]
    }
    return fallback_result

def analyze_alert_with_capture(alert_summary, alert_id, alert_data):
    """
    Analyze an alert summary using the SOC playbook analysis with result capture
    """
    # Create a fresh audit capture instance for each alert
    local_audit_capture = AuditCapture()
    local_audit_capture.start_audit(alert_id, alert_data)
    
    try:
        # Import analysis functions with modifications
        sys.path.append(os.path.dirname(os.path.abspath(__file__)))
        from Potential_Password_Spray_Enhanced import analyze_case_with_capture
        
        # Create a case from the alert summary
        real_case = {
            "name": "Live Alert Analysis",
            "description": f"Analysis of alert ID: {alert_id}",
            "comments": [alert_summary]
        }
        
        print(f"\n🔍 Analyzing Alert ID: {alert_id}")
        print(f"📄 Summary: {alert_summary[:100]}..." if len(alert_summary) > 100 else f"📄 Summary: {alert_summary}")
        
        # Run the enhanced analysis
        analyze_case_with_capture("live_alert", real_case, local_audit_capture)
        
        audit_result = local_audit_capture.get_audit_result()
        
        # Validate the result before returning
        if audit_result and isinstance(audit_result, dict):
            return audit_result
        else:
            print("⚠️ Analysis returned invalid result, creating fallback")
            return create_fallback_audit_result(alert_id, alert_data, "Invalid analysis result")
        
    except ImportError as e:
        error_msg = f"Module import error: {str(e)}"
        print(f"❌ Could not import enhanced analysis module: {e}")
        print("📝 Creating fallback audit result...")
        
        return create_fallback_audit_result(alert_id, alert_data, error_msg)
        
    except Exception as e:
        error_msg = f"Analysis error: {str(e)}"
        print(f"❌ Error during analysis: {e}")
        
        return create_fallback_audit_result(alert_id, alert_data, error_msg)

def main():
    """
    Main function to fetch, analyze, and save password spray alert audits
    """
    print("🚀 Starting Password Spray Alert Audit Collection")
    print("="*60)
    
    # Load existing audits
    existing_audits = load_existing_audits()
    
    # Fetch alerts from TheHive
    alerts = fetch_password_spray_alerts()
    
    if not alerts:
        print("❌ No alerts found or error occurred")
        return
    
    # Process latest 5 alerts
    new_audits = []
    alerts_to_process = alerts[:5]
    
    print(f"\n🔄 Processing {len(alerts_to_process)} alerts...")
    
    for i, alert in enumerate(alerts_to_process, 1):
        print(f"\n{'='*20} ALERT {i}/{len(alerts_to_process)} {'='*20}")
        print(f"Alert ID: {alert.get('_id')}")
        print(f"Title: {alert.get('title')}")
        print(f"Status: {alert.get('status')}")
        print(f"Created: {alert.get('createdAt')}")
        
        alert_summary = alert.get('summary', '')
        
        if alert_summary:
            # Check if this alert was already audited
            alert_id = alert.get('_id')
            already_audited = any(audit.get('alert_id') == alert_id for audit in existing_audits)
            
            if already_audited:
                print(f"⏭️  Alert {alert_id} already audited, skipping...")
                continue
            
            # Analyze the alert
            audit_result = analyze_alert_with_capture(alert_summary, alert_id, alert)
            
            if audit_result and isinstance(audit_result, dict):
                new_audits.append(audit_result)
                print(f"✅ Audit completed for alert {alert_id}")
                
                # Debug: Print some key fields
                print(f"   📋 Audit ID: {audit_result.get('audit_id', 'N/A')}")
                print(f"   📊 Final Status: {audit_result.get('final_status', 'N/A')}")
                print(f"   🔍 Mandatory Steps: {len(audit_result.get('mandatory_steps', {}).get('steps', []))}")
                print(f"   🔍 Conditional Steps: {len(audit_result.get('conditional_steps', {}).get('steps', []))}")
                
            else:
                print(f"❌ Audit failed for alert {alert_id} - invalid result")
        else:
            print("❌ No summary found in alert, skipping...")
    
    # Combine existing and new audits
    if new_audits:
        all_audits = existing_audits + new_audits
        
        # Sort by audit timestamp (latest first)
        all_audits.sort(key=lambda x: x.get('audit_timestamp', ''), reverse=True)
        
        # Save all audits
        success = save_audit_results(all_audits)
        
        if success:
            print(f"\n📊 Summary:")
            print(f"   • New audits processed: {len(new_audits)}")
            print(f"   • Total audits in database: {len(all_audits)}")
            print(f"   • Audit results saved to: {AUDIT_RESULTS_FILE}")
        else:
            print("\n❌ Failed to save audit results")
    else:
        print("\n⚠️ No new audits to save")

if __name__ == "__main__":
    main()