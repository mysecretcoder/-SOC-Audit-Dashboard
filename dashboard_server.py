from flask import Flask, jsonify, render_template
import os
import json
from datetime import datetime
import sys

from sentence_transformers import SentenceTransformer 

app = Flask(__name__)

@app.route('/')
def index():
    """Serve the main dashboard page"""
    return render_template('dashboard.html')

@app.route('/dashboard.html')
def dashboard():
    """Serve the dashboard HTML file"""
    return render_template('dashboard.html')

@app.route('/audit_results.json')
def audit_results():
    """Serve the audit results JSON data"""
    try:
        if os.path.exists('audit_results.json'):
            with open('audit_results.json', 'r', encoding='utf-8') as f:
                data = json.load(f)
            return jsonify(data)
        else:
            # Return empty array if file doesn't exist
            return jsonify([])
    except Exception as e:
        return jsonify([{"error": str(e)}]), 500

@app.route('/api/refresh')
def refresh_data():
    """API endpoint to trigger data refresh"""
    try:
        # Here you could trigger the audit collector to run
        # For now, just return the current data timestamp
        if os.path.exists('audit_results.json'):
            stat = os.stat('audit_results.json')
            last_modified = datetime.fromtimestamp(stat.st_mtime).isoformat()
            return jsonify({
                "status": "success",
                "last_updated": last_modified,
                "message": "Data refreshed successfully"
            })
        else:
            return jsonify({
                "status": "warning",
                "message": "No audit data file found. Run audit_collector.py first."
            }), 404
    except Exception as e:
        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500

# Change to the script directory
os.chdir(os.path.dirname(os.path.abspath(__file__)))

# Create templates directory if it doesn't exist
templates_dir = os.path.join(os.getcwd(), 'templates')
if not os.path.exists(templates_dir):
    os.makedirs(templates_dir)
    print(f"📁 Created templates directory: {templates_dir}")
    print("⚠️  Please move your dashboard.html file to the templates/ directory")

# Create a sample audit results file if it doesn't exist
if not os.path.exists('audit_results.json'):
    print("📄 Creating sample audit_results.json file...")
    sample_data = [
        {
            "audit_id": "sample-123",
            "alert_id": "alert_001",
            "alert_title": "Potential Password Spray detected on active directory",
            "alert_status": "Closed",
            "alert_created": datetime.now().isoformat(),
            "summary": "Multiple failed login attempts detected from IP 192.168.1.100 targeting various user accounts. Source IP identified as external. VAPT team confirmed no testing from this IP. SIEM logs reviewed showing clear password spray pattern.",
            "audit_timestamp": datetime.now().isoformat(),
            "mandatory_steps": {
                "status": "passed",
                "steps": [
                    {
                        "step": "Identify the source IP address and check if it is internal or external",
                        "score": 0.85,
                        "passed": True
                    },
                    {
                        "step": "Confirm from internal VAPT team if any VAPT activity is being carried out from this source IP",
                        "score": 0.78,
                        "passed": True
                    }
                ],
                "passed": True
            },
            "conditional_steps": {
                "status": "passed",
                "steps": [
                    {
                        "step": "Review the past 24 hours of SIEM logs for this source IP to determine whether the events indicate a password spray attack or are due to misconfiguration or poor security practices",
                        "score": 0.82,
                        "passed": True
                    },
                    {
                        "step": "If the activity is identified as a password spray attack, Import the Alert as Case in theHive",
                        "score": 0.75,
                        "passed": True
                    }
                ],
                "passed": True
            },
            "final_status": "passed",
            "final_reason": "All required steps completed successfully",
            "error_messages": []
        }
    ]
    
    with open('audit_results.json', 'w', encoding='utf-8') as f:
        json.dump(sample_data, f, indent=2, ensure_ascii=False)

if __name__ == "__main__":
    app.run(host='0.0.0.0', port=5003, debug=False)