"""
Enhanced SOC playbook analysis with audit result capture
Based on Potential_Password_Spray.py but modified to capture audit steps
"""

import json
import requests
from sentence_transformers import SentenceTransformer  # <-- your existing import
from sklearn.metrics.pairwise import cosine_similarity
import re

# --- Auth + Config ---
OPENROUTER_API_KEY = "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"
openrouter_url = "https://openrouter.ai/api/v1/chat/completions"
model_id = "mistralai/mistral-7b-instruct:free"

headers = {
    "Authorization": f"Bearer {OPENROUTER_API_KEY}",
    "HTTP-Referer": "https://openrouter.ai/api/v1/chat/completions",
    "X-Title": "SOC-Audit-Feedback",
    "Content-Type": "application/json"
}

# --- SOC Playbook Definition ---
playbook_steps = [
    "Identify the source IP address and check if it is internal or external.",
    "Confirm from internal VAPT team if any VAPT activity is being carried out from this source IP.",
    "If the activity is perform by internal VAPT team:",
    "   o Close the Alert in theHive as True Positive – No Impact",
    "If the activity is not performed by internal VAPT team then perform following steps:",
    "   o Review the past 24 hours of SIEM logs for this source IP to determine whether the events indicate a password spray attack or are due to misconfiguration or poor security practices.",
    "   o If the activity is identified to be related to misconfiguration or poor security practices:",
    "      • Close the Alert in theHive as True Positive – No Impact",
    "   o If the activity is identified as a password spray attack, Import the Alert as Case in theHive.",
    "   o If source IP is internal.",
    "      • Check TrendMicro for any alerts detected on this host.",
    "      • Escalate the case to SOC Manager for Containment and Investigation"
]

def extract_json_from_response(response_text):
    """Extract JSON from LLM response"""
    match = re.search(r"```json\s*(.*?)```", response_text, re.DOTALL)
    if match:
        json_text = match.group(1).strip()
    else:
        json_text = response_text.strip()
    try:
        return json.loads(json_text)
    except json.JSONDecodeError as e:
        print("❌ JSON Parse Error:", e)
        print("🪵 Raw Extracted Text:", repr(json_text))
        return []

def get_llm_relevant_steps(comment_blob, conditional_blocks):
    """Get relevant conditional steps using LLM"""
    conditional_steps_block = ""
    for parent, children in conditional_blocks:
        conditional_steps_block += f"{parent}\n"
        for child in children:
            conditional_steps_block += f"{child}\n"

    system_msg = {
        "role": "system",
        "content": "You are a cybersecurity audit assistant. Your task is to determine which SOC playbook steps are applicable to a given analyst case summary."
    }

    user_msg = {
        "role": "user",
        "content": f'''
You are given a SOC analyst case summary and a set of conditional playbook instructions.

=== Analyst Case Summary ===
\"\"\"{comment_blob}\"\"\"

SOC Playbook Instructions:
- There are 2 compulsory steps (first two).
- The rest of the playbook includes conditional branches.
- Each conditional starts with a line that introduces the condition.
- Child steps are indented below and start with either "o" or "•".
- Your job is to return ONLY the relevant child steps (indented lines), NOT the condition lines.

Rules:
1. Do NOT include child steps under a condition unless the condition is explicitly confirmed in the case summary.
2. If a condition is not mentioned or contradicts the summary, exclude all of its indented steps.
3. Return only the child steps that match conditions supported by the summary.
4. Maintain original indentation and symbols from the playbook.
=== Conditional Steps ===
{conditional_steps_block}

=== Output Format ===
Return a JSON array of ONLY the relevant child steps (not condition lines):
Example:
["   o Step text", "      • Substep text", ...]

Return only the array. No additional comments.
'''
    }

    payload = {
        "model": model_id,
        "messages": [system_msg, user_msg]
    }

    try:
        response = requests.post(openrouter_url, headers=headers, json=payload)
        response.raise_for_status()
        content = response.json()["choices"][0]["message"]["content"]
        return extract_json_from_response(content)
    except Exception as e:
        print("❌ Error parsing LLM response:", e)
        print(response.text if response else "No response")
        return []

def clean_step_text(step):
    """Clean step text by removing bullet symbols"""
    cleaned = step.lstrip()  # Remove leading spaces
    if cleaned.startswith("o ") or cleaned.startswith("• "):
        cleaned = cleaned[2:]
    return " ".join(cleaned.split())

def analyze_case_with_capture(case_key, case_data, audit_capture=None):
    """
    Analyze case with audit result capture
    """
    print(f"\n=== Analyzing Case: {case_data['name']} ===")
    print("Comments:")
    for c in case_data['comments']:
        print("-", c)

    # Get mandatory steps (first 2)
    mandatory_steps = playbook_steps[:2]
    comment_blob = " ".join(case_data["comments"])
    
    # Check mandatory steps compliance first
    print("\n🔍 Checking Mandatory Steps Compliance...")
    
    try:
        model = SentenceTransformer("multi-qa")
        embed_comment = model.encode([comment_blob])
        
        # Clean and encode mandatory steps
        cleaned_mandatory = [clean_step_text(s) for s in mandatory_steps]
        embed_mandatory = model.encode(cleaned_mandatory)
        mandatory_sims = cosine_similarity(embed_mandatory, embed_comment)[:, 0]
        
        # Check if mandatory steps pass threshold
        mandatory_threshold = 0.3
        mandatory_passed = all(score > mandatory_threshold for score in mandatory_sims)
        
        print("\nMandatory Steps Compliance Check:")
        for i, step in enumerate(mandatory_steps):
            score = round(mandatory_sims[i], 3)
            passed = score > mandatory_threshold
            status = "✅" if passed else "❌"
            step_text = clean_step_text(step)
            print(f"{status} [{score}] {step_text}")
            
            # Capture mandatory step result
            if audit_capture:
                audit_capture.log_mandatory_step(step_text, score, passed)
        
        # Set mandatory status in capture
        if audit_capture:
            audit_capture.set_mandatory_status(mandatory_passed)
        
        # If mandatory steps failed, end analysis here
        if not mandatory_passed:
            print("\n❌ AUDIT RESULT: FAILED")
            print("🚨 The analyst failed to properly analyze the alert.")
            print("📋 Reason: Mandatory steps were not completed properly.")
            print("⚠️  All SOC playbook analyses must begin with the two mandatory steps:")
            print("   1. Identify the source IP address and check if it is internal or external")
            print("   2. Confirm from internal VAPT team if any VAPT activity is being carried out from this source IP")
            
            if audit_capture:
                audit_capture.set_final_status("failed", "Mandatory steps not completed properly")
            
            return
        
        print("\n✅ Mandatory steps compliance: PASSED")
        print("🔄 Proceeding with conditional steps analysis...")
        
        # Parse conditional steps
        conditional = []
        current = None

        for step in playbook_steps[2:]:
            if step.startswith("If"):
                current = step
                conditional.append((step, []))
            elif step.startswith("   o") or step.startswith("      •"):
                if current:
                    conditional[-1][1].append(step)

        # Get relevant conditional steps
        relevant = get_llm_relevant_steps(comment_blob, conditional)
        
        all_steps = mandatory_steps + relevant
        cleaned = [clean_step_text(s) for s in all_steps]

        print("\nRelevant Steps Returned by LLM:")
        for s in relevant:
            print(f"• {s}")

        # Analyze conditional steps
        if relevant:
            embed_relevant = model.encode([clean_step_text(s) for s in relevant])
            conditional_sims = cosine_similarity(embed_relevant, embed_comment)[:, 0]
            
            conditional_passed = all(score > 0.3 for score in conditional_sims)
            
            print("\nConditional Steps Compliance Check:")
            for i, step in enumerate(relevant):
                score = round(conditional_sims[i], 3)
                passed = score > 0.3
                status = "✅" if passed else "❌"
                step_text = clean_step_text(step)
                print(f"{status} [{score}] {step_text}")
                
                # Capture conditional step result
                if audit_capture:
                    audit_capture.log_conditional_step(step_text, score, passed)
            
            # Set conditional status in capture
            if audit_capture:
                audit_capture.set_conditional_status(conditional_passed)
        else:
            conditional_passed = True  # No conditional steps required
            if audit_capture:
                audit_capture.set_conditional_status(True)
        
        # Final status determination
        overall_passed = mandatory_passed and conditional_passed
        
        if overall_passed:
            print("\n✅ OVERALL AUDIT RESULT: PASSED")
            final_status = "passed"
            final_reason = "All required steps completed successfully"
        else:
            print("\n❌ OVERALL AUDIT RESULT: FAILED") 
            final_status = "failed"
            final_reason = "Some conditional steps were not completed properly"
        
        if audit_capture:
            audit_capture.set_final_status(final_status, final_reason)
            
    except Exception as e:
        print(f"❌ Error during analysis: {e}")
        if audit_capture:
            audit_capture.add_error(f"Analysis error: {str(e)}")
            audit_capture.set_final_status("error", str(e))

# Backward compatibility function
def analyze_case(case_key, case_data):
    """Original analyze_case function for backward compatibility"""
    analyze_case_with_capture(case_key, case_data, None)
