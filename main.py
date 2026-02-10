import google.auth
from google.cloud import iam_admin_v1
from google.cloud import api_keys_v2
from google.cloud import storage
from googleapiclient import discovery
from google.cloud.iam_admin_v1 import types
from datetime import datetime, timezone
from tabulate import tabulate

# --- CONFIGURATION ---
MY_PROJECT_ID = "cp-sandbox-rahil-huss658" 
THRESHOLD_DAYS = 90 

def get_age_info(created_time, now):
    if not created_time:
        return "N/A", 0
    if isinstance(created_time, str):
        dt = datetime.fromisoformat(created_time.replace('Z', '+00:00'))
    else:
        dt = created_time
    delta = now - dt
    return dt.strftime('%Y-%m-%d'), delta.days

def get_full_report(project_id):
    credentials, _ = google.auth.default()
    now_utc = datetime.now(timezone.utc)
    
    sa_keys_list = []
    api_keys_list = []
    hmac_keys_list = []
    oauth_clients_list = []
    expired_keys = []
    sa_without_keys = []
    
    print(f"--- GCP Security Keys Audit: {project_id} ---\n")

    # --- 1. SERVICE ACCOUNT KEYS ---
    iam_client = iam_admin_v1.IAMClient(credentials=credentials)
    try:
        sas = iam_client.list_service_accounts(name=f"projects/{project_id}")
        for sa in sas:
            request = types.ListServiceAccountKeysRequest(
                name=sa.name, key_types=[types.ListServiceAccountKeysRequest.KeyType.USER_MANAGED]
            )
            keys = iam_client.list_service_account_keys(request=request).keys
            if not keys:
                sa_without_keys.append([sa.email, sa.display_name or "N/A"])
            else:
                for k in keys:
                    date_str, age_days = get_age_info(k.valid_after_time, now_utc)
                    row = [sa.email, k.name.split('/')[-1], date_str, f"{age_days} days"]
                    sa_keys_list.append(row)
                    if age_days > THRESHOLD_DAYS:
                        expired_keys.append(["Service Account"] + row)
    except Exception as e:
        print(f"Error fetching Service Accounts: {e}")

    # --- 2. API KEYS ---
    api_key_client = api_keys_v2.ApiKeysClient(credentials=credentials)
    try:
        api_keys = api_key_client.list_keys(parent=f"projects/{project_id}/locations/global")
        for key in api_keys:
            date_str, age_days = get_age_info(key.create_time, now_utc)
            row = [key.display_name or "Unnamed", key.name.split('/')[-1], date_str, f"{age_days} days"]
            api_keys_list.append(row)
            if age_days > THRESHOLD_DAYS:
                expired_keys.append(["API Key"] + row)
    except Exception as e:
        print(f"Note: API Keys API check failed: {e}")

    # --- 3. HMAC KEYS (Storage) ---
    storage_client = storage.Client(credentials=credentials, project=project_id)
    try:
        hmac_keys = storage_client.list_hmac_keys(project_id=project_id)
        for hmac_key in hmac_keys:
            date_str, age_days = get_age_info(hmac_key.time_created, now_utc)
            row = [hmac_key.service_account_email, hmac_key.access_id, date_str, f"{age_days} days"]
            hmac_keys_list.append(row)
            if age_days > THRESHOLD_DAYS:
                expired_keys.append(["HMAC Key"] + row)
    except Exception as e:
        print(f"Note: HMAC Keys check failed: {e}")


    # --- TABULAR OUTPUTS ---
    print("\n[1] SERVICE ACCOUNT KEYS")
    if sa_keys_list:
        print(tabulate(sa_keys_list, headers=["Email", "Key ID", "Created", "Age"], tablefmt="rounded_grid"))

    print("\n[2] API KEYS")
    if api_keys_list:
        print(tabulate(api_keys_list, headers=["Display Name", "Key ID", "Created", "Age"], tablefmt="rounded_grid"))

    print("\n[3] HMAC KEYS")
    if hmac_keys_list:
        print(tabulate(hmac_keys_list, headers=["Owner", "Access ID", "Created", "Age"], tablefmt="rounded_grid"))
    else: print("No active HMAC keys.")

    print(f"\n** AUDIT SUMMARY: (> {THRESHOLD_DAYS} DAYS) **")
    if expired_keys:
        print(tabulate(expired_keys, headers=["Type", "Identifier", "ID", "Created", "Age"], tablefmt="rounded_grid"))
    else:
        print("Audit Clean: No old keys found.")

if __name__ == "__main__":
    get_full_report(MY_PROJECT_ID)