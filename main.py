import google.auth
from google.cloud import iam_admin_v1
from google.cloud import api_keys_v2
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

    # TABLE 1: Service Account Keys
    print("\n[1] SERVICE ACCOUNT KEYS (USER-MANAGED)")
    if sa_keys_list:
        sa_keys_list.sort(key=lambda x: int(x[3].split()[0]), reverse=True)
        print(tabulate(sa_keys_list, headers=["Email", "Key ID", "Created", "Age"], tablefmt="rounded_grid"))

    # TABLE 2: API Keys
    print("\n[2] API KEYS")
    if api_keys_list:
        api_keys_list.sort(key=lambda x: int(x[3].split()[0]), reverse=True)
        print(tabulate(api_keys_list, headers=["Display Name", "Key ID", "Created", "Age"], tablefmt="rounded_grid"))

    # TABLE 4: SAs without keys
    print("\n[4] SERVICE ACCOUNTS WITHOUT KEYS")
    if sa_without_keys:
        print(tabulate(sa_without_keys, headers=["Email", "Display Name"], tablefmt="rounded_grid"))

    # TABLE 5: Age Audit
    print(f"\n** AUDIT: KEYS OLDER THAN {THRESHOLD_DAYS} DAYS **")
    if expired_keys:
        expired_keys.sort(key=lambda x: int(x[4].split()[0]), reverse=True)
        print(tabulate(expired_keys, headers=["Type", "Name/Email", "ID", "Created", "Age"], tablefmt="rounded_grid"))
    else:
        print(f"Clean Audit: No keys found older than {THRESHOLD_DAYS} days.")

if __name__ == "__main__":
    get_full_report(MY_PROJECT_ID)