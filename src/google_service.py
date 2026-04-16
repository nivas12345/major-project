import os
from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build

SCOPES = ['https://www.googleapis.com/auth/gmail.modify', 'https://www.googleapis.com/auth/calendar']

def get_services():
    creds = None
    if os.path.exists('token.json'):
        creds = Credentials.from_authorized_user_file('token.json', SCOPES)
    if not creds or not creds.valid:
        if creds and creds.expired and creds.refresh_token:
            creds.refresh(Request())
        else:
            flow = InstalledAppFlow.from_client_secrets_file('credentials.json', SCOPES)
            creds = flow.run_local_server(port=0)
        with open('token.json', 'w') as token:
            token.write(creds.to_json())

    return build('gmail', 'v1', credentials=creds), build('calendar', 'v3', credentials=creds)

def ensure_label_exists(gmail_service, label_name):
    """Ensures a label exists and returns its ID."""
    results = gmail_service.users().labels().list(userId='me').execute()
    labels = results.get('labels', [])
    for label in labels:
        if label['name'] == label_name:
            return label['id']
    
    label_body = {'name': label_name, 'labelListVisibility': 'labelShow', 'messageListVisibility': 'show'}
    return gmail_service.users().labels().create(userId='me', body=label_body).execute()['id']

def get_whitelisted_emails_from_label(gmail_service, label_id):
    """
    Scans all messages with the Whitelist label and extracts unique sender emails.
    This acts as our 'Gmail Frontend' for the whitelist.
    """
    whitelisted_ips = set()
    results = gmail_service.users().messages().list(userId='me', labelIds=[label_id]).execute()
    messages = results.get('messages', [])
    
    for msg in messages:
        m_meta = gmail_service.users().messages().get(userId='me', id=msg['id'], format='metadata', metadataHeaders=['From']).execute()
        headers = m_meta.get('payload', {}).get('headers', [])
        sender_raw = next((h['value'] for h in headers if h['name'] == 'From'), "")
        
        # Extract email from "Name <email@address.com>" format
        if "<" in sender_raw and ">" in sender_raw:
            email = sender_raw.split("<")[1].split(">")[0].lower()
        else:
            email = sender_raw.lower()
            
        if email:
            whitelisted_ips.add(email)
            
    return list(whitelisted_ips)