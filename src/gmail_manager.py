def get_or_create_label(service, label_name):
    """Checks if a label exists, creates it if not, and returns its ID."""
    results = service.users().labels().list(userId='me').execute()
    labels = results.get('labels', [])
    
    for label in labels:
        if label['name'].lower() == label_name.lower():
            return label['id']
            
    # Create the label if not found
    label_body = {
        "name": label_name,
        "labelListVisibility": "labelShow",
        "messageListVisibility": "show"
    }
    new_label = service.users().labels().create(userId='me', body=label_body).execute()
    return new_label['id']

def move_to_priority(service, msg_id, priority_label_id):
    """Adds Priority label and removes Inbox label."""
    service.users().messages().modify(
        userId='me',
        id=msg_id,
        body={
            'addLabelIds': [priority_label_id],
            'removeLabelIds': ['INBOX']
        }
    ).execute()