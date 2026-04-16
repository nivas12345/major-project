import base64
import html
import os
import re
import time
from datetime import timedelta, datetime, timezone
from email.utils import getaddresses

import joblib

from google_service import get_services, ensure_label_exists, get_whitelisted_emails_from_label
from priority_engine import PriorityEngine

# 1. Config & Paths
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_PATH = os.path.join(BASE_DIR, 'models', 'spam_model.pkl')
VECT_PATH = os.path.join(BASE_DIR, 'models', 'tfidf_vectorizer.pkl')

# 2. Blocklist for System Notifications
SYSTEM_BLOCKLIST = [
    "no-reply@accounts.google.com",
    "noreply@google.com",
    "mail-noreply@google.com",
    "account-security-noreply@google.com",
    "verify@google.com"
]

# 3. SPAM KEYWORD BLOCKLIST
# Emails containing these terms in the subject or snippet will be trashed instantly.
SPAM_BLOCKLIST = [
    "lottery", "prize", "winner", "inheritance", "bitcoin", "crypto",
    "unlimited", "claim now", "urgent action required", "verify account now",
    "click here for reward", "casino", "jackpot", "earn money from home",
    "congratulations you won", "exclusive offer", "investment opportunity",
    "discount offer", "special offer", "limited offer", "promo code",
    "coupon code", "cashback", "buy 1 get 1", "buy one get one",
    "clearance sale", "flat off", "percent off", "% off", "off today",
    "mega deal", "deal of the day",
]

# Load AI Brains
spam_model = joblib.load(MODEL_PATH)
vectorizer = joblib.load(VECT_PATH)

# Session cache to prevent duplicate processing if API sync is slow
PROCESSED_IDS = set()
MEETING_LINK_PATTERNS = [
    r"https?://meet\.google\.com/[A-Za-z0-9\-]+",
    r"https?://(?:[\w-]+\.)?zoom\.us/j/[A-Za-z0-9?&=%\-]+",
    r"https?://teams\.microsoft\.com/l/meetup-join/[^\s>]+",
    r"https?://[\w.-]*webex\.com/[^\s>]+",
]
SPAM_TRASH_THRESHOLD = 5
SPAM_SUSPICIOUS_THRESHOLD = 3


def extract_header(headers, name, default=""):
    return next((h["value"] for h in headers if h["name"].lower() == name.lower()), default)


def extract_email_address(raw_value):
    addresses = getaddresses([raw_value or ""])
    return addresses[0][1].lower() if addresses else (raw_value or "").lower()


def extract_email_addresses(raw_values):
    addresses = []
    for _, email_addr in getaddresses(raw_values):
        normalized = email_addr.lower().strip()
        if normalized:
            addresses.append(normalized)
    return list(dict.fromkeys(addresses))


def evaluate_spam_risk(content_text, analysis, ml_spam_prediction, priority_threshold):
    matched_spam_terms = sorted(term for term in SPAM_BLOCKLIST if term in (content_text or "").lower())
    percentage_off_match = bool(re.search(r"\b\d{1,2}%\s*off\b", content_text or "", flags=re.IGNORECASE))
    spam_score = (
        (len(matched_spam_terms) * 2)
        + (3 if ml_spam_prediction else 0)
        + (1 if analysis.get("has_promotional_language") else 0)
        + (2 if percentage_off_match else 0)
    )
    priority_like = analysis["score"] >= priority_threshold

    if priority_like:
        disposition = "clean"
    elif spam_score >= SPAM_TRASH_THRESHOLD and (ml_spam_prediction or len(matched_spam_terms) >= 2):
        disposition = "trash"
    elif spam_score >= SPAM_SUSPICIOUS_THRESHOLD and (ml_spam_prediction or matched_spam_terms):
        disposition = "suspicious"
    else:
        disposition = "clean"

    return {
        "disposition": disposition,
        "spam_score": spam_score,
        "matched_spam_terms": matched_spam_terms,
        "percentage_off_match": percentage_off_match,
        "ml_spam_prediction": ml_spam_prediction,
        "priority_like": priority_like,
    }

def clean_snippet(text):
    """Strips out common junk text from the email snippet."""
    junk_phrases = [
        r"having trouble viewing this email.*",
        r"view this email in your browser.*",
        r"click here to unsubscribe.*",
        r"if you are having difficulty.*"
    ]
    cleaned = text
    for phrase in junk_phrases:
        cleaned = re.sub(phrase, "", cleaned, flags=re.IGNORECASE)
    return cleaned.strip()


def decode_body_data(data):
    if not data:
        return ""
    padding = "=" * (-len(data) % 4)
    try:
        decoded = base64.urlsafe_b64decode(data + padding).decode("utf-8", errors="replace")
    except Exception:
        return ""
    return html.unescape(decoded)


def strip_html_tags(text):
    text = re.sub(r"<br\s*/?>", "\n", text, flags=re.IGNORECASE)
    text = re.sub(r"</p>|</div>|</li>", "\n", text, flags=re.IGNORECASE)
    text = re.sub(r"<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def extract_message_text(payload):
    if not payload:
        return ""

    mime_type = payload.get("mimeType", "")
    body_data = decode_body_data(payload.get("body", {}).get("data"))

    if mime_type == "text/plain" and body_data:
        return body_data
    if mime_type == "text/html" and body_data:
        return strip_html_tags(body_data)

    text_parts = []
    html_parts = []
    for part in payload.get("parts", []):
        extracted = extract_message_text(part)
        if not extracted:
            continue
        if part.get("mimeType") == "text/html":
            html_parts.append(extracted)
        else:
            text_parts.append(extracted)

    if text_parts:
        return "\n".join(text_parts)
    if html_parts:
        return "\n".join(html_parts)
    return strip_html_tags(body_data) if body_data else ""

def is_valid_date_context(date_text, snippet):
    """Stricter validation to prevent hallucinations of dates."""
    date_text_clean = date_text.lower().strip()
    false_positives = ['hi', 'hello', 'hey', 'dear', 'me', 'it', 'at', 'on', 'in', 'to', 'by']
    
    if len(date_text_clean) < 3 or date_text_clean in false_positives:
        return False
    if len(snippet.split()) < 3:
        return False
    return True

def detect_event_duration(text):
    for pattern, multiplier in [
        (r"\b(\d{1,3})\s*(minutes|minute|mins|min)\b", 1),
        (r"\b(\d{1,2})\s*(hours|hour|hrs|hr)\b", 60),
    ]:
        match = re.search(pattern, text or "", flags=re.IGNORECASE)
        if match:
            return max(15, int(match.group(1)) * multiplier)
    return 60


def extract_meeting_links(text):
    links = []
    for pattern in MEETING_LINK_PATTERNS:
        links.extend(re.findall(pattern, text or "", flags=re.IGNORECASE))
    return list(dict.fromkeys(links))


def should_create_calendar_event(analysis, valid_dates, text):
    if not valid_dates or analysis.get("has_promotional_language"):
        return False
    if analysis.get("is_priority"):
        return True
    if analysis.get("is_scheduling_related"):
        return True

    lower_text = (text or "").lower()
    scheduling_phrases = [
        "let's meet", "can we meet", "book time", "set up a call",
        "meeting invite", "calendar invite", "join the call", "available at",
    ]
    return any(phrase in lower_text for phrase in scheduling_phrases)


def get_calendar_attendees(sender_email, headers):
    attendees = extract_email_addresses([extract_header(headers, "To"), extract_header(headers, "Cc")])
    if sender_email and "noreply" not in sender_email and "no-reply" not in sender_email:
        attendees.insert(0, sender_email)
    return list(dict.fromkeys(attendees))[:5]


def build_calendar_event(title, body_text, dt_obj, attendees, meeting_links, message_id):
    event_title = title if len(title.strip()) > 2 else "Email Follow-up"
    event_date = dt_obj.date().isoformat()
    event_end_date = (dt_obj.date() + timedelta(days=1)).isoformat()
    description_lines = [
        "Automatically scheduled via Gmail AI Automator.",
        f"Source Gmail Message ID: {message_id}",
    ]
    if meeting_links:
        description_lines.append(f"Meeting Link: {meeting_links[0]}")

    event = {
        "summary": event_title,
        "description": "\n".join(description_lines),
        "start": {"date": event_date},
        "end": {"date": event_end_date},
        "extendedProperties": {"private": {"gmail_message_id": message_id}},
    }
    if attendees:
        event["attendees"] = [{"email": email_addr} for email_addr in attendees]
    if meeting_links:
        event["location"] = meeting_links[0]
    return event


def calendar_event_exists(calendar_service, message_id, title, event_date):
    existing = calendar_service.events().list(
        calendarId="primary",
        privateExtendedProperty=f"gmail_message_id={message_id}",
        maxResults=1,
        singleEvents=True,
    ).execute()
    if existing.get("items"):
        return True

    start_of_day = datetime.combine(event_date, datetime.min.time(), tzinfo=timezone.utc)
    next_day = start_of_day + timedelta(days=1)
    nearby = calendar_service.events().list(
        calendarId="primary",
        q=title,
        timeMin=start_of_day.isoformat(),
        timeMax=next_day.isoformat(),
        maxResults=10,
        singleEvents=True,
    ).execute()
    return any(
        item.get("summary") == title and item.get("start", {}).get("date") == event_date.isoformat()
        for item in nearby.get("items", [])
    )


def create_calendar_event(calendar_service, title, dt_obj, attendees, meeting_links, body_text, message_id):
    event = build_calendar_event(title, body_text, dt_obj, attendees, meeting_links, message_id)
    event_date = dt_obj.date()
    try:
        if calendar_event_exists(calendar_service, message_id, event["summary"], event_date):
            print(f"Calendar event already exists for: {event['summary']}")
            return False
        calendar_service.events().insert(calendarId="primary", body=event).execute()
        print(f"Event Scheduled: {event['summary']}")
        return True
    except Exception as e:
        print(f"Calendar Error: {e}")
        return False

def process_emails():
    """Main processing logic."""
    gmail, calendar = get_services()
    engine = PriorityEngine()
    
    priority_id = ensure_label_exists(gmail, "Priority")
    needs_reply_id = ensure_label_exists(gmail, "Needs Reply")
    suspicious_id = ensure_label_exists(gmail, "Suspicious")
    whitelist_label_id = ensure_label_exists(gmail, "AI-Whitelist")

    # Dynamic Whitelist Fetch
    dynamic_whitelist = get_whitelisted_emails_from_label(gmail, whitelist_label_id)

    # Fetch only unread messages
    results = gmail.users().messages().list(userId='me', q='is:unread').execute()
    messages = results.get('messages', [])

    if not messages:
        return 0

    processed_count = 0
    for msg in messages:
        msg_id = msg['id']
        
        # Skip if we already touched this message in this session
        if msg_id in PROCESSED_IDS:
            continue

        try:
            m_full = gmail.users().messages().get(userId='me', id=msg_id, format='full').execute()
            payload = m_full.get('payload', {})
            headers = payload.get('headers', [])
            subject = extract_header(headers, 'Subject', "No Subject")
            sender_raw = extract_header(headers, 'From', "")
            snippet = clean_snippet(m_full.get('snippet', ''))
            sender_email = extract_email_address(sender_raw)
            body_text = clean_snippet(extract_message_text(payload))
            full_text = "\n".join(part for part in [subject, snippet, body_text] if part).strip()

            # Always mark as read immediately to stop loop repetition
            gmail.users().messages().modify(userId='me', id=msg_id, body={'removeLabelIds': ['UNREAD']}).execute()
            PROCESSED_IDS.add(msg_id)

            # Step 0: Blocklist
            if any(system_mail in sender_email for system_mail in SYSTEM_BLOCKLIST):
                print(f"⚙️ Skipping System Mail: {sender_email}")
                continue

            # Step 1: Whitelist
            if sender_email in dynamic_whitelist:
                print(f"💎 Whitelist Trigger: {sender_email}")
                gmail.users().messages().modify(userId='me', id=msg_id, 
                    body={'addLabelIds': [priority_id, 'STARRED'], 'removeLabelIds': ['INBOX']}).execute()
                processed_count += 1
                continue

            analysis = engine.process_email(subject, full_text, sender_email)
            valid_dates = [
                (t, d) for t, d in analysis["extracted_dates"]
                if is_valid_date_context(t, full_text)
            ] if analysis["extracted_dates"] else []

            if analysis["extracted_dates"]:
                invalid_date_count = len(analysis["extracted_dates"]) - len(valid_dates)
                if invalid_date_count > 0:
                    analysis["score"] = max(analysis["score"] - invalid_date_count, 0)

            # --- STEP 2: SPAM FILTER ---
            features = vectorizer.transform([full_text or snippet])
            ml_spam_prediction = spam_model.predict(features)[0] == 1
            spam_assessment = evaluate_spam_risk(
                full_text,
                analysis,
                ml_spam_prediction,
                engine.priority_threshold,
            )

            if spam_assessment["disposition"] == "trash":
                print(f"🚫 Definite Spam Trashed: {subject}")
                if spam_assessment["matched_spam_terms"]:
                    print(f"   Spam signals: {', '.join(spam_assessment['matched_spam_terms'])}")
                gmail.users().messages().trash(userId='me', id=msg_id).execute()
                processed_count += 1
                continue

            labels_to_add = []
            if analysis.get("needs_reply"):
                labels_to_add.append(needs_reply_id)
                print(f"Needs Reply detected: {subject}")

            if spam_assessment["disposition"] == "suspicious":
                labels_to_add.append(suspicious_id)
                print(f"Suspicious email flagged: {subject}")
                if spam_assessment["matched_spam_terms"]:
                    print(f"   Spam signals: {', '.join(spam_assessment['matched_spam_terms'])}")

            content_length = len(full_text)
            if analysis["score"] >= engine.priority_threshold and content_length > 12:
                print(f"⭐ Priority Detected: {subject}")
                if analysis.get("priority_reasons"):
                    print(f"   Reasons: {', '.join(dict.fromkeys(analysis['priority_reasons']))}")
                labels_to_add.extend([priority_id, 'STARRED'])
                modify_body = {'addLabelIds': list(dict.fromkeys(labels_to_add))}
                if spam_assessment["disposition"] != "suspicious":
                    modify_body['removeLabelIds'] = ['INBOX']
                gmail.users().messages().modify(userId='me', id=msg_id, 
                    body=modify_body).execute()
                if should_create_calendar_event(analysis, valid_dates, full_text):
                    attendees = get_calendar_attendees(sender_email, headers)
                    meeting_links = extract_meeting_links(full_text)
                    for _, dt in valid_dates:
                        if create_calendar_event(
                            calendar,
                            subject,
                            dt,
                            attendees,
                            meeting_links,
                            full_text,
                            msg_id,
                        ):
                            break
                processed_count += 1
            else:
                if labels_to_add:
                    gmail.users().messages().modify(
                        userId='me',
                        id=msg_id,
                        body={'addLabelIds': list(dict.fromkeys(labels_to_add))}
                    ).execute()
                print(f"📩 Normal Mail: '{subject}' archived from unread. Score={analysis['score']}")
                processed_count += 1

        except Exception as e:
            print(f"⚠️ Error processing message {msg_id}: {e}")
            continue
            
    return processed_count

if __name__ == "__main__":
    print("🚀 Gmail AI Automator is now ACTIVE and monitoring your inbox...")
    
    while True:
        try:
            count = process_emails()
            if count > 0:
                print(f"✅ Batch complete. {count} new items handled.")
            
            # 30-second interval
            time.sleep(30)
            
        except KeyboardInterrupt:
            print("\n🛑 Stopping the Automator. Goodbye!")
            break
        except Exception as e:
            print(f"💥 Critical Loop Error: {e}")
            time.sleep(60)
