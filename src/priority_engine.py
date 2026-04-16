import datetime
from typing import List, Tuple

from dateparser.search import search_dates


class PriorityEngine:
    def __init__(self):
        self.priority_threshold = 4
        self.urgent_keywords = {
            "urgent", "asap", "immediately", "important", "priority", "critical",
            "deadline", "meeting", "interview", "exam", "appointment", "call",
            "submit", "approval", "approved", "review", "respond", "response needed",
            "action required", "follow up", "follow-up", "reminder", "payment due",
            "invoice due", "allocation", "portfolio",
        }
        self.action_keywords = {
            "please review", "please confirm", "please respond", "can you", "could you",
            "need you to", "let me know", "kindly", "join us", "schedule", "reschedule",
            "meeting invite", "reply by", "due by", "share the", "send the", "complete",
        }
        self.reply_keywords = {
            "please reply", "please respond", "reply back", "let me know", "can you",
            "could you", "would you", "please confirm", "confirm receipt", "get back to me",
            "respond by", "reply by", "need your response", "awaiting your response",
            "what do you think", "share your thoughts", "please advise",
        }
        self.scheduling_keywords = {
            "meeting", "meet", "schedule", "reschedule", "calendar", "appointment",
            "call", "zoom", "google meet", "teams", "availability", "available",
            "join", "invite", "interview", "sync", "catch up",
        }
        self.promo_keywords = {
            "sale", "discount", "offer", "limited time", "deal", "coupon", "buy now",
            "shop now", "free shipping", "newsletter", "weekly update", "digest",
            "webinar", "event recap", "subscription", "marketing", "launch",
            "promo code", "coupon code", "cashback", "special offer", "limited offer",
            "discount offer", "clearance sale", "deal of the day", "percent off",
            "flat off", "buy one get one", "buy 1 get 1", "off today",
        }
        self.no_reply_markers = {"no-reply", "noreply", "do-not-reply", "donotreply"}

    def _match_keywords(self, text: str, keywords: set[str]) -> List[str]:
        return sorted(keyword for keyword in keywords if keyword in text)

    def _extract_dates(self, text: str) -> List[Tuple[str, datetime.datetime]]:
        settings = {
            "PREFER_DATES_FROM": "future",
            "RELATIVE_BASE": datetime.datetime.now(),
            "DATE_ORDER": "DMY",
            "PREFER_LOCALE_DATE_ORDER": False,
            "RETURN_AS_TIMEZONE_AWARE": False,
        }
        return search_dates(text, settings=settings) or []

    def _score_dates(self, dates: List[Tuple[str, datetime.datetime]]) -> Tuple[int, List[str]]:
        reasons = []
        score = 0
        now = datetime.datetime.now(datetime.timezone.utc)

        for _, dt in dates:
            if dt.tzinfo is None:
                comparable_dt = dt.replace(tzinfo=datetime.timezone.utc)
            else:
                comparable_dt = dt.astimezone(datetime.timezone.utc)

            if comparable_dt <= now:
                continue

            delta_days = (comparable_dt - now).days
            if delta_days <= 3:
                score = max(score, 4)
                reasons.append("near-term date detected")
            elif delta_days <= 14:
                score = max(score, 3)
                reasons.append("upcoming date detected")
            else:
                score = max(score, 2)
                reasons.append("future date detected")

        return score, reasons

    def process_email(self, subject: str, snippet: str, sender_email: str = ""):
        subject = subject or ""
        snippet = snippet or ""
        sender_email = (sender_email or "").lower()

        subject_lower = subject.lower()
        combined_text = f"{subject} {snippet}".strip()
        combined_lower = combined_text.lower()

        found_dates = self._extract_dates(combined_text)
        score = 0
        reasons = []

        date_score, date_reasons = self._score_dates(found_dates)
        score += date_score
        reasons.extend(date_reasons)

        matched_urgent = self._match_keywords(combined_lower, self.urgent_keywords)
        if matched_urgent:
            urgent_boost = 3 if any(keyword in subject_lower for keyword in matched_urgent) else 2
            score += urgent_boost
            reasons.append("urgent language detected")

        matched_actions = self._match_keywords(combined_lower, self.action_keywords)
        if matched_actions:
            score += 2
            reasons.append("clear action request detected")

        if "?" in subject or "?" in snippet:
            score += 1
            reasons.append("question/request tone detected")

        matched_reply = self._match_keywords(combined_lower, self.reply_keywords)
        matched_scheduling = self._match_keywords(combined_lower, self.scheduling_keywords)
        matched_promo = self._match_keywords(combined_lower, self.promo_keywords)
        if matched_promo:
            score -= 3
            reasons.append("promotional/newsletter language detected")

        if any(marker in sender_email for marker in self.no_reply_markers):
            score -= 2
            reasons.append("no-reply sender detected")

        if len(snippet.split()) < 4 and not found_dates:
            score -= 1
            reasons.append("limited email context")

        is_priority = score >= self.priority_threshold

        return {
            "is_priority": is_priority,
            "score": score,
            "priority_reasons": reasons,
            "has_urgent_keyword": bool(matched_urgent),
            "has_action_request": bool(matched_actions),
            "needs_reply": bool(matched_reply or matched_actions or "?" in subject or "?" in snippet),
            "reply_signals": matched_reply,
            "is_scheduling_related": bool(matched_scheduling),
            "scheduling_signals": matched_scheduling,
            "has_promotional_language": bool(matched_promo),
            "extracted_dates": found_dates,
        }
