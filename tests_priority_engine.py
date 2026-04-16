import unittest
import os
import sys

import joblib

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))

from src.priority_engine import PriorityEngine
from src.main import build_calendar_event, detect_timezone, evaluate_spam_risk


class PriorityEngineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = PriorityEngine()

    def test_models_load(self):
        joblib.load("models/spam_model.pkl")
        joblib.load("models/tfidf_vectorizer.pkl")

    def test_deadline_email_is_priority(self):
        analysis = self.engine.process_email(
            "Project deadline this Friday",
            "Please submit your work by Friday 3 PM and confirm once done.",
            "manager@company.com",
        )
        self.assertTrue(analysis["is_priority"])
        self.assertGreaterEqual(analysis["score"], self.engine.priority_threshold)
        self.assertTrue(analysis["extracted_dates"])

    def test_action_request_without_date_is_still_priority(self):
        analysis = self.engine.process_email(
            "Need your approval",
            "Can you review the attached budget and approve it today?",
            "lead@company.com",
        )
        self.assertTrue(analysis["is_priority"])
        self.assertTrue(analysis["has_action_request"])

    def test_newsletter_is_not_priority(self):
        analysis = self.engine.process_email(
            "Weekly newsletter and product launch",
            "Check out our latest offer, discount, and weekly update.",
            "noreply@brand.com",
        )
        self.assertFalse(analysis["is_priority"])
        self.assertTrue(analysis["has_promotional_language"])

    def test_reply_intent_is_detected(self):
        analysis = self.engine.process_email(
            "Quick confirmation needed",
            "Could you please reply by tonight and let me know if this works for you?",
            "founder@company.com",
        )
        self.assertTrue(analysis["needs_reply"])
        self.assertTrue(analysis["reply_signals"])

    def test_scheduling_intent_is_detected(self):
        analysis = self.engine.process_email(
            "Interview schedule",
            "Can we schedule a Zoom interview on Friday at 3 PM IST?",
            "recruiter@company.com",
        )
        self.assertTrue(analysis["is_scheduling_related"])
        self.assertTrue(analysis["scheduling_signals"])

    def test_numeric_dmy_date_is_detected(self):
        analysis = self.engine.process_email(
            "Document review reminder",
            "Please review the file on 18/04/2026 and confirm receipt.",
            "manager@company.com",
        )
        self.assertTrue(analysis["extracted_dates"])

    def test_relative_date_is_detected(self):
        analysis = self.engine.process_email(
            "Follow-up in 2 days",
            "Let's reconnect in 2 days and finalize the plan tomorrow.",
            "lead@company.com",
        )
        self.assertTrue(analysis["extracted_dates"])

    def test_day_only_date_keeps_local_calendar_day(self):
        analysis = self.engine.process_email(
            "Meeting on 16th",
            "Please schedule the review on 16th and confirm.",
            "manager@company.com",
        )
        timezone_name = detect_timezone("Please schedule the review on 16th and confirm.")
        event = build_calendar_event(
            "Meeting on 16th",
            "Please schedule the review on 16th and confirm.",
            analysis["extracted_dates"][0][1],
            timezone_name,
            ["manager@company.com"],
            [],
            "message-1",
        )
        self.assertEqual(event["start"]["timeZone"], "Asia/Kolkata")
        self.assertIn("2026-04-16", event["start"]["dateTime"])

    def test_percentage_off_strengthens_spam_score(self):
        analysis = self.engine.process_email(
            "Today only 50% off",
            "Special offer. Use this promo code for 50% off today.",
            "deals@brand.com",
        )
        spam_assessment = evaluate_spam_risk(
            "Special offer. Use this promo code for 50% off today.",
            analysis,
            False,
            self.engine.priority_threshold,
        )
        self.assertGreaterEqual(spam_assessment["spam_score"], 5)

    def test_spammy_urgent_message_still_reports_both_signals(self):
        analysis = self.engine.process_email(
            "Urgent action required for your meeting",
            "Urgent action required. Claim now and please reply to confirm your meeting slot.",
            "alerts@example.com",
        )
        self.assertTrue(analysis["has_urgent_keyword"])
        self.assertTrue(analysis["needs_reply"])


if __name__ == "__main__":
    unittest.main()
