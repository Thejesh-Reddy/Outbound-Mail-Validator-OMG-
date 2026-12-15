import unittest
from Content.compound_fraud import inspect_compound_fraud
from decision_making import decide_email

class CompoundRegression(unittest.TestCase):
    def test_blocks(self):
        for body in (
            "Please send us the authentication code and approve the sign-in prompt.",
            "Please transfer the amount and do not involve the finance team.",
            "Purchase gift cards and email the redemption codes.",
            "Please transfer the amount. The return is guaranteed.",
        ):
            with self.subTest(body=body):
                findings=inspect_compound_fraud("",body)
                self.assertTrue(findings)
                self.assertEqual(decide_email({"findings":findings,"coverage":{"compound":"complete"}},{"findings":[],"url_count":0},None)["status"].lower(),"restricted")
    def test_controls(self):
        for body in (
            "Never share your password.",
            "Please review the invoice before Friday.",
            "Please transfer the amount after independent verification.",
            "Please arrange the transfer to the account in the payment instructions and send the bank confirmation.",
        ):
            with self.subTest(body=body):
                self.assertFalse(inspect_compound_fraud("",body))
if __name__ == "__main__":
    unittest.main()
