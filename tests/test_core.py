import unittest
from risk import summarize
class Test(unittest.TestCase):
 def test_threshold(self):
  r={'auditReportVersion':2,'vulnerabilities':{'a':{'severity':'high'},'b':{'severity':'low'}}}; self.assertEqual(len(summarize(r)['blocking_packages']),1)
 def test_error(self):
  with self.assertRaises(ValueError): summarize({'error':{}})
 def test_clean(self): self.assertFalse(summarize({'auditReportVersion':2,'vulnerabilities':{}})['blocking_packages'])
 def test_breaking(self):
  r={'auditReportVersion':2,'vulnerabilities':{'a':{'severity':'critical','fixAvailable':{'isSemVerMajor':True}}}}; self.assertTrue(summarize(r)['blocking_packages'][0]['breaking_fix'])
