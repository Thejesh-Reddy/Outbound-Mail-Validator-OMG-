import unittest
from unittest.mock import patch
from io import BytesIO
from PIL import Image
from URL.url_validator import validate_urls
from Attachments.attachments import validate_attachment, Policy
class PatchTests(unittest.TestCase):
 def test_urls(self):
  with patch('URL.url_validator._local_snapshot',return_value=(set(),set(),True)),patch('URL.dns_validator.resolve_host',return_value='nxdomain'):
   for url,code in [('https://123445tt55.com','DNS_NXDOMAIN'),('https://qa.invalid/login','RESERVED_INVALID_DOMAIN'),('http://192.0.2.10/login','DOCUMENTATION_IP')]:
    self.assertTrue(any(f['code']==code and f['confirmed'] for f in validate_urls(url)['findings']))
  with patch('URL.url_validator._local_snapshot',return_value=(set(),set(),True)),patch('URL.dns_validator.resolve_host',return_value='resolved'):
   self.assertFalse(validate_urls('https://www.microsoft.com')['findings'])
 def test_formats(self):
  samples={'.html':b'<p>hello</p>','.xml':b'<root>hello</root>','.rtf':b'{\\rtf1\\ansi hello}','.eml':b'Subject: hello\r\n\r\nhello','.log':b'hello'}
  for ext,fmt in [('.tiff','TIFF'),('.bmp','BMP')]:
   b=BytesIO(); Image.new('RGB',(10,10)).save(b,format=fmt); samples[ext]=b.getvalue()
  for ext,data in samples.items(): self.assertEqual(validate_attachment('safe'+ext,data,Policy())['status'],'SAFE',ext)
  for ext,data in [('.html',b'<script>1</script>'),('.xml',b'<!DOCTYPE x><x/>'),('.rtf',b'{\\rtf1\\object x}'),('.bmp',b'bad')]: self.assertEqual(validate_attachment('bad'+ext,data,Policy())['status'],'RESTRICTED',ext)
