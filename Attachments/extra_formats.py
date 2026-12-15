"""Conservative passive document subset; no execution or remote retrieval."""
import re
from email import policy
from email.parser import BytesParser
from bs4 import BeautifulSoup
from defusedxml import ElementTree

def extract_passive(ext,data):
    if len(data)>3*1024*1024: raise ValueError('size')
    if ext=='.eml':
        msg=BytesParser(policy=policy.default).parsebytes(data)
        if msg.defects or not msg.keys() or msg.is_multipart() or msg.get_content_type() not in {'text/plain','text/html'} or msg.get_filename(): raise ValueError('unsupported MIME')
        text=msg.get_content()
        if not isinstance(text,str): raise ValueError('MIME text')
        return str(msg.get('Subject',''))+'\n'+(extract_passive('.html',text.encode()) if msg.get_content_type()=='text/html' else text)
    text=data.decode('utf-8-sig')
    if any(ord(c)<32 and c not in '\t\r\n' for c in text): raise ValueError('controls')
    if ext=='.html':
        soup=BeautifulSoup(text,'html.parser')
        if not soup.find(True): raise ValueError('markup')
        allowed={'html','head','title','body','p','div','span','b','strong','i','em','u','br','hr','h1','h2','h3','h4','h5','h6','ul','ol','li','table','thead','tbody','tr','td','th','a','pre','code','blockquote'}
        links=[]
        for tag in soup.find_all(True):
            if tag.name not in allowed or any(k not in ({'href'} if tag.name=='a' else set()) for k in tag.attrs): raise ValueError('active markup')
            if tag.name=='a' and tag.get('href'):
                href=tag['href']
                if not href.lower().startswith(('https://','http://')): raise ValueError('link scheme')
                links.append(href)
        return soup.get_text(' ',strip=True)+'\n'+'\n'.join(links)
    if ext=='.xml':
        if '<?' in re.sub(r'^\s*<\?xml[^?]*\?>','',text,count=1): raise ValueError('processing instruction')
        root=ElementTree.fromstring(data,forbid_dtd=True,forbid_entities=True,forbid_external=True)
        out=[]
        for i,node in enumerate(root.iter()):
            if i>=10000 or '}' in node.tag: raise ValueError('XML budget or namespace')
            out.extend([node.text or '',node.tail or '',*node.attrib.values()])
        return '\n'.join(out)
    if ext=='.rtf':
        if not text.startswith('{\\rtf1') or not text.rstrip().endswith('}') or text.count('{')!=text.count('}'): raise ValueError('RTF syntax')
        # Only plain text and a narrow set of formatting controls; no encoded payloads.
        if re.search(r"\\[^A-Za-z]",text): raise ValueError('RTF escape')
        allowed={'rtf','ansi','deff','fonttbl','f','fs','b','i','ul','ulnone','par','pard','plain','line','tab','qc','ql','qr','fnil','fswiss','froman'}
        for word in re.findall(r'\\([A-Za-z]+)',text):
            if word not in allowed: raise ValueError('RTF control')
        return re.sub(r'\\[A-Za-z]+-?\d* ?',' ',text).replace('{',' ').replace('}',' ')
    raise ValueError('unsupported')
